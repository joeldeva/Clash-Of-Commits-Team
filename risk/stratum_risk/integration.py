"""End-to-end integration layer connecting ingestion with validated graph intelligence."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Sequence

from pydantic import BaseModel, Field

from stratum_risk import INTELLIGENCE_METHOD_VERSION, METHOD_VERSION
from stratum_risk.cache import RawResponseCache, sha256_bytes, sha256_text
from stratum_risk.clients.deps_dev import DepsDevClient
from stratum_risk.clients.npm_lockfile import NpmLockfileResolver
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.exporters import export_collection
from stratum_risk.http_client import ResilientHttpClient
from stratum_risk.intelligence import (
    SNAPSHOT_SCOPE,
    BlastRadius,
    DependencyIntelligenceResult,
    IntelligenceEvidenceReference,
    MetricRecord,
    analyze_snapshot,
    deterministic_json,
    write_intelligence_artifacts,
)
from stratum_risk.mapper import (
    CollectionProgress,
    CollectionResult,
    DependencyMapper,
    IncrementalRootData,
)
from stratum_risk.models import (
    CoverageWarning,
    DependencyEdge,
    Ecosystem,
    EvidenceRef,
    GlobalDependentCountRecord,
    PackageNode,
    RootManifest,
    SeedPackageSpec,
    SeedSetConfig,
    SnapshotManifest,
    WarningCategory,
    canonical_package_id,
    classify_warning_category,
)
from stratum_risk.preview import render_standalone_html_preview

GLOBAL_COUNTS_POLICY = (
    "deps.dev v3alpha global counts remain strictly separated in global_counts.json. "
    "They are never used as inputs to paths, scoped counts, weighted counts, or criticality."
)

NO_INVENTED_DATA_POLICY = (
    "Missing API fields remain null (never 0). Funding edges and maintainer bus-factor/permission "
    "claims are not invented by Feature 3."
)

_EXACT_NPM_SEMVER_RE = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-(?:[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?:[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
)


class StructuredError(BaseModel):
    """Machine-readable error record returned by validation and pipeline stages."""

    code: str
    stage: Literal["input_validation", "seed_resolution", "collection", "analysis", "export"]
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    recoverable: bool = False


class PipelineValidationError(Exception):
    """Raised when input manifests, seed configs, or snapshot artifacts fail validation."""

    def __init__(self, errors: Sequence[StructuredError]) -> None:
        self.errors = list(errors)
        summary = "; ".join(f"[{e.code}] {e.message}" for e in self.errors)
        super().__init__(summary)


class PackageCriticalityEntry(BaseModel):
    """Per-package criticality and scoped dependent summary for downstream integration."""

    entity_id: str
    canonical_name: str
    version: str
    is_seed: bool
    observed_in_roots: list[str]
    root_contexts: list[str]
    direct_dependent_count: int
    indirect_only_dependent_count: int
    unique_total_dependent_count: int
    depth_breakdown: dict[str, int]
    weighted_dependent_count: float
    normalized_criticality: float
    evidence_references: list[IntelligenceEvidenceReference] = Field(default_factory=list)
    scope_warnings: list[CoverageWarning] = Field(default_factory=list)


class CriticalityExport(BaseModel):
    """Export schema for criticality.json."""

    schema_version: str = "1.0.0"
    method_version: str = INTELLIGENCE_METHOD_VERSION
    mapper_method_version: str = METHOD_VERSION
    snapshot_id: str
    computed_at: datetime
    inputs_hash: str
    scope: str = SNAPSHOT_SCOPE
    normalization_d_max: float
    all_zero_normalization: bool
    global_counts_policy: str = GLOBAL_COUNTS_POLICY
    count: int
    packages: list[PackageCriticalityEntry]
    metric_records: list[MetricRecord]


class BlastRadiusExport(BaseModel):
    """Export schema for blast_radius.json."""

    schema_version: str = "1.0.0"
    method_version: str = INTELLIGENCE_METHOD_VERSION
    snapshot_id: str
    computed_at: datetime
    inputs_hash: str
    scope: str = SNAPSHOT_SCOPE
    global_counts_policy: str = GLOBAL_COUNTS_POLICY
    count: int
    targets: list[BlastRadius]


class PackageRepositoryMappingEntry(BaseModel):
    """Repository mapping with provenance and warnings for one exact package version."""

    entity_id: str
    canonical_name: str
    version: str
    ecosystem: Ecosystem = "npm"
    is_seed: bool
    canonical_repo: str | None = None
    owner: str | None = None
    repo: str | None = None
    subpath: str | None = None
    raw_url: str | None = None
    mapping_source: str | None = None
    confidence: Literal["DOCUMENTED", "INFERRED", "UNKNOWN"] = "UNKNOWN"
    candidate_urls: list[str] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    warnings: list[CoverageWarning] = Field(default_factory=list)


class PackageRepositoryMappingExport(BaseModel):
    """Export schema for package_repository_mapping.json."""

    schema_version: str = "1.0.0"
    method_version: str = METHOD_VERSION
    snapshot_id: str
    created_at: datetime
    count: int
    mapped_count: int
    unmapped_count: int
    documented_count: int = 0
    inferred_count: int = 0
    unknown_count: int = 0
    mappings: list[PackageRepositoryMappingEntry]


class WarningGroupSummary(BaseModel):
    """Grouped coverage/scope warning distinguishing expected limitations from actual failures."""

    category: WarningCategory
    code: str
    severity: Literal["info", "warning", "error"]
    count: int
    sample_message: str
    affected_package_ids: list[str] = Field(default_factory=list)
    affected_root_ids: list[str] = Field(default_factory=list)


class CytoscapeGraphExport(BaseModel):
    """Cytoscape.js-compatible elements export (scoped snapshot only)."""

    schema_version: str = "1.0.0"
    method_version: str = INTELLIGENCE_METHOD_VERSION
    snapshot_id: str
    inputs_hash: str
    scope: str = SNAPSHOT_SCOPE
    root_ids: list[str]
    node_count: int
    edge_count: int
    global_counts_policy: str = GLOBAL_COUNTS_POLICY
    elements: dict[str, list[dict[str, Any]]]


class ArtifactChecksum(BaseModel):
    """File path and SHA-256 checksum for an exported integration artifact."""

    path: str
    sha256: str
    bytes: int


class IntegrationManifest(BaseModel):
    """Top-level manifest unifying ingestion, criticality, blast radius, and exports."""

    schema_version: str = "1.0.0"
    mapper_method_version: str = METHOD_VERSION
    intelligence_method_version: str = INTELLIGENCE_METHOD_VERSION
    snapshot_id: str
    inputs_hash: str
    created_at: datetime
    computed_at: datetime
    is_synthetic: bool = False
    scope: str = SNAPSHOT_SCOPE
    root_manifest_path: str
    artifacts: dict[str, ArtifactChecksum]
    statistics: dict[str, Any]
    lineage: dict[str, Any] = Field(default_factory=dict)
    global_counts_policy: str = GLOBAL_COUNTS_POLICY
    no_invented_data_policy: str = NO_INVENTED_DATA_POLICY
    team_schema_alignment: dict[str, str]
    warning_groups: list[WarningGroupSummary] = Field(default_factory=list)
    coverage_warnings: list[CoverageWarning] = Field(default_factory=list)
    structured_errors: list[StructuredError] = Field(default_factory=list)


class PipelineExecutionResult(BaseModel):
    """Return payload for end-to-end pipeline runs."""

    integration_manifest: IntegrationManifest
    criticality: CriticalityExport
    blast_radius: BlastRadiusExport
    repository_mapping: PackageRepositoryMappingExport
    cytoscape: CytoscapeGraphExport
    global_counts: list[GlobalDependentCountRecord]
    written_files: dict[str, str]


def validate_seed_config(seed_config: SeedSetConfig) -> list[StructuredError]:
    """Validate seed package input configuration before network/cache operations."""
    errors: list[StructuredError] = []
    if not seed_config.packages:
        errors.append(
            StructuredError(
                code="EMPTY_SEED_LIST",
                stage="input_validation",
                message="Seed configuration must contain at least one package.",
            )
        )
        return errors

    seen: set[tuple[str, str]] = set()
    for idx, spec in enumerate(seed_config.packages):
        name = spec.name.strip()
        if not name:
            errors.append(
                StructuredError(
                    code="EMPTY_SEED_NAME",
                    stage="input_validation",
                    message=f"Seed package at index {idx} has an empty name.",
                    details={"index": idx},
                )
            )
            continue
        if name.startswith("@") and ("/" not in name or len(name.split("/")) != 2):
            errors.append(
                StructuredError(
                    code="INVALID_SCOPED_PACKAGE_NAME",
                    stage="input_validation",
                    message=f"Invalid scoped npm package name {name!r} at index {idx}.",
                    details={"index": idx, "name": name},
                )
            )
        requested_version = spec.requested_version
        if (
            spec.ecosystem == "npm"
            and requested_version not in {None, "latest"}
            and _EXACT_NPM_SEMVER_RE.fullmatch(requested_version) is None
        ):
            errors.append(
                StructuredError(
                    code="NON_EXACT_NPM_VERSION",
                    stage="input_validation",
                    message=(
                        f"npm seed {name!r} must request 'latest' or one exact SemVer; "
                        "ranges, URLs, aliases, git references, and file paths are not accepted."
                    ),
                    details={"index": idx, "name": name, "requested_version": requested_version},
                )
            )
        key = (spec.ecosystem, name)
        if key in seen:
            errors.append(
                StructuredError(
                    code="DUPLICATE_SEED_PACKAGE",
                    stage="input_validation",
                    message=f"Duplicate seed package {name!r} in ecosystem {spec.ecosystem!r}.",
                    details={"index": idx, "name": name},
                )
            )
        seen.add(key)
    return errors


def validate_root_manifest(manifest: RootManifest) -> list[StructuredError]:
    """Validate pinned root manifest before graph collection."""
    errors: list[StructuredError] = []
    if not manifest.manifest_id.strip():
        errors.append(
            StructuredError(
                code="INVALID_MANIFEST_ID",
                stage="input_validation",
                message="RootManifest.manifest_id must not be empty.",
            )
        )
    if not manifest.roots:
        errors.append(
            StructuredError(
                code="EMPTY_ROOT_MANIFEST",
                stage="input_validation",
                message="RootManifest.roots must contain at least one entry.",
            )
        )
        return errors

    seen_roots: set[str] = set()
    for idx, root in enumerate(manifest.roots):
        if root.name in seen_roots:
            errors.append(
                StructuredError(
                    code="DUPLICATE_ROOT_ENTRY",
                    stage="input_validation",
                    message=f"Duplicate root entry for {root.name!r} in RootManifest.",
                    details={"index": idx, "name": root.name},
                )
            )
        seen_roots.add(root.name)
        if root.resolution_status == "pinned":
            if not root.resolved_version or not root.resolved_version.strip():
                errors.append(
                    StructuredError(
                        code="MISSING_PINNED_VERSION",
                        stage="input_validation",
                        message=f"Pinned root {root.name!r} is missing resolved_version.",
                        details={"index": idx, "name": root.name},
                    )
                )
            else:
                expected_id = canonical_package_id(root.name, root.resolved_version, root.ecosystem)
                if root.package_id != expected_id:
                    errors.append(
                        StructuredError(
                            code="MISMATCHED_ROOT_PACKAGE_ID",
                            stage="input_validation",
                            message=(
                                f"Pinned root {root.name!r} has package_id={root.package_id!r}, "
                                f"expected {expected_id!r}."
                            ),
                            details={"index": idx, "expected": expected_id, "actual": root.package_id},
                        )
                    )
    return errors


def validate_snapshot_directory(snapshot_dir: Path) -> list[StructuredError]:
    """Verify required input snapshot files exist and validate against schemas."""
    errors: list[StructuredError] = []
    required = ["snapshot_manifest.json", "root_manifest.json", "nodes.json", "edges.json"]
    for filename in required:
        path = snapshot_dir / filename
        if not path.is_file():
            errors.append(
                StructuredError(
                    code="MISSING_SNAPSHOT_FILE",
                    stage="input_validation",
                    message=f"Required snapshot artifact missing: {path}",
                    details={"file": filename},
                )
            )
    if errors:
        return errors

    try:
        SnapshotManifest.model_validate_json(
            (snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
        )
        root_manifest = RootManifest.model_validate_json(
            (snapshot_dir / "root_manifest.json").read_text(encoding="utf-8")
        )
        errors.extend(validate_root_manifest(root_manifest))
        nodes_payload = json.loads((snapshot_dir / "nodes.json").read_text(encoding="utf-8"))
        edges_payload = json.loads((snapshot_dir / "edges.json").read_text(encoding="utf-8"))
        for raw_node in nodes_payload.get("nodes", []):
            PackageNode.model_validate(raw_node)
        for raw_edge in edges_payload.get("edges", []):
            DependencyEdge.model_validate(raw_edge)
    except Exception as exc:
        errors.append(
            StructuredError(
                code="INVALID_SNAPSHOT_PAYLOAD",
                stage="input_validation",
                message=f"Failed to validate snapshot artifacts in {snapshot_dir}: {exc}",
            )
        )
    return errors


def build_criticality_export(
    *,
    nodes: Sequence[PackageNode],
    intelligence: DependencyIntelligenceResult,
) -> CriticalityExport:
    """Build criticality.json payload from Codex's DependencyIntelligenceResult."""
    node_map = {n.id: n for n in nodes}
    entries: list[PackageCriticalityEntry] = []
    for pkg in sorted(intelligence.packages, key=lambda p: p.entity_id):
        node = node_map.get(pkg.entity_id)
        blast = pkg.blast_radius
        ev_map: dict[tuple[str, str, datetime], IntelligenceEvidenceReference] = {}
        for aff in blast.affected_identities:
            for path in aff.paths:
                for ev in path.evidence_references:
                    key = (ev.source_url, ev.sha256, ev.observed_at)
                    existing = ev_map.get(key)
                    if existing is None:
                        ev_map[key] = ev.model_copy(deep=True)
                    else:
                        existing.root_ids = sorted(set(existing.root_ids) | set(ev.root_ids))
                        existing.edge_ids = sorted(set(existing.edge_ids) | set(ev.edge_ids))

        entries.append(
            PackageCriticalityEntry(
                entity_id=pkg.entity_id,
                canonical_name=pkg.canonical_name,
                version=pkg.version,
                is_seed=node.is_seed if node else False,
                observed_in_roots=sorted(node.observed_in_roots) if node else blast.root_contexts,
                root_contexts=blast.root_contexts,
                direct_dependent_count=pkg.direct_dependent_count,
                indirect_only_dependent_count=pkg.indirect_only_dependent_count,
                unique_total_dependent_count=pkg.unique_total_dependent_count,
                depth_breakdown=pkg.depth_breakdown,
                weighted_dependent_count=pkg.weighted_dependent_count,
                normalized_criticality=pkg.normalized_criticality,
                evidence_references=[
                    ev_map[k]
                    for k in sorted(ev_map, key=lambda item: (item[0], item[1], item[2].isoformat()))
                ],
                scope_warnings=blast.scope_warnings,
            )
        )

    return CriticalityExport(
        snapshot_id=intelligence.snapshot_id,
        computed_at=intelligence.computed_at,
        inputs_hash=intelligence.inputs_hash,
        normalization_d_max=intelligence.normalization_d_max,
        all_zero_normalization=intelligence.all_zero_normalization,
        count=len(entries),
        packages=entries,
        metric_records=intelligence.metric_records,
    )


def build_blast_radius_export(intelligence: DependencyIntelligenceResult) -> BlastRadiusExport:
    """Build blast_radius.json payload preserving all affected identities and shortest paths."""
    targets = sorted(
        [pkg.blast_radius for pkg in intelligence.packages],
        key=lambda b: b.target_entity_id,
    )
    return BlastRadiusExport(
        snapshot_id=intelligence.snapshot_id,
        computed_at=intelligence.computed_at,
        inputs_hash=intelligence.inputs_hash,
        count=len(targets),
        targets=targets,
    )


def build_repository_mapping_export(
    *,
    snapshot_id: str,
    created_at: datetime,
    nodes: Sequence[PackageNode],
    warnings: Sequence[CoverageWarning],
) -> PackageRepositoryMappingExport:
    """Build package_repository_mapping.json with provenance and unmapped warnings."""
    warn_by_pkg: dict[str, list[CoverageWarning]] = {}
    for w in warnings:
        if w.package_id and "GITHUB" in w.code:
            warn_by_pkg.setdefault(w.package_id, []).append(w)

    entries: list[PackageRepositoryMappingEntry] = []
    mapped_count = 0
    documented_count = 0
    inferred_count = 0
    unknown_count = 0
    for node in sorted(nodes, key=lambda n: n.id):
        gh = node.github_mapping
        canonical_repo = gh.canonical_repo if gh else None
        conf = gh.confidence if gh else "UNKNOWN"
        if canonical_repo:
            mapped_count += 1
        if conf == "DOCUMENTED":
            documented_count += 1
        elif conf == "INFERRED":
            inferred_count += 1
        else:
            unknown_count += 1
        entries.append(
            PackageRepositoryMappingEntry(
                entity_id=node.id,
                canonical_name=node.canonical_name,
                version=node.version,
                ecosystem=node.ecosystem,
                is_seed=node.is_seed,
                canonical_repo=canonical_repo,
                owner=gh.owner if gh else None,
                repo=gh.repo if gh else None,
                subpath=gh.subpath if gh else None,
                raw_url=gh.raw_url if gh else None,
                mapping_source=gh.mapping_source if gh else None,
                confidence=conf,
                candidate_urls=gh.candidate_urls if gh else [],
                evidence=sorted(node.evidence, key=lambda e: (e.source_url, e.sha256)),
                warnings=warn_by_pkg.get(node.id, []),
            )
        )

    return PackageRepositoryMappingExport(
        snapshot_id=snapshot_id,
        created_at=created_at,
        count=len(entries),
        mapped_count=mapped_count,
        unmapped_count=len(entries) - mapped_count,
        documented_count=documented_count,
        inferred_count=inferred_count,
        unknown_count=unknown_count,
        mappings=entries,
    )


def group_coverage_warnings(warnings: Sequence[CoverageWarning]) -> list[WarningGroupSummary]:
    """Group repeated warnings by (category, code, severity) for clean auditability."""
    buckets: dict[tuple[WarningCategory, str, Literal["info", "warning", "error"]], dict[str, Any]] = {}
    for w in warnings:
        cat = w.category or classify_warning_category(w.code, w.severity)
        key = (cat, w.code, w.severity)
        b = buckets.get(key)
        if b is None:
            b = {
                "count": 0,
                "sample_message": w.message,
                "pkg_ids": set(),
                "root_ids": set(),
            }
            buckets[key] = b
        b["count"] += 1
        if w.package_id:
            b["pkg_ids"].add(w.package_id)
        if w.root_id:
            b["root_ids"].add(w.root_id)

    order = {
        "actual_collection_failure": 0,
        "upstream_missing_or_unavailable": 1,
        "data_quality_notice": 2,
        "expected_scope_limitation": 3,
    }
    return [
        WarningGroupSummary(
            category=cat,
            code=code,
            severity=sev,
            count=data["count"],
            sample_message=data["sample_message"],
            affected_package_ids=sorted(data["pkg_ids"]),
            affected_root_ids=sorted(data["root_ids"]),
        )
        for (cat, code, sev), data in sorted(
            buckets.items(), key=lambda kv: (order.get(kv[0][0], 9), kv[0][1], kv[0][2])
        )
    ]


def build_cytoscape_elements(
    *,
    nodes: Sequence[PackageNode],
    edges: Sequence[DependencyEdge],
    intelligence: DependencyIntelligenceResult,
    root_id: str | None = None,
) -> CytoscapeGraphExport:
    """Export Cytoscape.js-ready nodes and root-scoped edges for Member 4."""
    pkg_intel = {p.entity_id: p for p in intelligence.packages}

    filtered_edges = [
        e for e in edges if root_id is None or e.root_id == root_id
    ]
    filtered_edges = sorted(
        filtered_edges,
        key=lambda e: (e.root_id, e.source_id, e.target_id, e.edge_id),
    )

    relevant_node_ids: set[str] | None = None
    if root_id is not None:
        relevant_node_ids = {root_id}
        for e in filtered_edges:
            relevant_node_ids.add(e.source_id)
            relevant_node_ids.add(e.target_id)

    cy_nodes: list[dict[str, Any]] = []
    root_ids_set: set[str] = set()
    for node in sorted(nodes, key=lambda n: n.id):
        root_ids_set.update(node.observed_in_roots)
        if relevant_node_ids is not None and node.id not in relevant_node_ids:
            if root_id not in node.observed_in_roots:
                continue
        pi = pkg_intel.get(node.id)
        crit = pi.normalized_criticality if pi else 0.0
        classes: list[str] = ["seed" if node.is_seed else "transitive"]
        if crit >= 0.7:
            classes.append("critical-high")
        elif crit >= 0.35:
            classes.append("critical-medium")
        else:
            classes.append("critical-low")
        if node.dependency_resolution_status in {"partial", "failed"}:
            classes.append(f"resolution-{node.dependency_resolution_status}")

        cy_nodes.append(
            {
                "data": {
                    "id": node.id,
                    "label": f"{node.canonical_name}@{node.version}",
                    "canonical_name": node.canonical_name,
                    "version": node.version,
                    "ecosystem": node.ecosystem,
                    "is_seed": node.is_seed,
                    "observed_in_roots": sorted(node.observed_in_roots),
                    "min_depth": node.min_depth,
                    "github_repo": node.github_mapping.canonical_repo if node.github_mapping else None,
                    "github_confidence": node.github_mapping.confidence if node.github_mapping else "UNKNOWN",
                    "direct_dependent_count": pi.direct_dependent_count if pi else 0,
                    "indirect_only_dependent_count": pi.indirect_only_dependent_count if pi else 0,
                    "unique_total_dependent_count": pi.unique_total_dependent_count if pi else 0,
                    "weighted_dependent_count": pi.weighted_dependent_count if pi else 0.0,
                    "normalized_criticality": crit,
                    "scoped_in_degree": node.scoped_in_degree,
                    "scoped_out_degree": node.scoped_out_degree,
                    "data_completeness": node.data_completeness,
                    "dependency_resolution_status": node.dependency_resolution_status,
                },
                "classes": " ".join(classes),
            }
        )

    cy_edges = [
        {
            "data": {
                "id": e.edge_id,
                "source": e.source_id,
                "target": e.target_id,
                "root_id": e.root_id,
                "requirement": e.requirement,
                "relation": e.relation,
                "target_relation_in_root": e.target_relation_in_root,
                "source_depth_in_root": e.source_depth_in_root,
                "target_depth_in_root": e.target_depth_in_root,
                "overall_label": e.overall_label,
                "evidence_url": e.evidence_url,
                "evidence_sha256": e.evidence_sha256,
            }
        }
        for e in filtered_edges
    ]

    return CytoscapeGraphExport(
        snapshot_id=intelligence.snapshot_id,
        inputs_hash=intelligence.inputs_hash,
        root_ids=sorted(root_ids_set),
        node_count=len(cy_nodes),
        edge_count=len(cy_edges),
        elements={"nodes": cy_nodes, "edges": cy_edges},
    )


def export_integrated_artifacts(
    *,
    collection: CollectionResult,
    intelligence: DependencyIntelligenceResult,
    output_dir: Path,
    include_html_preview: bool = False,
    structured_errors: Sequence[StructuredError] = (),
    lineage: dict[str, Any] | None = None,
) -> PipelineExecutionResult:
    """Export all ingestion, intelligence, Cytoscape, repository mapping, and manifest files."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    # 1. Ingestion artifacts (nodes.json, edges.json, global_counts.json, scoped_graph.json, snapshot_manifest.json, root_manifest.json)
    written.update(export_collection(collection, output_dir))

    # 2. Codex intelligence artifacts (dependency_intelligence.json, metric_records.json)
    written.update(write_intelligence_artifacts(intelligence, output_dir))

    # 3. Integrated team-schema exports
    criticality = build_criticality_export(nodes=collection.nodes, intelligence=intelligence)
    blast_radius = build_blast_radius_export(intelligence)
    repo_mapping = build_repository_mapping_export(
        snapshot_id=collection.snapshot_manifest.snapshot_id,
        created_at=collection.snapshot_manifest.created_at,
        nodes=collection.nodes,
        warnings=collection.snapshot_manifest.coverage_warnings,
    )
    cytoscape = build_cytoscape_elements(
        nodes=collection.nodes,
        edges=collection.edges,
        intelligence=intelligence,
    )

    crit_path = output_dir / "criticality.json"
    crit_path.write_text(deterministic_json(criticality), encoding="utf-8")
    written["criticality"] = crit_path

    blast_path = output_dir / "blast_radius.json"
    blast_path.write_text(deterministic_json(blast_radius), encoding="utf-8")
    written["blast_radius"] = blast_path

    repo_path = output_dir / "package_repository_mapping.json"
    repo_path.write_text(deterministic_json(repo_mapping), encoding="utf-8")
    written["package_repository_mapping"] = repo_path

    cy_path = output_dir / "cytoscape_elements.json"
    cy_path.write_text(deterministic_json(cytoscape), encoding="utf-8")
    written["cytoscape_elements"] = cy_path

    merged_warnings: dict[tuple[str, str | None, str | None, str], CoverageWarning] = {}
    for w in list(collection.snapshot_manifest.coverage_warnings) + list(intelligence.scope_warnings):
        merged_warnings[(w.code, w.package_id, w.root_id, w.message)] = w
    all_warnings = [
        merged_warnings[k]
        for k in sorted(merged_warnings, key=lambda item: (item[0], item[1] or "", item[2] or "", item[3]))
    ]

    if include_html_preview:
        preview_html = render_standalone_html_preview(
            snapshot_id=collection.snapshot_manifest.snapshot_id,
            inputs_hash=intelligence.inputs_hash,
            statistics=collection.snapshot_manifest.statistics.model_dump(mode="json"),
            criticality_packages=[p.model_dump(mode="json") for p in criticality.packages],
            blast_targets=[b.model_dump(mode="json") for b in blast_radius.targets],
            cytoscape_elements=cytoscape.model_dump(mode="json"),
            global_counts=[g.model_dump(mode="json") for g in collection.global_counts],
            coverage_warnings=[w.model_dump(mode="json") for w in all_warnings],
        )
        preview_path = output_dir / "preview.html"
        preview_path.write_text(preview_html, encoding="utf-8")
        written["preview_html"] = preview_path

    # Compute checksums for all written files prior to writing integration_manifest.json
    artifact_checksums: dict[str, ArtifactChecksum] = {}
    for key in sorted(written):
        path = written[key]
        raw_bytes = path.read_bytes()
        artifact_checksums[key] = ArtifactChecksum(
            path=path.name,
            sha256=sha256_bytes(raw_bytes),
            bytes=len(raw_bytes),
        )

    stats = collection.snapshot_manifest.statistics.model_dump(mode="json")
    stats.update(
        {
            "normalization_d_max": intelligence.normalization_d_max,
            "all_zero_normalization": intelligence.all_zero_normalization,
            "metric_records_count": len(intelligence.metric_records),
            "cytoscape_nodes": cytoscape.node_count,
            "cytoscape_edges": cytoscape.edge_count,
            "merged_warnings_count": len(all_warnings),
        }
    )

    integration_manifest = IntegrationManifest(
        snapshot_id=collection.snapshot_manifest.snapshot_id,
        inputs_hash=intelligence.inputs_hash,
        created_at=collection.snapshot_manifest.created_at,
        computed_at=intelligence.computed_at,
        is_synthetic=collection.snapshot_manifest.is_synthetic,
        root_manifest_path=collection.snapshot_manifest.root_manifest_path,
        artifacts=artifact_checksums,
        statistics=stats,
        lineage=dict(lineage) if lineage else {},
        team_schema_alignment={
            "Entity": "nodes.json[].{id, type, canonical_name, ecosystem, version}",
            "Edge": "edges.json[].{edge_id, root_id, source_id, target_id, relation, requirement, transaction_label, ownership_label, funding_label, overall_label, evidence_url, evidence_sha256, raw_response_ref, observed_at}",
            "Metric": "criticality.json.metric_records[] & metric_records.json[].{entity_id, component_name, value_low, value_high, method_version, inputs_hash, computed_at, ecosystem_wide_upper_bound}",
            "GlobalCounts": "global_counts.json (strictly separate from scoped graph data)",
        },
        warning_groups=group_coverage_warnings(all_warnings),
        coverage_warnings=all_warnings,
        structured_errors=list(structured_errors),
    )

    manifest_path = output_dir / "integration_manifest.json"
    manifest_path.write_text(deterministic_json(integration_manifest), encoding="utf-8")
    written["integration_manifest"] = manifest_path

    return PipelineExecutionResult(
        integration_manifest=integration_manifest,
        criticality=criticality,
        blast_radius=blast_radius,
        repository_mapping=repo_mapping,
        cytoscape=cytoscape,
        global_counts=list(collection.global_counts),
        written_files={k: str(v) for k, v in sorted(written.items())},
    )


def _load_collection_from_snapshot_dir(snapshot_dir: Path) -> CollectionResult:
    """Rehydrate a CollectionResult from an existing snapshot directory without network calls."""
    import networkx as nx

    errors = validate_snapshot_directory(snapshot_dir)
    if errors:
        raise PipelineValidationError(errors)

    manifest = SnapshotManifest.model_validate_json(
        (snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    root_manifest = RootManifest.model_validate_json(
        (snapshot_dir / "root_manifest.json").read_text(encoding="utf-8")
    )
    nodes_raw = json.loads((snapshot_dir / "nodes.json").read_text(encoding="utf-8"))
    edges_raw = json.loads((snapshot_dir / "edges.json").read_text(encoding="utf-8"))

    nodes = sorted(
        [PackageNode.model_validate(n) for n in nodes_raw.get("nodes", [])],
        key=lambda n: n.id,
    )
    edges = sorted(
        [DependencyEdge.model_validate(e) for e in edges_raw.get("edges", [])],
        key=lambda e: (e.root_id, e.source_id, e.target_id, e.from_node_index, e.to_node_index, e.edge_id),
    )

    global_counts: list[GlobalDependentCountRecord] = []
    gc_path = snapshot_dir / "global_counts.json"
    if gc_path.is_file():
        gc_raw = json.loads(gc_path.read_text(encoding="utf-8"))
        global_counts = [
            GlobalDependentCountRecord.model_validate(g) for g in gc_raw.get("records", [])
        ]

    graph = nx.DiGraph()
    for node in nodes:
        graph.add_node(
            node.id,
            canonical_name=node.canonical_name,
            version=node.version,
            is_seed=node.is_seed,
            min_depth=node.min_depth,
            installation_occurrences_count=node.installation_occurrences_count,
            scoped_in_degree=node.scoped_in_degree,
            scoped_out_degree=node.scoped_out_degree,
            observed_in_roots=node.observed_in_roots,
            github_repo=node.github_mapping.canonical_repo if node.github_mapping else None,
        )
    for edge in edges:
        ctx = {
            "root_id": edge.root_id,
            "dependency_type": edge.dependency_type,
            "declared_alias": edge.declared_alias,
            "requirement": edge.requirement,
            "from_node_index": edge.from_node_index,
            "to_node_index": edge.to_node_index,
            "source_occurrence_id": edge.source_occurrence_id,
            "target_occurrence_id": edge.target_occurrence_id,
            "target_relation_in_root": edge.target_relation_in_root,
        }
        if graph.has_edge(edge.source_id, edge.target_id):
            graph[edge.source_id][edge.target_id]["contexts"].append(ctx)
        else:
            graph.add_edge(edge.source_id, edge.target_id, relation="depends_on", contexts=[ctx])

    return CollectionResult(
        snapshot_manifest=manifest,
        root_manifest=root_manifest,
        nodes=nodes,
        edges=edges,
        global_counts=global_counts,
        graph=graph,
    )


def validate_published_snapshot(
    snapshot_dir: Path,
    *,
    verify_checksums: bool = True,
) -> list[StructuredError]:
    """Validate snapshot schemas, checksums, and edge->evidence referential integrity."""
    errors = list(validate_snapshot_directory(snapshot_dir))
    if errors:
        return errors

    im_path = snapshot_dir / "integration_manifest.json"
    if not im_path.is_file():
        errors.append(
            StructuredError(
                code="MISSING_INTEGRATION_MANIFEST",
                stage="export",
                message=f"Required integration_manifest.json missing in {snapshot_dir}",
            )
        )
        return errors

    try:
        im = IntegrationManifest.model_validate_json(im_path.read_text(encoding="utf-8"))
        sm = SnapshotManifest.model_validate_json(
            (snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
        )
        nodes_raw = json.loads((snapshot_dir / "nodes.json").read_text(encoding="utf-8"))
        edges_raw = json.loads((snapshot_dir / "edges.json").read_text(encoding="utf-8"))
        nodes = [PackageNode.model_validate(n) for n in nodes_raw.get("nodes", [])]
        edges = [DependencyEdge.model_validate(e) for e in edges_raw.get("edges", [])]

        CriticalityExport.model_validate_json(
            (snapshot_dir / "criticality.json").read_text(encoding="utf-8")
        )
        BlastRadiusExport.model_validate_json(
            (snapshot_dir / "blast_radius.json").read_text(encoding="utf-8")
        )
        PackageRepositoryMappingExport.model_validate_json(
            (snapshot_dir / "package_repository_mapping.json").read_text(encoding="utf-8")
        )
        CytoscapeGraphExport.model_validate_json(
            (snapshot_dir / "cytoscape_elements.json").read_text(encoding="utf-8")
        )
    except Exception as exc:
        errors.append(
            StructuredError(
                code="INVALID_EXPORTED_ARTIFACT",
                stage="export",
                message=f"Failed schema validation in {snapshot_dir}: {exc}",
            )
        )
        return errors

    if verify_checksums:
        for key, checksum in im.artifacts.items():
            target = snapshot_dir / checksum.path
            if not target.is_file():
                errors.append(
                    StructuredError(
                        code="MISSING_ARTIFACT_FILE",
                        stage="export",
                        message=f"Artifact {key} ({checksum.path}) missing in {snapshot_dir}",
                    )
                )
                continue
            raw_bytes = target.read_bytes()
            actual_sha = sha256_bytes(raw_bytes)
            if actual_sha != checksum.sha256 or len(raw_bytes) != checksum.bytes:
                errors.append(
                    StructuredError(
                        code="ARTIFACT_CHECKSUM_MISMATCH",
                        stage="export",
                        message=(
                            f"Checksum mismatch for {checksum.path} in {snapshot_dir}: "
                            f"expected=({checksum.sha256}, {checksum.bytes}), "
                            f"actual=({actual_sha}, {len(raw_bytes)})"
                        ),
                    )
                )

    node_ids = {n.id for n in nodes}
    ev_pairs = {(ev.source_url, ev.sha256) for ev in sm.evidence_index}
    for edge in edges:
        if edge.source_id not in node_ids or edge.target_id not in node_ids:
            errors.append(
                StructuredError(
                    code="DANGLING_EDGE_NODE",
                    stage="export",
                    message=f"Edge {edge.edge_id} references missing node ({edge.source_id} -> {edge.target_id}).",
                )
            )
            break
        if (edge.evidence_url, edge.evidence_sha256) not in ev_pairs:
            errors.append(
                StructuredError(
                    code="DANGLING_EDGE_EVIDENCE",
                    stage="export",
                    message=(
                        f"Edge {edge.edge_id} references evidence ({edge.evidence_url}, {edge.evidence_sha256}) "
                        "not present in snapshot_manifest.evidence_index."
                    ),
                )
            )
            break
    return errors


def _build_incremental_reuse(
    base_snapshot_dir: Path,
) -> dict[str, IncrementalRootData]:
    """Load reusable ok root subgraphs and exact original provenance from a prior validated snapshot."""
    errors = validate_snapshot_directory(base_snapshot_dir)
    if errors:
        raise PipelineValidationError(errors)

    sm = SnapshotManifest.model_validate_json(
        (base_snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    rm = RootManifest.model_validate_json(
        (base_snapshot_dir / "root_manifest.json").read_text(encoding="utf-8")
    )
    nodes_raw = json.loads((base_snapshot_dir / "nodes.json").read_text(encoding="utf-8"))
    edges_raw = json.loads((base_snapshot_dir / "edges.json").read_text(encoding="utf-8"))
    nodes = [PackageNode.model_validate(n) for n in nodes_raw.get("nodes", [])]
    edges = [DependencyEdge.model_validate(e) for e in edges_raw.get("edges", [])]

    ev_by_pair: dict[tuple[str, str], EvidenceRef] = {
        (ev.source_url, ev.sha256): ev for ev in sm.evidence_index
    }
    roots_by_pkg_id = {r.package_id: r for r in rm.roots if r.package_id}
    nodes_by_id = {n.id: n for n in nodes}

    reuse_map: dict[str, IncrementalRootData] = {}
    for pinned_id in sorted(roots_by_pkg_id):
        root_entry = roots_by_pkg_id[pinned_id]
        if root_entry.resolution_status != "pinned" or not root_entry.resolved_version:
            continue
        analyzed_ver = root_entry.analyzed_version or root_entry.resolved_version
        analyzed_id = canonical_package_id(root_entry.name, analyzed_ver, root_entry.ecosystem)
        root_node = nodes_by_id.get(analyzed_id) or nodes_by_id.get(pinned_id)
        if (
            root_node is None
            or not root_node.is_seed
            or root_node.dependency_resolution_status != "ok"
            or root_node.data_completeness == "minimal"
        ):
            continue

        root_keys = {pinned_id, analyzed_id}
        r_nodes = [n for n in nodes if any(rk in n.observed_in_roots for rk in root_keys)]
        r_edges = [e for e in edges if e.root_id in root_keys]

        collected_ev: list[EvidenceRef] = list(root_entry.evidence)
        for rn in r_nodes:
            collected_ev.extend(rn.evidence)
        for re in r_edges:
            matched_ev = ev_by_pair.get((re.evidence_url, re.evidence_sha256))
            if matched_ev is not None:
                collected_ev.append(matched_ev)
            elif re.evidence_url and re.evidence_sha256:
                collected_ev.append(
                    EvidenceRef(
                        source_url=re.evidence_url,
                        fetched_at=re.observed_at,
                        sha256=re.evidence_sha256,
                        status_code=200,
                        from_cache=True,
                        raw_response_ref=re.raw_response_ref,
                        envelope_id=re.evidence_envelope_id,
                    )
                )

        reuse_map[pinned_id] = IncrementalRootData(
            root_entry=root_entry,
            nodes=r_nodes,
            edges=r_edges,
            evidence=collected_ev,
            reused_from_snapshot_id=root_entry.reused_from_snapshot_id or sm.snapshot_id,
            resolution_tier=root_entry.resolution_tier or "deps_dev_exact",
            analyzed_version=analyzed_ver,
        )
    return reuse_map


def _promote_staged_snapshot(
    staging_dir: Path,
    output_dir: Path,
    history_dir: Path | None,
    snapshot_id: str,
) -> None:
    """Validate staged directory, archive to immutable history, then atomically replace output_dir."""
    validation_errors = validate_published_snapshot(staging_dir, verify_checksums=True)
    if validation_errors:
        raise PipelineValidationError(validation_errors)

    if history_dir is not None:
        history_dir.mkdir(parents=True, exist_ok=True)
        hist_target = history_dir / snapshot_id
        if hist_target.exists():
            raise PipelineValidationError(
                [
                    StructuredError(
                        code="IMMUTABLE_SNAPSHOT_EXISTS",
                        stage="export",
                        message=(
                            f"Historical snapshot {snapshot_id!r} already exists at "
                            f"{hist_target}; refusing to overwrite immutable history."
                        ),
                    )
                ]
            )
        hist_stage = Path(
            tempfile.mkdtemp(prefix=f".hist_{snapshot_id}_", dir=str(history_dir))
        )
        try:
            shutil.copytree(staging_dir, hist_stage, dirs_exist_ok=True)
            os.replace(hist_stage, hist_target)
        except Exception:
            if hist_stage.exists():
                shutil.rmtree(hist_stage, ignore_errors=True)
            raise

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    backup_dir: Path | None = None
    if output_dir.exists():
        backup_dir = output_dir.parent / f".backup_{output_dir.name}_{uuid.uuid4().hex[:8]}"
        os.replace(output_dir, backup_dir)
    try:
        os.replace(staging_dir, output_dir)
    except Exception:
        if backup_dir is not None and backup_dir.exists() and not output_dir.exists():
            os.replace(backup_dir, output_dir)
        raise
    else:
        if backup_dir is not None and backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)


def run_pipeline(
    *,
    settings: Settings | None = None,
    manifest_path: Path | None = None,
    snapshot_dir: Path | None = None,
    seeds_file: Path | None = None,
    seed_config: SeedSetConfig | None = None,
    output_dir: Path,
    snapshot_id: str | None = None,
    computed_at: datetime | None = None,
    v3alpha_scope: Literal["roots", "all", "none"] = "roots",
    include_html_preview: bool = True,
    is_synthetic: bool = False,
    incremental_base_dir: Path | None = None,
    history_dir: Path | None = None,
    max_paths_per_identity: int | None = None,
    supersedes_snapshot_id: str | None = None,
    on_progress: Any | None = None,
    transport: Any | None = None,
) -> PipelineExecutionResult:
    """Execute the full end-to-end Feature 3 pipeline with staged atomic publishing."""
    cfg = settings or Settings.from_env()
    path_cap = max_paths_per_identity if max_paths_per_identity is not None else cfg.max_paths_per_pair
    if snapshot_dir is not None and manifest_path is not None:
        raise PipelineValidationError(
            [
                StructuredError(
                    code="CONFLICTING_PIPELINE_INPUTS",
                    stage="input_validation",
                    message="Specify either snapshot_dir or manifest_path, not both.",
                )
            ]
        )
    effective_ts = computed_at or datetime.now(timezone.utc)
    if effective_ts.tzinfo is None:
        effective_ts = effective_ts.replace(tzinfo=timezone.utc)
    effective_ts = effective_ts.astimezone(timezone.utc)

    predicted_snapshot_id = snapshot_id or f"snapshot-{effective_ts.strftime('%Y%m%dT%H%M%SZ')}"
    if history_dir is not None and (history_dir / predicted_snapshot_id).exists():
        raise PipelineValidationError(
            [
                StructuredError(
                    code="IMMUTABLE_SNAPSHOT_EXISTS",
                    stage="input_validation",
                    message=(
                        f"Historical snapshot {predicted_snapshot_id!r} already exists at "
                        f"{history_dir / predicted_snapshot_id}; refusing to overwrite immutable history."
                    ),
                )
            ]
        )

    lineage: dict[str, Any] = {}
    if supersedes_snapshot_id:
        lineage["supersedes_snapshot_id"] = supersedes_snapshot_id
    if incremental_base_dir is not None:
        lineage["incremental_base_dir"] = str(incremental_base_dir)

    if snapshot_dir is not None:
        collection = _load_collection_from_snapshot_dir(snapshot_dir)
        if snapshot_id:
            collection.snapshot_manifest.snapshot_id = snapshot_id
        collection.snapshot_manifest.is_synthetic = (
            collection.snapshot_manifest.is_synthetic or is_synthetic
        )
        intelligence = analyze_snapshot(
            collection.nodes,
            collection.edges,
            collection.snapshot_manifest.snapshot_id,
            computed_at=computed_at or collection.snapshot_manifest.created_at,
            max_paths_per_identity=path_cap,
        )
    else:
        incremental_reuse = (
            _build_incremental_reuse(incremental_base_dir)
            if incremental_base_dir is not None
            else None
        )

        cache = RawResponseCache(
            cache_dir=cfg.cache_dir,
            mode=cfg.cache_mode,
            blobs_dir=cfg.blobs_dir,
            default_ttl_seconds=cfg.cache_ttl_seconds,
        )
        http = ResilientHttpClient(settings=cfg, cache=cache, transport=transport)
        deps_dev = DepsDevClient(
            http=http,
            base_url=cfg.deps_dev_base_url,
            enable_v3alpha_dependents=cfg.enable_v3alpha_dependents and v3alpha_scope != "none",
            mutable_ttl_seconds=cfg.cache_ttl_seconds,
            immutable_ttl_seconds=cfg.immutable_cache_ttl_seconds,
        )
        npm_reg = NpmRegistryClient(
            http=http,
            base_url=cfg.npm_registry_base_url,
            mutable_ttl_seconds=cfg.cache_ttl_seconds,
            immutable_ttl_seconds=cfg.immutable_cache_ttl_seconds,
        )
        npm_lockfile = NpmLockfileResolver(
            cache=cache,
            timeout_seconds=cfg.npm_lockfile_timeout_seconds,
            enabled=cfg.enable_npm_lockfile_fallback,
        )
        mapper = DependencyMapper(
            settings=cfg,
            deps_dev=deps_dev,
            npm_registry=npm_reg,
            npm_lockfile=npm_lockfile,
        )

        with http:
            if manifest_path is not None:
                if not manifest_path.is_file():
                    raise PipelineValidationError(
                        [
                            StructuredError(
                                code="MISSING_ROOT_MANIFEST",
                                stage="input_validation",
                                message=f"Root manifest file not found: {manifest_path}",
                            )
                        ]
                    )
                try:
                    root_manifest = RootManifest.model_validate_json(
                        manifest_path.read_text(encoding="utf-8")
                    )
                except Exception as exc:
                    raise PipelineValidationError(
                        [
                            StructuredError(
                                code="INVALID_ROOT_MANIFEST",
                                stage="input_validation",
                                message=f"Could not parse root manifest {manifest_path}: {exc}",
                            )
                        ]
                    ) from exc
                errors = validate_root_manifest(root_manifest)
                if errors:
                    raise PipelineValidationError(errors)
                manifest_ref = os.path.relpath(manifest_path, start=Path.cwd())
            else:
                if seed_config is None:
                    target_seeds = seeds_file or Path("seeds/default_seeds.json")
                    if not target_seeds.is_file():
                        raise PipelineValidationError(
                            [
                                StructuredError(
                                    code="MISSING_SEEDS_FILE",
                                    stage="input_validation",
                                    message=f"Seeds file not found: {target_seeds}",
                                )
                            ]
                        )
                    try:
                        seed_config = SeedSetConfig.model_validate_json(
                            target_seeds.read_text(encoding="utf-8")
                        )
                    except Exception as exc:
                        raise PipelineValidationError(
                            [
                                StructuredError(
                                    code="INVALID_SEEDS_FILE",
                                    stage="input_validation",
                                    message=f"Could not parse seeds file {target_seeds}: {exc}",
                                )
                            ]
                        ) from exc

                errors = validate_seed_config(seed_config)
                if errors:
                    raise PipelineValidationError(errors)
                root_manifest = mapper.resolve_seeds(
                    seed_config,
                    resolved_at=effective_ts,
                    on_progress=on_progress,
                )
                manifest_ref = "root_manifest.json"

            collection = mapper.collect_snapshot(
                root_manifest,
                snapshot_id=snapshot_id,
                root_manifest_path=manifest_ref,
                v3alpha_scope=v3alpha_scope,
                is_synthetic=is_synthetic,
                collected_at=effective_ts,
                incremental_reuse=incremental_reuse,
                on_progress=on_progress,
            )

        intelligence = analyze_snapshot(
            collection.nodes,
            collection.edges,
            collection.snapshot_manifest.snapshot_id,
            computed_at=effective_ts,
            max_paths_per_identity=path_cap,
        )

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=f".staging_{output_dir.name}_", dir=str(output_dir.parent))
    )
    try:
        staged_res = export_integrated_artifacts(
            collection=collection,
            intelligence=intelligence,
            output_dir=staging_dir,
            include_html_preview=include_html_preview,
            lineage=lineage or None,
        )
        _promote_staged_snapshot(
            staging_dir=staging_dir,
            output_dir=output_dir,
            history_dir=history_dir,
            snapshot_id=staged_res.integration_manifest.snapshot_id,
        )
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

    final_written = {
        k: str(output_dir / Path(v).name) for k, v in staged_res.written_files.items()
    }
    return PipelineExecutionResult(
        integration_manifest=staged_res.integration_manifest,
        criticality=staged_res.criticality,
        blast_radius=staged_res.blast_radius,
        repository_mapping=staged_res.repository_mapping,
        cytoscape=staged_res.cytoscape,
        global_counts=staged_res.global_counts,
        written_files=final_written,
    )
