"""Importable Python interfaces for STRATUM Members 1, 2, 3, and 4."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Sequence

from pydantic import BaseModel, Field

from stratum_risk.bundle import (
    PortableBundleManifest,
    export_portable_bundle,
    import_portable_bundle,
)
from stratum_risk.cache import RawResponseCache
from stratum_risk.config import Settings
from stratum_risk.engine import (
    ForwardDependencyReport,
    PackageSearchResult,
    PathInspectionReport,
    ReverseDependencyReport,
    SnapshotDiffReport,
    analyze_user_packages,
    compare_snapshots,
    discover_forward_dependencies,
    get_reverse_dependencies_report,
    inspect_dependency_paths,
    search_snapshot_packages,
)
from stratum_risk.integration import (
    BlastRadiusExport,
    CriticalityExport,
    CytoscapeGraphExport,
    IntegrationManifest,
    PackageCriticalityEntry,
    PackageRepositoryMappingExport,
    PipelineExecutionResult,
    PipelineValidationError,
    StructuredError,
    build_cytoscape_elements,
    run_pipeline,
)
from stratum_risk.intelligence import (
    BlastRadius,
    analyze_snapshot,
    compute_blast_radius,
)
from stratum_risk.models import (
    DependencyEdge,
    Ecosystem,
    EvidenceRef,
    PackageNode,
    RawCacheRecord,
    SnapshotManifest,
)


class PipelineRunRequest(BaseModel):
    """Typed request model for Member 4 / FastAPI pipeline triggers."""

    manifest_path: str | None = None
    snapshot_dir: str | None = None
    seeds_file: str | None = None
    packages: list[str] | None = None
    ecosystem: Ecosystem = "npm"
    output_dir: str
    history_dir: str | None = None
    incremental_base_dir: str | None = None
    snapshot_id: str | None = None
    computed_at: datetime | None = None
    cache_mode: Literal["read_write", "read_only", "refresh"] = "read_only"
    v3alpha_scope: Literal["roots", "all", "none"] = "roots"
    include_html_preview: bool = False


class PipelineRunResponse(BaseModel):
    """Typed response model returned by run_dependency_pipeline and refresh_snapshot."""

    ok: bool
    snapshot_id: str | None = None
    inputs_hash: str | None = None
    output_dir: str
    written_files: dict[str, str] = Field(default_factory=dict)
    statistics: dict[str, Any] = Field(default_factory=dict)
    errors: list[StructuredError] = Field(default_factory=list)


class BlastRadiusQueryRequest(BaseModel):
    """Typed request model for single-target blast radius queries."""

    snapshot_dir: str
    target_entity_id: str
    recompute: bool = False


class CytoscapeQueryRequest(BaseModel):
    """Typed request model for Cytoscape graph queries."""

    snapshot_dir: str
    root_id: str | None = None


class PackageSearchRequest(BaseModel):
    """Typed request model for package search."""

    snapshot_dir: str
    query: str = ""
    ecosystem: Ecosystem | None = None
    seeds_only: bool = False
    limit: int = 50


def _resolve_confined_path(
    raw_path: Path | str,
    *,
    allowed_root: Path | None = None,
) -> Path:
    """Resolve raw_path and confine it under STRATUM_ALLOWED_SNAPSHOT_ROOT when configured."""
    resolved = Path(raw_path).resolve()
    root = allowed_root if allowed_root is not None else Settings.from_env().allowed_snapshot_root
    if root is not None:
        base = root.resolve()
        if not resolved.is_relative_to(base):
            raise ValueError(
                f"Access denied: path {resolved} is outside allowed snapshot root {base}."
            )
    return resolved


def get_integration_manifest(snapshot_dir: Path | str) -> IntegrationManifest:
    """Load integration_manifest.json from an exported snapshot directory."""
    path = _resolve_confined_path(snapshot_dir) / "integration_manifest.json"
    return IntegrationManifest.model_validate_json(path.read_text(encoding="utf-8"))


def get_criticality_report(
    snapshot_dir: Path | str,
    entity_id: str | None = None,
) -> CriticalityExport | PackageCriticalityEntry:
    """Load criticality.json or a single exact package-version entry."""
    path = _resolve_confined_path(snapshot_dir) / "criticality.json"
    report = CriticalityExport.model_validate_json(path.read_text(encoding="utf-8"))
    if entity_id is None:
        return report
    for pkg in report.packages:
        if pkg.entity_id == entity_id:
            return pkg
    raise KeyError(f"Entity {entity_id!r} not found in {path}")


def get_criticality_rankings(
    snapshot_dir: Path | str,
    *,
    limit: int | None = None,
) -> list[PackageCriticalityEntry]:
    """Return packages ranked descending by normalized_criticality and weighted_dependent_count."""
    report = get_criticality_report(snapshot_dir)
    assert isinstance(report, CriticalityExport)
    ranked = sorted(
        report.packages,
        key=lambda p: (-p.normalized_criticality, -p.weighted_dependent_count, p.entity_id),
    )
    return ranked[:limit] if limit is not None else ranked


def get_blast_radius(
    snapshot_dir: Path | str,
    target_entity_id: str,
    *,
    recompute: bool = False,
) -> BlastRadius:
    """Return BlastRadius for one exact target entity_id (e.g., 'npm:@noble/hashes@2.4.0')."""
    snap = _resolve_confined_path(snapshot_dir)
    blast_path = snap / "blast_radius.json"
    if not recompute and blast_path.is_file():
        report = BlastRadiusExport.model_validate_json(blast_path.read_text(encoding="utf-8"))
        for target in report.targets:
            if target.target_entity_id == target_entity_id:
                return target
        raise KeyError(f"Target {target_entity_id!r} not found in {blast_path}")

    nodes_raw = json.loads((snap / "nodes.json").read_text(encoding="utf-8"))
    edges_raw = json.loads((snap / "edges.json").read_text(encoding="utf-8"))
    nodes = [PackageNode.model_validate(n) for n in nodes_raw.get("nodes", [])]
    edges = [DependencyEdge.model_validate(e) for e in edges_raw.get("edges", [])]
    if target_entity_id not in {n.id for n in nodes}:
        raise KeyError(f"Target {target_entity_id!r} not found in {snap / 'nodes.json'}")
    return compute_blast_radius(nodes, edges, target_entity_id)


def query_blast_radius(request: BlastRadiusQueryRequest) -> BlastRadius:
    """FastAPI-friendly wrapper around get_blast_radius."""
    return get_blast_radius(
        request.snapshot_dir,
        request.target_entity_id,
        recompute=request.recompute,
    )


def get_cytoscape_graph(
    snapshot_dir: Path | str,
    root_id: str | None = None,
) -> CytoscapeGraphExport:
    """Return Cytoscape-compatible graph elements, optionally filtered to one root_id."""
    snap = _resolve_confined_path(snapshot_dir)
    cy_path = snap / "cytoscape_elements.json"
    if root_id is None and cy_path.is_file():
        return CytoscapeGraphExport.model_validate_json(cy_path.read_text(encoding="utf-8"))

    manifest = SnapshotManifest.model_validate_json(
        (snap / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    nodes_raw = json.loads((snap / "nodes.json").read_text(encoding="utf-8"))
    edges_raw = json.loads((snap / "edges.json").read_text(encoding="utf-8"))
    nodes = [PackageNode.model_validate(n) for n in nodes_raw.get("nodes", [])]
    edges = [DependencyEdge.model_validate(e) for e in edges_raw.get("edges", [])]
    intelligence = analyze_snapshot(
        nodes, edges, manifest.snapshot_id, computed_at=manifest.created_at
    )
    return build_cytoscape_elements(
        nodes=nodes,
        edges=edges,
        intelligence=intelligence,
        root_id=root_id,
    )


def query_cytoscape_graph(request: CytoscapeQueryRequest) -> CytoscapeGraphExport:
    """FastAPI-friendly wrapper around get_cytoscape_graph."""
    return get_cytoscape_graph(request.snapshot_dir, root_id=request.root_id)


def search_packages(request: PackageSearchRequest) -> list[PackageSearchResult]:
    """Search packages inside an exported snapshot."""
    return search_snapshot_packages(
        _resolve_confined_path(request.snapshot_dir),
        request.query,
        ecosystem=request.ecosystem,
        seeds_only=request.seeds_only,
        limit=request.limit,
    )


def get_dependency_graph(
    snapshot_dir: Path | str,
    source_entity_id: str,
    *,
    root_id: str | None = None,
) -> ForwardDependencyReport:
    """Retrieve direct and transitive forward dependency graph for a package."""
    return discover_forward_dependencies(
        _resolve_confined_path(snapshot_dir),
        source_entity_id,
        root_id=root_id,
    )


def get_reverse_dependencies(
    snapshot_dir: Path | str,
    target_entity_id: str,
) -> ReverseDependencyReport:
    """Retrieve reverse dependency traversal and affected paths for a target."""
    return get_reverse_dependencies_report(
        _resolve_confined_path(snapshot_dir), target_entity_id
    )


def inspect_paths(
    snapshot_dir: Path | str,
    source_entity_id: str,
    target_entity_id: str,
) -> PathInspectionReport:
    """Inspect root-scoped shortest paths between two exact package identities."""
    return inspect_dependency_paths(
        _resolve_confined_path(snapshot_dir), source_entity_id, target_entity_id
    )


def get_repository_mappings(
    snapshot_dir: Path | str,
    *,
    confidence: Literal["DOCUMENTED", "INFERRED", "UNKNOWN"] | None = None,
) -> PackageRepositoryMappingExport:
    """Load package_repository_mapping.json, optionally filtered by confidence with accurate counts."""
    path = _resolve_confined_path(snapshot_dir) / "package_repository_mapping.json"
    report = PackageRepositoryMappingExport.model_validate_json(path.read_text(encoding="utf-8"))
    if confidence is None:
        return report
    filtered = [m for m in report.mappings if m.confidence == confidence]
    mapped = sum(1 for m in filtered if m.canonical_repo is not None)
    documented = sum(1 for m in filtered if m.confidence == "DOCUMENTED")
    inferred = sum(1 for m in filtered if m.confidence == "INFERRED")
    unknown = sum(1 for m in filtered if m.confidence == "UNKNOWN")
    return report.model_copy(
        update={
            "count": len(filtered),
            "mapped_count": mapped,
            "unmapped_count": len(filtered) - mapped,
            "documented_count": documented,
            "inferred_count": inferred,
            "unknown_count": unknown,
            "mappings": filtered,
        }
    )


def get_global_counts(snapshot_dir: Path | str) -> dict[str, Any]:
    """Load strictly separated global_counts.json (deps.dev v3alpha)."""
    path = _resolve_confined_path(snapshot_dir) / "global_counts.json"
    return json.loads(path.read_text(encoding="utf-8"))


def list_evidence_references(snapshot_dir: Path | str) -> list[EvidenceRef]:
    """List all raw API/lockfile evidence references recorded in snapshot_manifest.json."""
    sm = SnapshotManifest.model_validate_json(
        (_resolve_confined_path(snapshot_dir) / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    return sm.evidence_index


def get_evidence_record(
    source_url_or_sha256: str,
    *,
    cache_dir: Path | str | None = None,
) -> RawCacheRecord:
    """Retrieve a raw cached evidence record by source_url or SHA-256 blob hash."""
    settings = Settings.from_env()
    resolved_cache = (
        _resolve_confined_path(cache_dir)
        if cache_dir
        else settings.cache_dir
    )
    cache = RawResponseCache(
        cache_dir=resolved_cache,
        mode="read_only",
        blobs_dir=resolved_cache.parent / "blobs",
    )
    if source_url_or_sha256.startswith(("http://", "https://", "npm-lockfile://")):
        rec = cache.get(source_url_or_sha256)
        if rec is None:
            raise KeyError(f"Evidence not found in cache for URL: {source_url_or_sha256}")
        return rec
    env_rec = cache.read_envelope(source_url_or_sha256)
    if env_rec is not None:
        return env_rec
    blob = cache.read_blob(source_url_or_sha256)
    if blob is None:
        raise KeyError(f"Evidence blob not found for SHA-256 or envelope ID: {source_url_or_sha256}")
    return blob


def compare_snapshots_report(
    before_dir: Path | str,
    after_dir: Path | str,
) -> SnapshotDiffReport:
    """Compare two snapshots deterministically."""
    return compare_snapshots(
        _resolve_confined_path(before_dir),
        _resolve_confined_path(after_dir),
    )


def export_snapshot_bundle(
    snapshot_dir: Path | str,
    bundle_path: Path | str,
    *,
    cache_dir: Path | str | None = None,
) -> PortableBundleManifest:
    """Create a portable, sanitized .tar.gz bundle with raw evidence and checksums."""
    return export_portable_bundle(
        _resolve_confined_path(snapshot_dir),
        _resolve_confined_path(bundle_path),
        cache_dir=_resolve_confined_path(cache_dir) if cache_dir else None,
    )


def import_snapshot_bundle(
    bundle_path: Path | str,
    target_snapshot_dir: Path | str,
    *,
    target_cache_dir: Path | str | None = None,
) -> PortableBundleManifest:
    """Import and checksum-verify a portable snapshot bundle."""
    return import_portable_bundle(
        _resolve_confined_path(bundle_path),
        _resolve_confined_path(target_snapshot_dir),
        target_cache_dir=_resolve_confined_path(target_cache_dir) if target_cache_dir else None,
    )


def run_dependency_pipeline(request: PipelineRunRequest) -> PipelineRunResponse:
    """Run the full end-to-end dependency pipeline with structured error capture."""
    settings = Settings.from_env()
    settings.cache_mode = request.cache_mode
    try:
        resolved_out = _resolve_confined_path(
            request.output_dir, allowed_root=settings.allowed_snapshot_root
        )
        resolved_hist = (
            _resolve_confined_path(request.history_dir, allowed_root=settings.allowed_snapshot_root)
            if request.history_dir
            else None
        )
        resolved_inc = (
            _resolve_confined_path(
                request.incremental_base_dir, allowed_root=settings.allowed_snapshot_root
            )
            if request.incremental_base_dir
            else None
        )
        resolved_snap = (
            _resolve_confined_path(
                request.snapshot_dir, allowed_root=settings.allowed_snapshot_root
            )
            if request.snapshot_dir
            else None
        )
        resolved_manifest = (
            _resolve_confined_path(
                request.manifest_path, allowed_root=settings.allowed_snapshot_root
            )
            if request.manifest_path
            else None
        )
        resolved_seeds = (
            _resolve_confined_path(
                request.seeds_file, allowed_root=settings.allowed_snapshot_root
            )
            if request.seeds_file
            else None
        )
        if request.packages:
            res = analyze_user_packages(
                request.packages,
                output_dir=resolved_out,
                settings=settings,
                ecosystem=request.ecosystem,
                snapshot_id=request.snapshot_id,
                v3alpha_scope=request.v3alpha_scope,
                include_html_preview=request.include_html_preview,
                incremental_base_dir=resolved_inc,
            )
        else:
            res = run_pipeline(
                settings=settings,
                manifest_path=resolved_manifest,
                snapshot_dir=resolved_snap,
                seeds_file=resolved_seeds,
                output_dir=resolved_out,
                history_dir=resolved_hist,
                incremental_base_dir=resolved_inc,
                snapshot_id=request.snapshot_id,
                computed_at=request.computed_at,
                v3alpha_scope=request.v3alpha_scope,
                include_html_preview=request.include_html_preview,
            )
    except PipelineValidationError as exc:
        return PipelineRunResponse(
            ok=False,
            output_dir=request.output_dir,
            errors=exc.errors,
        )
    except Exception as exc:
        return PipelineRunResponse(
            ok=False,
            output_dir=request.output_dir,
            errors=[
                StructuredError(
                    code="PIPELINE_EXECUTION_FAILED",
                    stage="collection",
                    message=str(exc),
                )
            ],
        )

    return PipelineRunResponse(
        ok=True,
        snapshot_id=res.integration_manifest.snapshot_id,
        inputs_hash=res.integration_manifest.inputs_hash,
        output_dir=request.output_dir,
        written_files=res.written_files,
        statistics=res.integration_manifest.statistics,
        errors=res.integration_manifest.structured_errors,
    )


def refresh_snapshot(
    *,
    manifest_path: Path | str | None = None,
    seeds_file: Path | str | None = None,
    output_dir: Path | str = "data/snapshots/latest",
    history_dir: Path | str | None = "data/snapshots/history",
    incremental_base_dir: Path | str | None = None,
    mode: Literal["refresh", "read_write"] = "refresh",
) -> PipelineRunResponse:
    """On-demand snapshot refresh (full or incremental) archiving immutable history."""
    return run_dependency_pipeline(
        PipelineRunRequest(
            manifest_path=str(manifest_path) if manifest_path else None,
            seeds_file=str(seeds_file) if seeds_file else None,
            output_dir=str(output_dir),
            history_dir=str(history_dir) if history_dir else None,
            incremental_base_dir=str(incremental_base_dir) if incremental_base_dir else None,
            cache_mode=mode,
            include_html_preview=True,
        )
    )
