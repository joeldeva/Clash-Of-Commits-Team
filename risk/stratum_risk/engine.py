"""General-purpose dependency engine, snapshot comparison, and package/path queries."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Literal, Sequence

import networkx as nx
from pydantic import BaseModel, Field

from stratum_risk.config import Settings
from stratum_risk.integration import (
    CriticalityExport,
    PackageCriticalityEntry,
    PackageRepositoryMappingEntry,
    PackageRepositoryMappingExport,
    PipelineExecutionResult,
    build_cytoscape_elements,
    run_pipeline,
)
from stratum_risk.intelligence import (
    BlastRadius,
    DependencyPath,
    IntelligenceEvidenceReference,
    analyze_snapshot,
    build_root_graphs,
    compute_blast_radius,
    reverse_reachability,
)
from stratum_risk.models import (
    DependencyEdge,
    Ecosystem,
    PackageNode,
    SeedPackageSpec,
    SeedSetConfig,
    SnapshotManifest,
)


def parse_package_spec(raw: str, ecosystem: Ecosystem = "npm") -> SeedPackageSpec:
    """Parse 'name' or 'name@version' (including scoped npm names like '@noble/hashes@2.4.0')."""
    text = raw.strip()
    if not text:
        raise ValueError("Package specification must not be empty.")
    if ecosystem == "npm" and text.startswith("@"):
        slash_idx = text.find("/")
        if slash_idx == -1:
            raise ValueError(f"Invalid scoped npm package name: {raw!r}")
        at_idx = text.find("@", slash_idx)
        if at_idx != -1:
            return SeedPackageSpec(
                name=text[:at_idx],
                ecosystem=ecosystem,
                requested_version=text[at_idx + 1 :] or "latest",
                approval_status="user_supplied",
            )
        return SeedPackageSpec(
            name=text,
            ecosystem=ecosystem,
            requested_version="latest",
            approval_status="user_supplied",
        )
    if "@" in text:
        name, _, ver = text.partition("@")
        return SeedPackageSpec(
            name=name,
            ecosystem=ecosystem,
            requested_version=ver or "latest",
            approval_status="user_supplied",
        )
    return SeedPackageSpec(
        name=text,
        ecosystem=ecosystem,
        requested_version="latest",
        approval_status="user_supplied",
    )


class PackageSearchResult(BaseModel):
    """Result entry for package search inside a snapshot."""

    entity_id: str
    canonical_name: str
    version: str
    ecosystem: Ecosystem
    is_seed: bool
    observed_in_roots: list[str]
    github_repo: str | None = None
    github_confidence: str = "UNKNOWN"
    normalized_criticality: float | None = None
    data_completeness: str = "minimal"


class ForwardDependencyEntry(BaseModel):
    """A direct or transitive dependency reachable from a root/source package."""

    entity_id: str
    canonical_name: str
    version: str
    minimum_depth: int
    direct: bool
    requirements: list[str] = Field(default_factory=list)


class ForwardDependencyReport(BaseModel):
    """Direct and transitive dependency discovery report for a package."""

    root_id: str
    source_entity_id: str
    direct_dependencies: list[ForwardDependencyEntry]
    transitive_dependencies: list[ForwardDependencyEntry]
    total_unique_dependencies: int
    depth_breakdown: dict[str, int]


class ReverseDependencyReport(BaseModel):
    """Reverse dependency traversal summary for a target entity."""

    target_entity_id: str
    blast_radius: BlastRadius
    direct_dependents: list[str]
    indirect_only_dependents: list[str]
    root_contexts: list[str]


class PathInspectionReport(BaseModel):
    """All root-scoped shortest dependency paths between a source consumer and target dependency."""

    source_entity_id: str
    target_entity_id: str
    reachable: bool
    minimum_depth: int | None = None
    paths: list[DependencyPath] = Field(default_factory=list)


class CriticalityDelta(BaseModel):
    """Criticality score change between two snapshots for one package-version identity."""

    entity_id: str
    before_criticality: float | None
    after_criticality: float | None
    delta_criticality: float | None
    before_weighted: float | None
    after_weighted: float | None
    delta_weighted: float | None


class SnapshotDiffReport(BaseModel):
    """Deterministic comparison between two dependency snapshots."""

    schema_version: str = "1.0.0"
    before_snapshot_id: str
    after_snapshot_id: str
    before_inputs_hash: str | None = None
    after_inputs_hash: str | None = None
    added_roots: list[str] = Field(default_factory=list)
    removed_roots: list[str] = Field(default_factory=list)
    version_changed_roots: dict[str, dict[str, str | None]] = Field(default_factory=dict)
    added_nodes: list[str] = Field(default_factory=list)
    removed_nodes: list[str] = Field(default_factory=list)
    added_edges: list[str] = Field(default_factory=list)
    removed_edges: list[str] = Field(default_factory=list)
    criticality_changes: list[CriticalityDelta] = Field(default_factory=list)
    before_warnings_count: int = 0
    after_warnings_count: int = 0


def _load_nodes_edges(snapshot_dir: Path) -> tuple[SnapshotManifest, list[PackageNode], list[DependencyEdge]]:
    manifest = SnapshotManifest.model_validate_json(
        (snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    nodes_raw = json.loads((snapshot_dir / "nodes.json").read_text(encoding="utf-8"))
    edges_raw = json.loads((snapshot_dir / "edges.json").read_text(encoding="utf-8"))
    nodes = [PackageNode.model_validate(n) for n in nodes_raw.get("nodes", [])]
    edges = [DependencyEdge.model_validate(e) for e in edges_raw.get("edges", [])]
    return manifest, nodes, edges


def analyze_user_packages(
    packages: Sequence[str | SeedPackageSpec],
    *,
    output_dir: Path,
    settings: Settings | None = None,
    ecosystem: Ecosystem = "npm",
    snapshot_id: str | None = None,
    v3alpha_scope: Literal["roots", "all", "none"] = "roots",
    include_html_preview: bool = False,
    incremental_base_dir: Path | None = None,
    transport: Any | None = None,
) -> PipelineExecutionResult:
    """General-purpose entry point for single, multi-package, or custom snapshot analysis."""
    specs = [
        p if isinstance(p, SeedPackageSpec) else parse_package_spec(p, ecosystem=ecosystem)
        for p in packages
    ]
    seed_cfg = SeedSetConfig(
        ecosystem=ecosystem,
        target_expansion_note="User-supplied package analysis.",
        packages=specs,
    )
    return run_pipeline(
        settings=settings,
        seed_config=seed_cfg,
        output_dir=output_dir,
        snapshot_id=snapshot_id,
        v3alpha_scope=v3alpha_scope,
        include_html_preview=include_html_preview,
        incremental_base_dir=incremental_base_dir,
        transport=transport,
    )


def search_snapshot_packages(
    snapshot_dir: Path,
    query: str = "",
    *,
    ecosystem: Ecosystem | None = None,
    seeds_only: bool = False,
    limit: int = 50,
) -> list[PackageSearchResult]:
    """Search packages/versions inside an exported snapshot by substring."""
    _, nodes, _ = _load_nodes_edges(snapshot_dir)
    crit_path = snapshot_dir / "criticality.json"
    crit_map: dict[str, float] = {}
    if crit_path.is_file():
        crit = CriticalityExport.model_validate_json(crit_path.read_text(encoding="utf-8"))
        crit_map = {p.entity_id: p.normalized_criticality for p in crit.packages}

    q = query.strip().lower()
    matches: list[PackageSearchResult] = []
    for node in sorted(nodes, key=lambda n: n.id):
        if ecosystem and node.ecosystem != ecosystem:
            continue
        if seeds_only and not node.is_seed:
            continue
        if q and q not in node.id.lower() and q not in node.canonical_name.lower():
            continue
        matches.append(
            PackageSearchResult(
                entity_id=node.id,
                canonical_name=node.canonical_name,
                version=node.version,
                ecosystem=node.ecosystem,
                is_seed=node.is_seed,
                observed_in_roots=node.observed_in_roots,
                github_repo=node.github_mapping.canonical_repo if node.github_mapping else None,
                github_confidence=node.github_mapping.confidence if node.github_mapping else "UNKNOWN",
                normalized_criticality=crit_map.get(node.id),
                data_completeness=node.data_completeness,
            )
        )
    return matches[: max(0, limit)]


def discover_forward_dependencies(
    snapshot_dir: Path,
    source_entity_id: str,
    *,
    root_id: str | None = None,
) -> ForwardDependencyReport:
    """Discover direct and transitive dependencies for a source package within one root context."""
    _, nodes, edges = _load_nodes_edges(snapshot_dir)
    node_map = {n.id: n for n in nodes}
    if source_entity_id not in node_map:
        raise KeyError(f"Source package {source_entity_id!r} not found in {snapshot_dir}")

    graphs = build_root_graphs(nodes, edges)
    target_root = root_id or (
        source_entity_id
        if source_entity_id in graphs
        else (node_map[source_entity_id].observed_in_roots[0] if node_map[source_entity_id].observed_in_roots else "")
    )
    if not target_root or target_root not in graphs:
        raise KeyError(f"No root graph context found for {source_entity_id!r} (root_id={root_id!r})")

    graph = graphs[target_root]
    if source_entity_id not in graph:
        raise KeyError(f"{source_entity_id!r} is not present in root graph {target_root!r}")

    distances = nx.single_source_shortest_path_length(graph, source_entity_id)
    reqs_by_target: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.root_id == target_root and e.requirement:
            reqs_by_target[e.target_id].add(e.requirement)

    direct: list[ForwardDependencyEntry] = []
    transitive: list[ForwardDependencyEntry] = []
    depth_counts: dict[int, int] = defaultdict(int)

    for dep_id, depth in sorted(distances.items(), key=lambda kv: (kv[1], kv[0])):
        if depth <= 0:
            continue
        dep_node = node_map.get(dep_id)
        name = dep_node.canonical_name if dep_node else dep_id
        ver = dep_node.version if dep_node else ""
        entry = ForwardDependencyEntry(
            entity_id=dep_id,
            canonical_name=name,
            version=ver,
            minimum_depth=depth,
            direct=(depth == 1),
            requirements=sorted(reqs_by_target.get(dep_id, set())),
        )
        depth_counts[depth] += 1
        if depth == 1:
            direct.append(entry)
        else:
            transitive.append(entry)

    return ForwardDependencyReport(
        root_id=target_root,
        source_entity_id=source_entity_id,
        direct_dependencies=direct,
        transitive_dependencies=transitive,
        total_unique_dependencies=len(direct) + len(transitive),
        depth_breakdown={str(k): depth_counts[k] for k in sorted(depth_counts)},
    )


def get_reverse_dependencies_report(
    snapshot_dir: Path,
    target_entity_id: str,
) -> ReverseDependencyReport:
    """Perform root-context-isolated reverse dependency traversal for a target entity."""
    _, nodes, edges = _load_nodes_edges(snapshot_dir)
    if target_entity_id not in {n.id for n in nodes}:
        raise KeyError(f"Target package {target_entity_id!r} not found in {snapshot_dir}")
    blast = compute_blast_radius(nodes, edges, target_entity_id)
    direct = [a.entity_id for a in blast.affected_identities if a.direct]
    indirect = [a.entity_id for a in blast.affected_identities if not a.direct]
    return ReverseDependencyReport(
        target_entity_id=target_entity_id,
        blast_radius=blast,
        direct_dependents=direct,
        indirect_only_dependents=indirect,
        root_contexts=blast.root_contexts,
    )


def inspect_dependency_paths(
    snapshot_dir: Path,
    source_entity_id: str,
    target_entity_id: str,
) -> PathInspectionReport:
    """Inspect all root-scoped shortest dependency paths from source_entity_id to target_entity_id."""
    _, nodes, edges = _load_nodes_edges(snapshot_dir)
    node_ids = {n.id for n in nodes}
    if source_entity_id not in node_ids:
        raise KeyError(f"Source {source_entity_id!r} not found in {snapshot_dir}")
    if target_entity_id not in node_ids:
        raise KeyError(f"Target {target_entity_id!r} not found in {snapshot_dir}")

    blast = compute_blast_radius(nodes, edges, target_entity_id)
    for aff in blast.affected_identities:
        if aff.entity_id == source_entity_id:
            return PathInspectionReport(
                source_entity_id=source_entity_id,
                target_entity_id=target_entity_id,
                reachable=True,
                minimum_depth=aff.minimum_depth,
                paths=aff.paths,
            )
    return PathInspectionReport(
        source_entity_id=source_entity_id,
        target_entity_id=target_entity_id,
        reachable=False,
        minimum_depth=None,
        paths=[],
    )


def compare_snapshots(before_dir: Path, after_dir: Path) -> SnapshotDiffReport:
    """Compare two immutable snapshots for added/removed nodes, edges, and criticality deltas."""
    b_manifest, b_nodes, b_edges = _load_nodes_edges(before_dir)
    a_manifest, a_nodes, a_edges = _load_nodes_edges(after_dir)

    b_roots = {n.canonical_name: n.version for n in b_nodes if n.is_seed}
    a_roots = {n.canonical_name: n.version for n in a_nodes if n.is_seed}

    added_roots = sorted(set(a_roots) - set(b_roots))
    removed_roots = sorted(set(b_roots) - set(a_roots))
    version_changed = {
        name: {"before": b_roots[name], "after": a_roots[name]}
        for name in sorted(set(b_roots) & set(a_roots))
        if b_roots[name] != a_roots[name]
    }

    b_node_ids = {n.id for n in b_nodes}
    a_node_ids = {n.id for n in a_nodes}
    b_edge_keys = {f"{e.root_id}|{e.source_id}->{e.target_id}" for e in b_edges}
    a_edge_keys = {f"{e.root_id}|{e.source_id}->{e.target_id}" for e in a_edges}

    b_intel = analyze_snapshot(b_nodes, b_edges, b_manifest.snapshot_id, computed_at=b_manifest.created_at)
    a_intel = analyze_snapshot(a_nodes, a_edges, a_manifest.snapshot_id, computed_at=a_manifest.created_at)

    b_crit = {p.entity_id: p for p in b_intel.packages}
    a_crit = {p.entity_id: p for p in a_intel.packages}

    deltas: list[CriticalityDelta] = []
    for eid in sorted(set(b_crit) | set(a_crit)):
        bp = b_crit.get(eid)
        ap = a_crit.get(eid)
        bc = bp.normalized_criticality if bp else None
        ac = ap.normalized_criticality if ap else None
        bw = bp.weighted_dependent_count if bp else None
        aw = ap.weighted_dependent_count if ap else None
        dc = (ac - bc) if (ac is not None and bc is not None) else None
        dw = (aw - bw) if (aw is not None and bw is not None) else None
        if dc is None or abs(dc) > 1e-12 or (dw is not None and abs(dw) > 1e-12):
            deltas.append(
                CriticalityDelta(
                    entity_id=eid,
                    before_criticality=bc,
                    after_criticality=ac,
                    delta_criticality=dc,
                    before_weighted=bw,
                    after_weighted=aw,
                    delta_weighted=dw,
                )
            )
    deltas.sort(
        key=lambda d: (-(abs(d.delta_criticality or 0.0)), d.entity_id)
    )

    return SnapshotDiffReport(
        before_snapshot_id=b_manifest.snapshot_id,
        after_snapshot_id=a_manifest.snapshot_id,
        before_inputs_hash=b_intel.inputs_hash,
        after_inputs_hash=a_intel.inputs_hash,
        added_roots=added_roots,
        removed_roots=removed_roots,
        version_changed_roots=version_changed,
        added_nodes=sorted(a_node_ids - b_node_ids),
        removed_nodes=sorted(b_node_ids - a_node_ids),
        added_edges=sorted(a_edge_keys - b_edge_keys),
        removed_edges=sorted(b_edge_keys - a_edge_keys),
        criticality_changes=deltas,
        before_warnings_count=len(b_manifest.coverage_warnings),
        after_warnings_count=len(a_manifest.coverage_warnings),
    )
