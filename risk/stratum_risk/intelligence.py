"""Dependency intelligence computed from normalized, root-scoped snapshot artifacts.

Edges are always oriented ``consumer -> dependency``.  Traversal is performed in
one root-resolution graph at a time; only completed observations are aggregated.
Consequently, no reported path can combine edges from incompatible resolutions.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

import networkx as nx
from pydantic import BaseModel, Field

from stratum_risk import INTELLIGENCE_METHOD_VERSION
from stratum_risk.models import CoverageWarning, DependencyEdge, PackageNode, SnapshotManifest


SNAPSHOT_SCOPE = "SCOPED_SEED_SNAPSHOT"


class IntelligenceEvidenceReference(BaseModel):
    """Stable pointer to source evidence supporting one or more graph edges."""

    source_url: str
    sha256: str
    observed_at: datetime
    root_ids: list[str] = Field(default_factory=list)
    edge_ids: list[str] = Field(default_factory=list)


class DependencyPath(BaseModel):
    """A shortest consumer-to-dependency path from exactly one root graph."""

    root_id: str
    depth: int
    package_ids: list[str]
    occurrence_ids: list[str] = Field(default_factory=list)
    edge_ids: list[str] = Field(default_factory=list)
    evidence_references: list[IntelligenceEvidenceReference] = Field(default_factory=list)


class AffectedIdentity(BaseModel):
    """Unique exact package-version identity exposed to a target dependency."""

    entity_id: str
    canonical_name: str
    version: str
    minimum_depth: int
    direct: bool
    observed_in_root_ids: list[str]
    paths: list[DependencyPath]
    total_shortest_paths_count: int = 0
    paths_truncated: bool = False


class BlastRadius(BaseModel):
    """Observed dependency exposure for one exact package-version target."""

    target_entity_id: str
    target_name: str
    target_version: str
    scope: str = SNAPSHOT_SCOPE
    root_contexts: list[str] = Field(default_factory=list)
    affected_identities: list[AffectedIdentity] = Field(default_factory=list)
    direct_dependent_count: int = 0
    indirect_only_dependent_count: int = 0
    unique_total_dependent_count: int = 0
    depth_breakdown: dict[str, int] = Field(default_factory=dict)
    weighted_dependent_count: float = 0.0
    exposure_only: bool = True
    actual_failure_observed: bool = False
    interpretation: str = (
        "Reachability shows dependency exposure only. It does not establish that the target "
        "or any dependent actually failed at runtime."
    )
    scope_warnings: list[CoverageWarning] = Field(default_factory=list)


class PackageIntelligence(BaseModel):
    """Blast-radius metrics and normalized criticality for one package version."""

    entity_id: str
    canonical_name: str
    version: str
    direct_dependent_count: int
    indirect_only_dependent_count: int
    unique_total_dependent_count: int
    depth_breakdown: dict[str, int]
    weighted_dependent_count: float
    normalized_criticality: float
    blast_radius: BlastRadius


class MetricRecord(BaseModel):
    """Shared risk metric record suitable for API/database integration."""

    entity_id: str
    component_name: str
    value_low: int | float
    value_high: int | float | None
    method_version: str
    inputs_hash: str
    computed_at: datetime
    scope: str
    scope_root_ids: list[str] = Field(default_factory=list)
    evidence_references: list[IntelligenceEvidenceReference] = Field(default_factory=list)
    bounds_explanation: str
    ecosystem_wide_upper_bound: None = None


class DependencyIntelligenceResult(BaseModel):
    """Deterministically ordered dependency intelligence for one snapshot."""

    schema_version: str = "1.0.0"
    method_version: str = INTELLIGENCE_METHOD_VERSION
    snapshot_id: str
    computed_at: datetime
    inputs_hash: str
    scope: str = SNAPSHOT_SCOPE
    aggregation_rules: list[str]
    normalization_d_max: float
    all_zero_normalization: bool
    packages: list[PackageIntelligence]
    metric_records: list[MetricRecord]
    scope_warnings: list[CoverageWarning]
    global_counts_policy: str = (
        "deps.dev v3alpha global counts are not inputs to paths, scoped counts, weighted "
        "counts, or criticality. They remain separate and are never summed with snapshot data."
    )


def _as_nodes(nodes: Sequence[PackageNode | dict[str, Any]]) -> list[PackageNode]:
    return [node if isinstance(node, PackageNode) else PackageNode.model_validate(node) for node in nodes]


def _as_edges(edges: Sequence[DependencyEdge | dict[str, Any]]) -> list[DependencyEdge]:
    return [edge if isinstance(edge, DependencyEdge) else DependencyEdge.model_validate(edge) for edge in edges]


def _identity_from_id(entity_id: str) -> tuple[str, str]:
    remainder = entity_id.split(":", 1)[1] if ":" in entity_id else entity_id
    if "@" not in remainder:
        return remainder, ""
    return tuple(remainder.rsplit("@", 1))  # type: ignore[return-value]


def build_root_graphs(
    nodes: Sequence[PackageNode | dict[str, Any]],
    edges: Sequence[DependencyEdge | dict[str, Any]],
) -> dict[str, nx.DiGraph]:
    """Build deterministic consumer->dependency graphs separated by root context."""
    normalized_nodes = _as_nodes(nodes)
    normalized_edges = _as_edges(edges)
    root_ids: set[str] = {edge.root_id for edge in normalized_edges}
    for node in normalized_nodes:
        root_ids.update(node.observed_in_roots)
        root_ids.update(node.depth_by_root)

    graphs = {root_id: nx.DiGraph(root_id=root_id) for root_id in sorted(root_ids)}
    for node in sorted(normalized_nodes, key=lambda item: item.id):
        contexts = sorted(set(node.observed_in_roots) | set(node.depth_by_root))
        for root_id in contexts:
            graphs.setdefault(root_id, nx.DiGraph(root_id=root_id)).add_node(node.id)

    for edge in sorted(
        normalized_edges,
        key=lambda item: (
            item.root_id,
            item.source_id,
            item.target_id,
            item.from_node_index,
            item.to_node_index,
            item.edge_id,
        ),
    ):
        graph = graphs.setdefault(edge.root_id, nx.DiGraph(root_id=edge.root_id))
        graph.add_edge(edge.source_id, edge.target_id)
    return graphs


def reverse_reachability(graph: nx.DiGraph, target_entity_id: str) -> dict[str, int]:
    """Return shortest consumer-to-target distances, excluding the target itself."""
    if target_entity_id not in graph:
        return {}
    reverse_graph = graph.reverse(copy=False)
    distances = nx.single_source_shortest_path_length(reverse_graph, target_entity_id)
    return {entity_id: int(depth) for entity_id, depth in distances.items() if depth > 0}


def _build_occurrence_root_graphs(
    nodes: Sequence[PackageNode],
    edges: Sequence[DependencyEdge],
) -> dict[str, nx.DiGraph]:
    """Build occurrence-aware consumer->dependency DiGraphs separated by root context.

    Each node carries node attribute 'entity_id' mapping back to its canonical
    package-version identity. When edges omit occurrence IDs (legacy inputs),
    occurrence ID defaults to canonical entity_id.
    """
    root_ids: set[str] = {edge.root_id for edge in edges}
    for node in nodes:
        root_ids.update(node.observed_in_roots)
        root_ids.update(node.depth_by_root)

    graphs = {root_id: nx.DiGraph(root_id=root_id) for root_id in sorted(root_ids)}
    edges_by_root: dict[str, list[DependencyEdge]] = defaultdict(list)
    for edge in sorted(
        edges,
        key=lambda item: (
            item.root_id,
            item.source_id,
            item.target_id,
            item.from_node_index,
            item.to_node_index,
            item.edge_id,
        ),
    ):
        edges_by_root[edge.root_id].append(edge)
        graph = graphs.setdefault(edge.root_id, nx.DiGraph(root_id=edge.root_id))
        src_occ = edge.source_occurrence_id or edge.source_id
        dst_occ = edge.target_occurrence_id or edge.target_id
        graph.add_node(src_occ, entity_id=edge.source_id)
        graph.add_node(dst_occ, entity_id=edge.target_id)
        graph.add_edge(src_occ, dst_occ)

    for node in sorted(nodes, key=lambda item: item.id):
        contexts = sorted(set(node.observed_in_roots) | set(node.depth_by_root))
        for root_id in contexts:
            graph = graphs.setdefault(root_id, nx.DiGraph(root_id=root_id))
            has_entity = any(
                attrs.get("entity_id") == node.id for _, attrs in graph.nodes(data=True)
            )
            if not has_entity:
                graph.add_node(node.id, entity_id=node.id)
    return graphs


def _occurrence_edge_lookup(
    edges: Sequence[DependencyEdge],
) -> dict[tuple[str, str, str], list[DependencyEdge]]:
    lookup: dict[tuple[str, str, str], list[DependencyEdge]] = defaultdict(list)
    for edge in edges:
        src_occ = edge.source_occurrence_id or edge.source_id
        dst_occ = edge.target_occurrence_id or edge.target_id
        lookup[(edge.root_id, src_occ, dst_occ)].append(edge)
    for values in lookup.values():
        values.sort(key=lambda item: item.edge_id)
    return lookup


def _edge_lookup(edges: Sequence[DependencyEdge]) -> dict[tuple[str, str, str], list[DependencyEdge]]:
    lookup: dict[tuple[str, str, str], list[DependencyEdge]] = defaultdict(list)
    for edge in edges:
        lookup[(edge.root_id, edge.source_id, edge.target_id)].append(edge)
    for values in lookup.values():
        values.sort(key=lambda item: item.edge_id)
    return lookup


def _evidence_references(edges: Iterable[DependencyEdge]) -> list[IntelligenceEvidenceReference]:
    grouped: dict[tuple[str, str, datetime], dict[str, set[str]]] = {}
    for edge in edges:
        key = (edge.evidence_url, edge.evidence_sha256, edge.observed_at)
        bucket = grouped.setdefault(key, {"root_ids": set(), "edge_ids": set()})
        bucket["root_ids"].add(edge.root_id)
        bucket["edge_ids"].add(edge.edge_id)
    return [
        IntelligenceEvidenceReference(
            source_url=source_url,
            sha256=sha256,
            observed_at=observed_at,
            root_ids=sorted(values["root_ids"]),
            edge_ids=sorted(values["edge_ids"]),
        )
        for (source_url, sha256, observed_at), values in sorted(
            grouped.items(), key=lambda item: (item[0][0], item[0][1], item[0][2].isoformat())
        )
    ]


def _root_statuses(nodes: Sequence[PackageNode], root_ids: Iterable[str]) -> dict[str, str]:
    nodes_by_id = {node.id: node for node in nodes}
    return {
        root_id: (
            nodes_by_id[root_id].dependency_resolution_status
            if root_id in nodes_by_id
            else "unknown"
        )
        for root_id in sorted(set(root_ids))
    }


def _scope_warnings(
    target_id: str,
    root_contexts: Sequence[str],
    root_statuses: dict[str, str],
) -> list[CoverageWarning]:
    warnings: list[CoverageWarning] = []
    if not root_contexts:
        warnings.append(
            CoverageWarning(
                code="NO_ROOT_RESOLUTION_CONTEXT",
                severity="warning",
                package_id=target_id,
                message="The node has no root-resolution context; no dependency path was inferred.",
            )
        )
    for root_id in root_contexts:
        status = root_statuses.get(root_id, "unknown")
        if status != "ok":
            warnings.append(
                CoverageWarning(
                    code="INCOMPLETE_ROOT_GRAPH_SCOPE",
                    severity="warning",
                    package_id=target_id,
                    root_id=root_id,
                    message=(
                        f"Root graph {root_id} has resolution status {status!r}; reported "
                        "reachability is exact for materialized edges but may omit dependents."
                    ),
                )
            )
    warnings.append(
        CoverageWarning(
            code="ECOSYSTEM_UPPER_BOUND_UNKNOWN",
            severity="info",
            package_id=target_id,
            message=(
                "The snapshot is not an ecosystem census. Its ecosystem-wide dependent upper "
                "bound is unknown (null), and separate v3alpha counts are not used to infer it."
            ),
        )
    )
    return warnings


def _compute_blast_radius(
    nodes: Sequence[PackageNode],
    edges: Sequence[DependencyEdge],
    target_entity_id: str,
    occ_graphs: dict[str, nx.DiGraph],
    occ_edge_lookup: dict[tuple[str, str, str], list[DependencyEdge]],
    root_statuses: dict[str, str],
    *,
    max_paths_per_identity: int | None = None,
) -> BlastRadius:
    node_by_id = {node.id: node for node in nodes}
    target = node_by_id.get(target_entity_id)
    target_name, target_version = (
        (target.canonical_name, target.version)
        if target is not None
        else _identity_from_id(target_entity_id)
    )
    root_contexts = sorted(
        root_id
        for root_id, graph in occ_graphs.items()
        if any(attrs.get("entity_id") == target_entity_id for _, attrs in graph.nodes(data=True))
    )
    observations: dict[str, list[DependencyPath]] = defaultdict(list)

    for root_id in root_contexts:
        graph = occ_graphs[root_id]
        reverse_graph = graph.reverse(copy=False)
        target_occurrences = sorted(
            occ_id
            for occ_id, attrs in graph.nodes(data=True)
            if attrs.get("entity_id") == target_entity_id
        )
        for target_occ in target_occurrences:
            distances = nx.single_source_shortest_path_length(reverse_graph, target_occ)
            for consumer_occ, depth in sorted(distances.items(), key=lambda item: (item[1], item[0])):
                if depth <= 0:
                    continue
                consumer_entity = str(graph.nodes[consumer_occ].get("entity_id") or consumer_occ)
                if consumer_entity == target_entity_id:
                    continue
                raw_paths = sorted(
                    (tuple(path) for path in nx.all_shortest_paths(graph, consumer_occ, target_occ)),
                    key=lambda path: path,
                )
                for occ_path in raw_paths:
                    path_edges: list[DependencyEdge] = []
                    for src_occ, dst_occ in zip(occ_path, occ_path[1:]):
                        path_edges.extend(occ_edge_lookup.get((root_id, src_occ, dst_occ), []))
                    pkg_path = [
                        str(graph.nodes[occ].get("entity_id") or occ) for occ in occ_path
                    ]
                    observations[consumer_entity].append(
                        DependencyPath(
                            root_id=root_id,
                            depth=int(depth),
                            package_ids=pkg_path,
                            occurrence_ids=list(occ_path),
                            edge_ids=sorted({edge.edge_id for edge in path_edges}),
                            evidence_references=_evidence_references(path_edges),
                        )
                    )

    affected: list[AffectedIdentity] = []
    for consumer_id in sorted(observations):
        all_paths = sorted(
            observations[consumer_id],
            key=lambda item: (item.depth, item.root_id, tuple(item.package_ids), tuple(item.occurrence_ids)),
        )
        minimum_depth = min(path.depth for path in all_paths)
        total_paths = len(all_paths)
        truncated = False
        kept_paths = all_paths
        if max_paths_per_identity is not None and total_paths > max_paths_per_identity:
            kept_paths = all_paths[:max_paths_per_identity]
            truncated = True
        consumer = node_by_id.get(consumer_id)
        name, version = (
            (consumer.canonical_name, consumer.version)
            if consumer is not None
            else _identity_from_id(consumer_id)
        )
        affected.append(
            AffectedIdentity(
                entity_id=consumer_id,
                canonical_name=name,
                version=version,
                minimum_depth=minimum_depth,
                direct=minimum_depth == 1,
                observed_in_root_ids=sorted({path.root_id for path in all_paths}),
                paths=kept_paths,
                total_shortest_paths_count=total_paths,
                paths_truncated=truncated,
            )
        )

    affected.sort(key=lambda item: (item.minimum_depth, item.entity_id))
    depth_counts: dict[int, int] = defaultdict(int)
    for item in affected:
        depth_counts[item.minimum_depth] += 1
    weighted_count = sum(0.5 ** (item.minimum_depth - 1) for item in affected)
    direct_count = depth_counts.get(1, 0)
    return BlastRadius(
        target_entity_id=target_entity_id,
        target_name=target_name,
        target_version=target_version,
        root_contexts=root_contexts,
        affected_identities=affected,
        direct_dependent_count=direct_count,
        indirect_only_dependent_count=len(affected) - direct_count,
        unique_total_dependent_count=len(affected),
        depth_breakdown={str(depth): depth_counts[depth] for depth in sorted(depth_counts)},
        weighted_dependent_count=weighted_count,
        scope_warnings=_scope_warnings(target_entity_id, root_contexts, root_statuses),
    )


def compute_blast_radius(
    nodes: Sequence[PackageNode | dict[str, Any]],
    edges: Sequence[DependencyEdge | dict[str, Any]],
    target_entity_id: str,
    *,
    max_paths_per_identity: int | None = None,
) -> BlastRadius:
    """Public FastAPI-friendly blast-radius function for one exact target identity."""
    normalized_nodes = _as_nodes(nodes)
    normalized_edges = _as_edges(edges)
    occ_graphs = _build_occurrence_root_graphs(normalized_nodes, normalized_edges)
    return _compute_blast_radius(
        normalized_nodes,
        normalized_edges,
        target_entity_id,
        occ_graphs,
        _occurrence_edge_lookup(normalized_edges),
        _root_statuses(normalized_nodes, occ_graphs),
        max_paths_per_identity=max_paths_per_identity,
    )


def _inputs_hash(snapshot_id: str, nodes: Sequence[PackageNode], edges: Sequence[DependencyEdge]) -> str:
    payload = {
        "snapshot_id": snapshot_id,
        "nodes": [
            {
                "id": node.id,
                "observed_in_roots": sorted(node.observed_in_roots),
                "depth_by_root": {key: node.depth_by_root[key] for key in sorted(node.depth_by_root)},
                "dependency_resolution_status": node.dependency_resolution_status,
            }
            for node in sorted(nodes, key=lambda item: item.id)
        ],
        "edges": [
            {
                "edge_id": edge.edge_id,
                "root_id": edge.root_id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "dependency_type": edge.dependency_type,
                "from_node_index": edge.from_node_index,
                "to_node_index": edge.to_node_index,
                "source_occurrence_id": edge.source_occurrence_id,
                "target_occurrence_id": edge.target_occurrence_id,
                "evidence_url": edge.evidence_url,
                "evidence_sha256": edge.evidence_sha256,
            }
            for edge in sorted(edges, key=lambda item: (item.root_id, item.edge_id))
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _all_evidence(blast_radius: BlastRadius) -> list[IntelligenceEvidenceReference]:
    edges: dict[tuple[str, str, datetime], IntelligenceEvidenceReference] = {}
    for affected in blast_radius.affected_identities:
        for path in affected.paths:
            for evidence in path.evidence_references:
                key = (evidence.source_url, evidence.sha256, evidence.observed_at)
                current = edges.get(key)
                if current is None:
                    edges[key] = evidence.model_copy(deep=True)
                else:
                    current.root_ids = sorted(set(current.root_ids) | set(evidence.root_ids))
                    current.edge_ids = sorted(set(current.edge_ids) | set(evidence.edge_ids))
    return [edges[key] for key in sorted(edges, key=lambda item: (item[0], item[1], item[2].isoformat()))]


def _metric_records(
    packages: Sequence[PackageIntelligence],
    *,
    computed_at: datetime,
    inputs_hash: str,
) -> list[MetricRecord]:
    records: list[MetricRecord] = []
    base_explanation = (
        "Equal bounds are exact for the materialized, root-scoped snapshot graph only. "
        "They do not claim ecosystem completeness; the ecosystem-wide upper bound is unknown "
        "and remains null."
    )
    for package in packages:
        blast = package.blast_radius
        evidence = _all_evidence(blast)
        components: list[tuple[str, int | float]] = [
            ("dependency.direct_dependents", package.direct_dependent_count),
            ("dependency.indirect_only_dependents", package.indirect_only_dependent_count),
            ("dependency.unique_total_dependents", package.unique_total_dependent_count),
            ("dependency.weighted_dependents", package.weighted_dependent_count),
            ("dependency.normalized_criticality", package.normalized_criticality),
        ]
        components.extend(
            (f"dependency.depth.{depth}", count)
            for depth, count in sorted(
                package.depth_breakdown.items(), key=lambda item: int(item[0])
            )
        )
        for component_name, value in components:
            records.append(
                MetricRecord(
                    entity_id=package.entity_id,
                    component_name=component_name,
                    value_low=value,
                    value_high=value,
                    method_version=INTELLIGENCE_METHOD_VERSION,
                    inputs_hash=inputs_hash,
                    computed_at=computed_at,
                    scope=SNAPSHOT_SCOPE,
                    scope_root_ids=blast.root_contexts,
                    evidence_references=evidence,
                    bounds_explanation=base_explanation,
                )
            )
    return sorted(records, key=lambda item: (item.entity_id, item.component_name))


def analyze_snapshot(
    nodes: Sequence[PackageNode | dict[str, Any]],
    edges: Sequence[DependencyEdge | dict[str, Any]],
    snapshot_id: str,
    *,
    computed_at: datetime | None = None,
    max_paths_per_identity: int | None = None,
) -> DependencyIntelligenceResult:
    """Compute all dependency intelligence without consulting global count inputs."""
    normalized_nodes = _as_nodes(nodes)
    normalized_edges = _as_edges(edges)
    timestamp = computed_at or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    timestamp = timestamp.astimezone(timezone.utc)

    occ_graphs = _build_occurrence_root_graphs(normalized_nodes, normalized_edges)
    occ_edge_lookup = _occurrence_edge_lookup(normalized_edges)
    root_statuses = _root_statuses(normalized_nodes, occ_graphs)
    blasts = [
        _compute_blast_radius(
            normalized_nodes,
            normalized_edges,
            node.id,
            occ_graphs,
            occ_edge_lookup,
            root_statuses,
            max_paths_per_identity=max_paths_per_identity,
        )
        for node in sorted(normalized_nodes, key=lambda item: item.id)
    ]
    d_max = max((blast.weighted_dependent_count for blast in blasts), default=0.0)
    all_zero = d_max == 0.0
    packages = [
        PackageIntelligence(
            entity_id=blast.target_entity_id,
            canonical_name=blast.target_name,
            version=blast.target_version,
            direct_dependent_count=blast.direct_dependent_count,
            indirect_only_dependent_count=blast.indirect_only_dependent_count,
            unique_total_dependent_count=blast.unique_total_dependent_count,
            depth_breakdown=blast.depth_breakdown,
            weighted_dependent_count=blast.weighted_dependent_count,
            normalized_criticality=(
                0.0
                if all_zero
                else math.log1p(blast.weighted_dependent_count) / math.log1p(d_max)
            ),
            blast_radius=blast,
        )
        for blast in blasts
    ]
    inputs_hash = _inputs_hash(snapshot_id, normalized_nodes, normalized_edges)
    warnings_by_key: dict[tuple[str, str | None, str | None], CoverageWarning] = {}
    for blast in blasts:
        for warning in blast.scope_warnings:
            warnings_by_key[(warning.code, warning.package_id, warning.root_id)] = warning
    scope_warnings = [warnings_by_key[key] for key in sorted(warnings_by_key, key=str)]
    records = _metric_records(packages, computed_at=timestamp, inputs_hash=inputs_hash)
    return DependencyIntelligenceResult(
        snapshot_id=snapshot_id,
        computed_at=timestamp,
        inputs_hash=inputs_hash,
        aggregation_rules=[
            "Each root_id is analyzed as an independent consumer-to-dependency DiGraph.",
            "Paths never combine edges from different root-resolution contexts.",
            "A dependent identity is the exact ecosystem:name@version entity_id.",
            "Repeated identities are counted once at their minimum observed shortest depth.",
            "Direct means minimum depth 1; indirect-only means minimum depth 2 or greater.",
            "Depth breakdown and D use the same deduplicated minimum-depth identities.",
            "D = sum(0.5 ** (depth - 1)); C = log1p(D) / log1p(Dmax).",
            "When Dmax is zero, every normalized criticality value is defined as 0.",
            "All shortest paths are retained, each with its original root_id and evidence.",
        ],
        normalization_d_max=d_max,
        all_zero_normalization=all_zero,
        packages=packages,
        metric_records=records,
        scope_warnings=scope_warnings,
    )


def deterministic_json(value: BaseModel | dict[str, Any]) -> str:
    """Serialize with stable key and collection ordering supplied by this module."""
    payload = value.model_dump(mode="json") if isinstance(value, BaseModel) else value
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_intelligence_artifacts(
    result: DependencyIntelligenceResult,
    output_dir: Path,
) -> dict[str, Path]:
    """Write deterministic intelligence and flat metric-record artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    intelligence_path = output_dir / "dependency_intelligence.json"
    metrics_path = output_dir / "metric_records.json"
    intelligence_path.write_text(deterministic_json(result), encoding="utf-8")
    metrics_payload = {
        "schema_version": result.schema_version,
        "snapshot_id": result.snapshot_id,
        "method_version": result.method_version,
        "inputs_hash": result.inputs_hash,
        "computed_at": result.computed_at.isoformat().replace("+00:00", "Z"),
        "scope": result.scope,
        "count": len(result.metric_records),
        "records": [record.model_dump(mode="json") for record in result.metric_records],
    }
    metrics_path.write_text(deterministic_json(metrics_payload), encoding="utf-8")
    return {"dependency_intelligence": intelligence_path, "metric_records": metrics_path}


def analyze_snapshot_directory(
    snapshot_dir: Path,
    *,
    output_dir: Path | None = None,
    computed_at: datetime | None = None,
) -> tuple[DependencyIntelligenceResult, dict[str, Path]]:
    """Load existing ingestion artifacts, analyze them, and write intelligence outputs."""
    manifest = SnapshotManifest.model_validate_json(
        (snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    nodes_payload = json.loads((snapshot_dir / "nodes.json").read_text(encoding="utf-8"))
    edges_payload = json.loads((snapshot_dir / "edges.json").read_text(encoding="utf-8"))
    result = analyze_snapshot(
        nodes_payload.get("nodes", []),
        edges_payload.get("edges", []),
        manifest.snapshot_id,
        computed_at=computed_at,
    )
    written = write_intelligence_artifacts(result, output_dir or snapshot_dir)
    return result, written
