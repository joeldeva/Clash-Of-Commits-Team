"""Core Dependency Mapper orchestrator for STRATUM Feature 3."""

from __future__ import annotations

import hashlib
import logging
import platform
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Literal

import networkx as nx

from stratum_risk import METHOD_VERSION
from stratum_risk.clients.deps_dev import DepsDevClient
from stratum_risk.clients.npm_lockfile import NpmLockfileResolver
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.github_mapping import map_github_repository
from stratum_risk.models import (
    CoverageWarning,
    DependencyEdge,
    DependencyType,
    DepsDevDependenciesResponse,
    EvidenceRef,
    GlobalDependentCountRecord,
    PackageNode,
    PinnedRootEntry,
    ResolutionTier,
    RootManifest,
    SeedPackageSpec,
    SeedSetConfig,
    SnapshotManifest,
    SnapshotStatistics,
    canonical_package_id,
)

logger = logging.getLogger("stratum_risk.mapper")


@dataclass
class CollectionProgress:
    """Progress update emitted during seed resolution and snapshot collection."""

    stage: Literal["seed_resolution", "dependency_graphs", "node_metadata", "global_counts"]
    completed: int
    total: int
    item_id: str
    status: str


@dataclass
class CollectionResult:
    """In-memory bundle produced by a dependency mapping run."""

    snapshot_manifest: SnapshotManifest
    root_manifest: RootManifest
    nodes: list[PackageNode]
    edges: list[DependencyEdge]
    global_counts: list[GlobalDependentCountRecord]
    graph: nx.DiGraph


@dataclass
class IncrementalRootData:
    """Self-contained subgraph and original provenance for incremental root reuse."""

    root_entry: PinnedRootEntry
    nodes: list[PackageNode]
    edges: list[DependencyEdge]
    evidence: list[EvidenceRef]
    reused_from_snapshot_id: str | None = None
    resolution_tier: ResolutionTier = "deps_dev_exact"
    analyzed_version: str | None = None


@dataclass
class _RootGraphFetchOutcome:
    """Internal result of resolving a single root's dependency graph through fallback tiers."""

    root_entry: PinnedRootEntry
    analyzed_root_id: str
    analyzed_version: str | None
    resolution_tier: ResolutionTier
    graph_resp: DepsDevDependenciesResponse | None
    evidence: list[EvidenceRef]
    primary_evidence: EvidenceRef | None
    warnings: list[CoverageWarning]


def _parse_iso_datetime(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _make_edge_id(
    root_id: str,
    source_id: str,
    target_id: str,
    requirement: str | None,
    from_idx: int,
    to_idx: int,
) -> str:
    raw = f"{root_id}|{source_id}|{target_id}|{requirement or ''}|{from_idx}->{to_idx}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _dedupe_evidence(items: list[EvidenceRef]) -> list[EvidenceRef]:
    by_key: dict[tuple[str, str], EvidenceRef] = {}
    for ev in items:
        key = (ev.source_url, ev.sha256)
        existing = by_key.get(key)
        if existing is None or (existing.envelope_id is None and ev.envelope_id is not None):
            by_key[key] = ev
    return [by_key[k] for k in sorted(by_key)]


class DependencyMapper:
    """Resolves seed packages, collects dependency graphs, and exports normalized outputs."""

    def __init__(
        self,
        settings: Settings,
        deps_dev: DepsDevClient,
        npm_registry: NpmRegistryClient,
        npm_lockfile: NpmLockfileResolver | None = None,
    ) -> None:
        self.settings = settings
        self.deps_dev = deps_dev
        self.npm_registry = npm_registry
        if npm_lockfile is not None:
            self.npm_lockfile = npm_lockfile
        else:
            self.npm_lockfile = NpmLockfileResolver(
                cache=deps_dev.http.cache,
                timeout_seconds=settings.npm_lockfile_timeout_seconds,
                enabled=settings.enable_npm_lockfile_fallback,
            )

    def _resolve_single_seed(self, spec: SeedPackageSpec) -> PinnedRootEntry:
        warnings: list[CoverageWarning] = []
        evidence: list[EvidenceRef] = []

        dist_tags, npm_ev, npm_warn = self.npm_registry.get_dist_tags(spec.name)
        if npm_ev:
            evidence.append(npm_ev)
        if npm_warn:
            warnings.append(npm_warn)

        dd_pkg, dd_ev, dd_warn = self.deps_dev.get_package(spec.name)
        if dd_ev:
            evidence.append(dd_ev)
        if dd_warn:
            warnings.append(dd_warn)

        npm_latest: str | None = None
        if isinstance(dist_tags, dict) and isinstance(dist_tags.get("latest"), str):
            npm_latest = dist_tags["latest"]

        dd_default: str | None = None
        if isinstance(dd_pkg, dict):
            for ver_entry in dd_pkg.get("versions") or []:
                if isinstance(ver_entry, dict) and ver_entry.get("isDefault") is True:
                    vk = ver_entry.get("versionKey") or {}
                    if isinstance(vk.get("version"), str):
                        dd_default = vk["version"]
                        break

        req_ver = (spec.requested_version or "").strip()
        if req_ver and req_ver.lower() != "latest":
            resolved_ver = req_ver
            res_source = "explicit_pin"
        elif npm_latest:
            resolved_ver = npm_latest
            res_source = "npm_dist_tag_latest"
        elif dd_default:
            resolved_ver = dd_default
            res_source = "deps_dev_default"
        else:
            resolved_ver = None
            res_source = "unresolved"

        if npm_latest and dd_default and npm_latest != dd_default:
            warnings.append(
                CoverageWarning(
                    code="VERSION_RESOLUTION_DIVERGENCE",
                    severity="info",
                    package_id=f"{spec.ecosystem}:{spec.name}",
                    message=(
                        f"npm dist-tags.latest ({npm_latest}) differs from "
                        f"deps.dev isDefault ({dd_default}); selected {resolved_ver} "
                        f"via {res_source}."
                    ),
                )
            )

        if resolved_ver is None:
            warnings.append(
                CoverageWarning(
                    code="SEED_RESOLUTION_FAILED",
                    severity="error",
                    package_id=f"{spec.ecosystem}:{spec.name}",
                    message=f"Could not resolve a version for seed package {spec.name}.",
                )
            )
            return PinnedRootEntry(
                package_id=None,
                name=spec.name,
                ecosystem=spec.ecosystem,
                category=spec.category,
                approval_status=spec.approval_status,
                requested_version=spec.requested_version,
                resolved_version=None,
                analyzed_version=None,
                resolution_source=res_source,
                npm_latest_version=npm_latest,
                deps_dev_default_version=dd_default,
                resolution_status="unresolved",
                evidence=evidence,
                warnings=warnings,
            )

        return PinnedRootEntry(
            package_id=canonical_package_id(spec.name, resolved_ver, spec.ecosystem),
            name=spec.name,
            ecosystem=spec.ecosystem,
            category=spec.category,
            approval_status=spec.approval_status,
            requested_version=spec.requested_version,
            resolved_version=resolved_ver,
            analyzed_version=None,
            resolution_source=res_source,
            npm_latest_version=npm_latest,
            deps_dev_default_version=dd_default,
            resolution_status="pinned",
            evidence=evidence,
            warnings=warnings,
        )

    def resolve_seeds(
        self,
        seed_config: SeedSetConfig,
        manifest_id: str | None = None,
        *,
        resolved_at: datetime | None = None,
        on_progress: Callable[[CollectionProgress], None] | None = None,
    ) -> RootManifest:
        """Resolve and pin exact root versions for every configured seed package."""
        now = resolved_at or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        now = now.astimezone(timezone.utc)
        resolved_manifest_id = manifest_id or f"roots-{now.strftime('%Y%m%dT%H%M%SZ')}"

        entries_by_idx: dict[int, PinnedRootEntry] = {}
        total = len(seed_config.packages)
        max_workers = min(self.settings.max_concurrency, max(1, total))
        if max_workers == 1 or total <= 1:
            for idx, spec in enumerate(seed_config.packages):
                entry = self._resolve_single_seed(spec)
                entries_by_idx[idx] = entry
                if on_progress:
                    on_progress(
                        CollectionProgress(
                            stage="seed_resolution",
                            completed=idx + 1,
                            total=total,
                            item_id=spec.name,
                            status=entry.resolution_status,
                        )
                    )
        else:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_map = {
                    pool.submit(self._resolve_single_seed, spec): (idx, spec)
                    for idx, spec in enumerate(seed_config.packages)
                }
                completed = 0
                for fut in as_completed(future_map):
                    idx, spec = future_map[fut]
                    entry = fut.result()
                    entries_by_idx[idx] = entry
                    completed += 1
                    if on_progress:
                        on_progress(
                            CollectionProgress(
                                stage="seed_resolution",
                                completed=completed,
                                total=total,
                                item_id=spec.name,
                                status=entry.resolution_status,
                            )
                        )

        entries = [entries_by_idx[i] for i in range(total)]
        pinned_count = sum(1 for e in entries if e.resolution_status == "pinned")
        return RootManifest(
            manifest_id=resolved_manifest_id,
            created_at=now,
            ecosystem=seed_config.ecosystem,
            seed_count=len(entries),
            pinned_count=pinned_count,
            unresolved_count=len(entries) - pinned_count,
            roots=entries,
        )

    def _resolve_root_graph_with_fallback(
        self, root: PinnedRootEntry
    ) -> _RootGraphFetchOutcome:
        """Execute 4-tier dependency resolution hierarchy for a pinned root."""
        assert root.resolved_version is not None and root.package_id is not None
        requested_ver = root.resolved_version
        requested_root_id = root.package_id
        collected_ev: list[EvidenceRef] = []
        collected_warns: list[CoverageWarning] = []

        # Tier 1: Exact-version deps.dev graph
        graph_resp, graph_ev, graph_warns = self.deps_dev.get_dependencies(
            root.name, requested_ver
        )
        if graph_ev:
            collected_ev.append(graph_ev)

        if graph_resp is not None and graph_resp.nodes:
            collected_warns.extend(graph_warns)
            return _RootGraphFetchOutcome(
                root_entry=root,
                analyzed_root_id=requested_root_id,
                analyzed_version=requested_ver,
                resolution_tier="deps_dev_exact",
                graph_resp=graph_resp,
                evidence=collected_ev,
                primary_evidence=graph_ev,
                warnings=collected_warns,
            )

        # Tier 2: Official npm package-lock.json resolution for the exact version
        if self.npm_lockfile.enabled:
            lock_graph, lock_ev, lock_warns = self.npm_lockfile.resolve_dependencies(
                root.name, requested_ver
            )
            if lock_ev:
                collected_ev.append(lock_ev)
            collected_warns.extend(lock_warns)
            if lock_graph is not None and lock_graph.nodes:
                # Keep original 404 deps.dev warning at info/warning level for transparency
                for w in graph_warns:
                    if w.code == "MISSING_DEPS_DEV_GRAPH":
                        collected_warns.append(
                            CoverageWarning(
                                code="MISSING_DEPS_DEV_GRAPH",
                                severity="info",
                                package_id=w.package_id,
                                root_id=w.root_id,
                                source_url=w.source_url,
                                message=(
                                    f"{w.message} (recovered via official npm lockfile for exact {requested_ver})"
                                ),
                            )
                        )
                    else:
                        collected_warns.append(w)
                return _RootGraphFetchOutcome(
                    root_entry=root,
                    analyzed_root_id=requested_root_id,
                    analyzed_version=requested_ver,
                    resolution_tier="npm_lockfile_exact",
                    graph_resp=lock_graph,
                    evidence=collected_ev,
                    primary_evidence=lock_ev,
                    warnings=collected_warns,
                )

        # Tier 3: Explicitly selected older indexed version on deps.dev (never silently substituted)
        if self.settings.enable_older_indexed_fallback:
            older_ver, older_graph, older_ev, older_warns = (
                self.deps_dev.find_latest_indexed_dependencies(
                    root.name, exclude_version=requested_ver
                )
            )
            collected_ev.extend(older_ev)
            collected_warns.extend(older_warns)
            if older_ver and older_graph is not None and older_graph.nodes:
                analyzed_id = canonical_package_id(root.name, older_ver, root.ecosystem)
                collected_warns.extend(graph_warns)
                collected_warns.append(
                    CoverageWarning(
                        code="ANALYZED_OLDER_INDEXED_VERSION",
                        severity="warning",
                        package_id=requested_root_id,
                        root_id=analyzed_id,
                        source_url=older_ev[-1].source_url if older_ev else None,
                        message=(
                            f"Requested version {root.name}@{requested_ver} lacked deps.dev and npm lockfile "
                            f"resolution; explicitly analyzed older indexed version {root.name}@{older_ver}. "
                            "Requested and analyzed versions are recorded separately."
                        ),
                    )
                )
                return _RootGraphFetchOutcome(
                    root_entry=root,
                    analyzed_root_id=analyzed_id,
                    analyzed_version=older_ver,
                    resolution_tier="deps_dev_older_indexed",
                    graph_resp=older_graph,
                    evidence=collected_ev,
                    primary_evidence=older_ev[-1] if older_ev else graph_ev,
                    warnings=collected_warns,
                )

        # Tier 4: Unknown resolution status (no reliable graph available)
        collected_warns.extend(graph_warns)
        collected_warns.append(
            CoverageWarning(
                code="DEPENDENCY_RESOLUTION_UNKNOWN",
                severity="error",
                package_id=requested_root_id,
                root_id=requested_root_id,
                source_url=graph_ev.source_url if graph_ev else None,
                message=(
                    f"No reliable dependency resolution available for {requested_root_id} across "
                    "deps.dev exact, npm lockfile, or older indexed fallback tiers."
                ),
            )
        )
        return _RootGraphFetchOutcome(
            root_entry=root,
            analyzed_root_id=requested_root_id,
            analyzed_version=None,
            resolution_tier="unknown",
            graph_resp=None,
            evidence=collected_ev,
            primary_evidence=graph_ev,
            warnings=collected_warns,
        )

    def _enrich_single_node(
        self, node_name: str, node_version: str, node_id: str
    ) -> tuple[
        str,
        dict[str, Any] | None,
        dict[str, Any] | None,
        list[EvidenceRef],
        list[CoverageWarning],
    ]:
        ev: list[EvidenceRef] = []
        warns: list[CoverageWarning] = []
        dd_ver, dd_ev, dd_warn = self.deps_dev.get_version(node_name, node_version)
        if dd_ev:
            ev.append(dd_ev)
        if dd_warn:
            warns.append(dd_warn)

        npm_ver, npm_ev, npm_warn = self.npm_registry.get_version_metadata(
            node_name, node_version
        )
        if npm_ev:
            ev.append(npm_ev)
        if npm_warn:
            warns.append(npm_warn)

        return node_id, dd_ver, npm_ver, ev, warns

    def collect_snapshot(
        self,
        root_manifest: RootManifest,
        *,
        snapshot_id: str | None = None,
        root_manifest_path: str = "root_manifest.json",
        v3alpha_scope: Literal["roots", "all", "none"] = "roots",
        is_synthetic: bool = False,
        collected_at: datetime | None = None,
        incremental_reuse: dict[
            str, IncrementalRootData | tuple[list[PackageNode], list[DependencyEdge]]
        ]
        | None = None,
        on_progress: Callable[[CollectionProgress], None] | None = None,
    ) -> CollectionResult:
        """Collect resolved dependency graphs and metadata for a pinned RootManifest."""
        now = collected_at or datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        now = now.astimezone(timezone.utc)
        resolved_snapshot_id = snapshot_id or f"snapshot-{now.strftime('%Y%m%dT%H%M%SZ')}"

        graph = nx.DiGraph()
        nodes_by_id: dict[str, PackageNode] = {}
        edges: list[DependencyEdge] = []
        all_warnings: list[CoverageWarning] = []
        all_evidence: list[EvidenceRef] = []

        updated_roots: list[PinnedRootEntry] = []
        for root in root_manifest.roots:
            all_warnings.extend(root.warnings)
            all_evidence.extend(root.evidence)

        roots_graph_ok = 0
        roots_graph_partial = 0
        roots_graph_failed = 0
        roots_graph_unknown = 0
        reused_roots_count = 0
        tier_counts = {
            "deps_dev_exact": 0,
            "npm_lockfile_exact": 0,
            "deps_dev_older_indexed": 0,
        }

        pinned_roots = [
            r
            for r in root_manifest.roots
            if r.resolution_status == "pinned" and r.resolved_version and r.package_id
        ]
        unresolved_roots = [
            r
            for r in root_manifest.roots
            if not (r.resolution_status == "pinned" and r.resolved_version and r.package_id)
        ]
        roots_graph_failed += len(unresolved_roots)
        for ur in unresolved_roots:
            updated_roots.append(ur)

        # 1. Fetch/resolve root graphs (with bounded concurrency)
        outcomes_by_pkg: dict[str, _RootGraphFetchOutcome] = {}
        reused_roots: set[str] = set()
        to_fetch: list[PinnedRootEntry] = []

        for root in pinned_roots:
            assert root.package_id is not None
            if incremental_reuse and root.package_id in incremental_reuse:
                reused_roots.add(root.package_id)
            else:
                to_fetch.append(root)

        if to_fetch:
            max_workers = min(self.settings.max_concurrency, max(1, len(to_fetch)))
            if max_workers == 1 or len(to_fetch) <= 1:
                for idx, root in enumerate(to_fetch):
                    out = self._resolve_root_graph_with_fallback(root)
                    outcomes_by_pkg[root.package_id or root.name] = out
                    if on_progress:
                        on_progress(
                            CollectionProgress(
                                stage="dependency_graphs",
                                completed=idx + 1,
                                total=len(to_fetch),
                                item_id=root.package_id or root.name,
                                status=out.resolution_tier,
                            )
                        )
            else:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    fut_map = {
                        pool.submit(self._resolve_root_graph_with_fallback, r): r
                        for r in to_fetch
                    }
                    done_n = 0
                    for fut in as_completed(fut_map):
                        r = fut_map[fut]
                        out = fut.result()
                        outcomes_by_pkg[r.package_id or r.name] = out
                        done_n += 1
                        if on_progress:
                            on_progress(
                                CollectionProgress(
                                    stage="dependency_graphs",
                                    completed=done_n,
                                    total=len(to_fetch),
                                    item_id=r.package_id or r.name,
                                    status=out.resolution_tier,
                                )
                            )

        # Materialize root graphs deterministically in manifest order
        for root in pinned_roots:
            assert root.package_id is not None and root.resolved_version is not None
            if root.package_id in reused_roots and incremental_reuse is not None:
                reuse_entry = incremental_reuse[root.package_id]
                if isinstance(reuse_entry, IncrementalRootData):
                    reused_nodes = reuse_entry.nodes
                    reused_edges = reuse_entry.edges
                    reused_ev = list(reuse_entry.evidence)
                    prior_root = reuse_entry.root_entry
                    reuse_tier = reuse_entry.resolution_tier
                    reuse_analyzed_ver = reuse_entry.analyzed_version or prior_root.analyzed_version or root.resolved_version
                    reuse_snap_id = reuse_entry.reused_from_snapshot_id or prior_root.reused_from_snapshot_id
                else:
                    reused_nodes, reused_edges = reuse_entry
                    reused_ev = []
                    prior_root = root
                    reuse_tier = root.resolution_tier or "deps_dev_exact"
                    reuse_analyzed_ver = root.analyzed_version or root.resolved_version
                    reuse_snap_id = root.reused_from_snapshot_id

                all_evidence.extend(prior_root.evidence)
                all_evidence.extend(reused_ev)
                all_warnings.extend(prior_root.warnings)

                analyzed_root_id = canonical_package_id(
                    root.name, reuse_analyzed_ver, root.ecosystem
                )

                for rn in reused_nodes:
                    all_evidence.extend(rn.evidence)
                    if rn.id not in nodes_by_id:
                        copied = rn.model_copy(deep=True)
                        if reuse_snap_id and copied.reused_from_snapshot_id is None:
                            copied.reused_from_snapshot_id = reuse_snap_id
                        nodes_by_id[rn.id] = copied
                    else:
                        existing = nodes_by_id[rn.id]
                        if rn.is_seed:
                            existing.is_seed = True
                        if analyzed_root_id in rn.observed_in_roots and analyzed_root_id not in existing.observed_in_roots:
                            existing.observed_in_roots.append(analyzed_root_id)
                        elif root.package_id in rn.observed_in_roots and root.package_id not in existing.observed_in_roots:
                            existing.observed_in_roots.append(root.package_id)
                        for rk, rrel in rn.relations_by_root.items():
                            if rk in {analyzed_root_id, root.package_id}:
                                existing.relations_by_root[rk] = rrel
                        for dk, dval in rn.depth_by_root.items():
                            if dk in {analyzed_root_id, root.package_id}:
                                existing.depth_by_root[dk] = dval
                        for ok, opaths in rn.occurrence_paths_by_root.items():
                            if ok in {analyzed_root_id, root.package_id}:
                                merged_paths = sorted(
                                    set(existing.occurrence_paths_by_root.get(ok, [])) | set(opaths)
                                )
                                existing.occurrence_paths_by_root[ok] = merged_paths
                        if rn.id in {analyzed_root_id, root.package_id} and reuse_snap_id:
                            existing.reused_from_snapshot_id = reuse_snap_id
                        existing.evidence.extend(rn.evidence)
                for re in reused_edges:
                    edges.append(re)
                    if re.evidence_url and re.evidence_sha256:
                        all_evidence.append(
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
                    ctx_entry = {
                        "root_id": re.root_id,
                        "dependency_type": re.dependency_type,
                        "declared_alias": re.declared_alias,
                        "requirement": re.requirement,
                        "from_node_index": re.from_node_index,
                        "to_node_index": re.to_node_index,
                        "source_occurrence_id": re.source_occurrence_id,
                        "target_occurrence_id": re.target_occurrence_id,
                        "target_relation_in_root": re.target_relation_in_root,
                    }
                    if not graph.has_node(re.source_id):
                        graph.add_node(re.source_id)
                    if not graph.has_node(re.target_id):
                        graph.add_node(re.target_id)
                    if graph.has_edge(re.source_id, re.target_id):
                        graph[re.source_id][re.target_id]["contexts"].append(ctx_entry)
                    else:
                        graph.add_edge(
                            re.source_id, re.target_id, relation="depends_on", contexts=[ctx_entry]
                        )

                reused_root_node = nodes_by_id.get(analyzed_root_id) or nodes_by_id.get(root.package_id)
                if reused_root_node and reused_root_node.dependency_resolution_status == "partial":
                    roots_graph_partial += 1
                else:
                    roots_graph_ok += 1
                reused_roots_count += 1
                if reuse_tier in tier_counts:
                    tier_counts[reuse_tier] += 1
                updated_roots.append(
                    root.model_copy(
                        update={
                            "analyzed_version": reuse_analyzed_ver,
                            "resolution_tier": reuse_tier,
                            "resolution_source": prior_root.resolution_source or root.resolution_source,
                            "reused_from_snapshot_id": reuse_snap_id,
                            "evidence": _dedupe_evidence([*root.evidence, *prior_root.evidence]),
                            "warnings": list(prior_root.warnings) or list(root.warnings),
                        }
                    )
                )
                continue

            outcome = outcomes_by_pkg[root.package_id]
            all_evidence.extend(outcome.evidence)
            all_warnings.extend(outcome.warnings)

            updated_root = root.model_copy(
                update={
                    "analyzed_version": outcome.analyzed_version,
                    "resolution_tier": outcome.resolution_tier,
                }
            )
            updated_roots.append(updated_root)

            root_id = outcome.analyzed_root_id
            analyzed_ver = outcome.analyzed_version or root.resolved_version
            if root_id not in nodes_by_id:
                nodes_by_id[root_id] = PackageNode(
                    id=root_id,
                    canonical_name=root.name,
                    ecosystem=root.ecosystem,
                    version=analyzed_ver,
                    is_seed=True,
                    requested_version=root.resolved_version,
                    analyzed_version=outcome.analyzed_version,
                    resolution_tier=outcome.resolution_tier,
                )
            else:
                nodes_by_id[root_id].is_seed = True
                nodes_by_id[root_id].requested_version = (
                    nodes_by_id[root_id].requested_version or root.resolved_version
                )
                nodes_by_id[root_id].analyzed_version = outcome.analyzed_version
                nodes_by_id[root_id].resolution_tier = outcome.resolution_tier

            if root_id not in nodes_by_id[root_id].observed_in_roots:
                nodes_by_id[root_id].observed_in_roots.append(root_id)
            nodes_by_id[root_id].relations_by_root.setdefault(root_id, "SELF")
            nodes_by_id[root_id].depth_by_root.setdefault(root_id, 0)
            nodes_by_id[root_id].evidence.extend(outcome.evidence)

            graph_resp = outcome.graph_resp
            graph_ev = outcome.primary_evidence
            if graph_resp is None or not graph_resp.nodes:
                if outcome.resolution_tier == "unknown":
                    roots_graph_unknown += 1
                    nodes_by_id[root_id].dependency_resolution_status = "unknown"
                else:
                    roots_graph_failed += 1
                    nodes_by_id[root_id].dependency_resolution_status = "failed"
                nodes_by_id[root_id].dependency_resolution_error = (
                    graph_resp.error if graph_resp and graph_resp.error else "No nodes returned"
                )
                continue

            if outcome.resolution_tier in tier_counts:
                tier_counts[outcome.resolution_tier] += 1

            raw_nodes = graph_resp.nodes
            raw_edges = graph_resp.edges

            index_to_pkg_id: dict[int, str] = {}
            index_to_occ_id: dict[int, str] = {}
            index_to_occ_path: dict[int, str] = {}
            has_node_errors = False
            self_indices: list[int] = []

            for idx, raw_node in enumerate(raw_nodes):
                if (
                    raw_node.version_key is None
                    or not raw_node.version_key.name.strip()
                    or not raw_node.version_key.version.strip()
                ):
                    has_node_errors = True
                    all_warnings.append(
                        CoverageWarning(
                            code="MISSING_NODE_VERSION_KEY",
                            severity="warning",
                            root_id=root_id,
                            source_url=graph_ev.source_url if graph_ev else None,
                            message=f"Node index {idx} in {root_id} has an empty or missing versionKey.",
                        )
                    )
                    continue

                vk = raw_node.version_key
                if vk.system.lower() != "npm":
                    has_node_errors = True
                    all_warnings.append(
                        CoverageWarning(
                            code="UNSUPPORTED_NODE_ECOSYSTEM",
                            severity="warning",
                            root_id=root_id,
                            source_url=graph_ev.source_url if graph_ev else None,
                            message=f"Skipped node index {idx} in {root_id} with unsupported ecosystem {vk.system!r}.",
                        )
                    )
                    continue
                pkg_id = canonical_package_id(vk.name, vk.version, vk.system.lower())
                occ_path = raw_node.occurrence_path or f"idx:{idx}"
                occ_id = f"{root_id}::idx:{idx}::{pkg_id}"
                index_to_pkg_id[idx] = pkg_id
                index_to_occ_id[idx] = occ_id
                index_to_occ_path[idx] = occ_path

                if pkg_id not in nodes_by_id:
                    nodes_by_id[pkg_id] = PackageNode(
                        id=pkg_id,
                        canonical_name=vk.name,
                        ecosystem="npm",
                        version=vk.version,
                        is_seed=(pkg_id == root_id),
                        bundled=raw_node.bundled,
                    )
                node_obj = nodes_by_id[pkg_id]
                if pkg_id == root_id:
                    node_obj.is_seed = True
                if node_obj.bundled is None and raw_node.bundled is not None:
                    node_obj.bundled = raw_node.bundled
                if root_id not in node_obj.observed_in_roots:
                    node_obj.observed_in_roots.append(root_id)
                root_occ_paths = node_obj.occurrence_paths_by_root.setdefault(root_id, [])
                if occ_path not in root_occ_paths:
                    root_occ_paths.append(occ_path)
                if raw_node.relation:
                    existing_rel = node_obj.relations_by_root.get(root_id)
                    if existing_rel != "SELF" and (
                        existing_rel is None or raw_node.relation.upper() in {"SELF", "DIRECT"}
                    ):
                        node_obj.relations_by_root[root_id] = raw_node.relation
                    if raw_node.relation.upper() == "SELF":
                        self_indices.append(idx)

                if raw_node.errors:
                    has_node_errors = True
                    for err in raw_node.errors:
                        if err not in node_obj.node_errors:
                            node_obj.node_errors.append(err)
                    all_warnings.append(
                        CoverageWarning(
                            code="NODE_RESOLUTION_ERROR",
                            severity="warning",
                            package_id=pkg_id,
                            root_id=root_id,
                            source_url=graph_ev.source_url if graph_ev else None,
                            message=f"Node {pkg_id} in {root_id} reported errors: {raw_node.errors}",
                        )
                    )

                if graph_ev:
                    node_obj.evidence.append(graph_ev)

            if not self_indices and 0 in index_to_pkg_id:
                self_indices = [0]

            adj: dict[int, list[int]] = {}
            valid_edges: list[tuple[int, int, str | None, DependencyType, str | None]] = []
            for raw_edge in raw_edges:
                u, v = raw_edge.from_node, raw_edge.to_node
                if u not in index_to_pkg_id or v not in index_to_pkg_id:
                    has_node_errors = True
                    all_warnings.append(
                        CoverageWarning(
                            code="MALFORMED_EDGE_INDEX",
                            severity="warning",
                            root_id=root_id,
                            source_url=graph_ev.source_url if graph_ev else None,
                            message=(
                                f"Skipped edge ({u} -> {v}) in {root_id}: "
                                "index out of bounds or missing node versionKey."
                            ),
                        )
                    )
                    continue
                adj.setdefault(u, []).append(v)
                valid_edges.append(
                    (u, v, raw_edge.requirement, raw_edge.dependency_type, raw_edge.declared_alias)
                )

            depths_in_root: dict[int, int] = {}
            queue: deque[int] = deque()
            for s_idx in self_indices:
                depths_in_root[s_idx] = 0
                queue.append(s_idx)

            while queue:
                curr = queue.popleft()
                curr_depth = depths_in_root[curr]
                for nxt in adj.get(curr, []):
                    if nxt not in depths_in_root:
                        depths_in_root[nxt] = curr_depth + 1
                        queue.append(nxt)

            min_depth_for_pkg_in_root: dict[str, int | None] = {}
            for idx, pkg_id in index_to_pkg_id.items():
                d = depths_in_root.get(idx)
                prev_d = min_depth_for_pkg_in_root.get(pkg_id)
                if d is not None and (prev_d is None or d < prev_d):
                    min_depth_for_pkg_in_root[pkg_id] = d
                elif pkg_id not in min_depth_for_pkg_in_root:
                    min_depth_for_pkg_in_root[pkg_id] = None
                if d is None:
                    all_warnings.append(
                        CoverageWarning(
                            code="UNREACHABLE_GRAPH_NODE",
                            severity="info",
                            package_id=pkg_id,
                            root_id=root_id,
                            source_url=graph_ev.source_url if graph_ev else None,
                            message=f"Node {pkg_id} (occurrence {index_to_occ_path[idx]}) was present in {root_id} nodes[] but unreachable from SELF.",
                        )
                    )

            for pkg_id, min_d in min_depth_for_pkg_in_root.items():
                nodes_by_id[pkg_id].depth_by_root[root_id] = min_d

            ev_url = graph_ev.source_url if graph_ev else self.deps_dev.dependencies_url(
                root.name, analyzed_ver
            )
            ev_sha = graph_ev.sha256 if graph_ev else ""
            ev_env_id = graph_ev.envelope_id if graph_ev else None
            ev_ref = (
                graph_ev.raw_response_ref
                if graph_ev and graph_ev.raw_response_ref
                else (f"blobs/{ev_sha}.body.json" if ev_sha else None)
            )
            ev_ts = graph_ev.fetched_at if graph_ev else now

            for u, v, req, dep_type, alias_name in valid_edges:
                src_id = index_to_pkg_id[u]
                dst_id = index_to_pkg_id[v]
                src_occ_id = index_to_occ_id[u]
                dst_occ_id = index_to_occ_id[v]
                src_occ_path = index_to_occ_path[u]
                dst_occ_path = index_to_occ_path[v]
                src_depth = depths_in_root.get(u)
                dst_depth = depths_in_root.get(v)
                target_rel = raw_nodes[v].relation

                edge_obj = DependencyEdge(
                    edge_id=_make_edge_id(root_id, src_id, dst_id, req, u, v),
                    root_id=root_id,
                    source_id=src_id,
                    target_id=dst_id,
                    dependency_type=dep_type,
                    declared_alias=alias_name,
                    requirement=req,
                    target_relation_in_root=target_rel,
                    from_node_index=u,
                    to_node_index=v,
                    source_occurrence_id=src_occ_id,
                    target_occurrence_id=dst_occ_id,
                    source_occurrence_path=src_occ_path,
                    target_occurrence_path=dst_occ_path,
                    source_depth_in_root=src_depth,
                    target_depth_in_root=dst_depth,
                    overall_label="DOCUMENTED",
                    evidence_url=ev_url,
                    evidence_sha256=ev_sha,
                    evidence_envelope_id=ev_env_id,
                    raw_response_ref=ev_ref,
                    observed_at=ev_ts,
                )
                edges.append(edge_obj)

                if not graph.has_node(src_id):
                    graph.add_node(src_id)
                if not graph.has_node(dst_id):
                    graph.add_node(dst_id)

                ctx_entry = {
                    "root_id": root_id,
                    "dependency_type": dep_type,
                    "declared_alias": alias_name,
                    "requirement": req,
                    "from_node_index": u,
                    "to_node_index": v,
                    "source_occurrence_id": src_occ_id,
                    "target_occurrence_id": dst_occ_id,
                    "target_relation_in_root": target_rel,
                }
                if graph.has_edge(src_id, dst_id):
                    graph[src_id][dst_id]["contexts"].append(ctx_entry)
                else:
                    graph.add_edge(src_id, dst_id, relation="depends_on", contexts=[ctx_entry])

            if graph_resp.error or has_node_errors or graph_resp.unresolved_peer_dependencies:
                roots_graph_partial += 1
                nodes_by_id[root_id].dependency_resolution_status = "partial"
                if graph_resp.error:
                    nodes_by_id[root_id].dependency_resolution_error = graph_resp.error
                elif graph_resp.unresolved_peer_dependencies:
                    nodes_by_id[root_id].dependency_resolution_error = (
                        f"Unresolved peer dependencies: {len(graph_resp.unresolved_peer_dependencies)}"
                    )
            else:
                roots_graph_ok += 1
                nodes_by_id[root_id].dependency_resolution_status = "ok"

        for node_id in nodes_by_id:
            if not graph.has_node(node_id):
                graph.add_node(node_id)

        # 2. Enrich unique nodes concurrently (roots always; transitive when enabled)
        nodes_to_enrich = [
            node
            for _, node in sorted(nodes_by_id.items())
            if (node.is_seed or self.settings.fetch_transitive_metadata)
            and node.data_completeness == "minimal"
        ]
        enrich_results: dict[
            str,
            tuple[
                dict[str, Any] | None,
                dict[str, Any] | None,
                list[EvidenceRef],
                list[CoverageWarning],
            ],
        ] = {}

        if nodes_to_enrich:
            max_workers = min(self.settings.max_concurrency, max(1, len(nodes_to_enrich)))
            if max_workers == 1 or len(nodes_to_enrich) <= 1:
                for idx, n in enumerate(nodes_to_enrich):
                    nid, dd_ver, npm_ver, ev_l, warn_l = self._enrich_single_node(
                        n.canonical_name, n.version, n.id
                    )
                    enrich_results[nid] = (dd_ver, npm_ver, ev_l, warn_l)
                    if on_progress:
                        on_progress(
                            CollectionProgress(
                                stage="node_metadata",
                                completed=idx + 1,
                                total=len(nodes_to_enrich),
                                item_id=nid,
                                status="ok",
                            )
                        )
            else:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    fut_map = {
                        pool.submit(
                            self._enrich_single_node, n.canonical_name, n.version, n.id
                        ): n.id
                        for n in nodes_to_enrich
                    }
                    done_n = 0
                    for fut in as_completed(fut_map):
                        nid, dd_ver, npm_ver, ev_l, warn_l = fut.result()
                        enrich_results[nid] = (dd_ver, npm_ver, ev_l, warn_l)
                        done_n += 1
                        if on_progress:
                            on_progress(
                                CollectionProgress(
                                    stage="node_metadata",
                                    completed=done_n,
                                    total=len(nodes_to_enrich),
                                    item_id=nid,
                                    status="ok",
                                )
                            )

        for node_id in sorted(enrich_results):
            node = nodes_by_id[node_id]
            dd_ver, npm_ver, ev_l, warn_l = enrich_results[node_id]
            node.evidence.extend(ev_l)
            all_evidence.extend(ev_l)
            all_warnings.extend(warn_l)

            if isinstance(dd_ver, dict):
                node.published_at = _parse_iso_datetime(dd_ver.get("publishedAt"))
                if "isDefault" in dd_ver:
                    node.is_default = dd_ver.get("isDefault")
                if "isDeprecated" in dd_ver:
                    node.is_deprecated = dd_ver.get("isDeprecated")
                dep_reason = dd_ver.get("deprecatedReason")
                node.deprecated_reason = dep_reason if dep_reason else None
                if "licenses" in dd_ver and isinstance(dd_ver.get("licenses"), list):
                    node.licenses = [str(x) for x in dd_ver["licenses"]]
                if "advisoryKeys" in dd_ver and isinstance(dd_ver.get("advisoryKeys"), list):
                    node.advisory_keys = dd_ver["advisoryKeys"]

            if isinstance(npm_ver, dict):
                desc = npm_ver.get("description")
                node.npm_description = desc if isinstance(desc, str) and desc else None
                hp = npm_ver.get("homepage")
                node.npm_homepage = hp if isinstance(hp, str) and hp else None
                maintainers = npm_ver.get("maintainers")
                if isinstance(maintainers, list):
                    node.npm_maintainers_count = len(maintainers)
                if node.is_deprecated is None and "deprecated" in npm_ver:
                    node.is_deprecated = bool(npm_ver.get("deprecated"))
                    if isinstance(npm_ver.get("deprecated"), str):
                        node.deprecated_reason = npm_ver["deprecated"]

            gh_map = map_github_repository(
                dd_ver if isinstance(dd_ver, dict) else None,
                npm_ver if isinstance(npm_ver, dict) else None,
            )
            node.github_mapping = gh_map
            if gh_map.canonical_repo is None:
                all_warnings.append(
                    CoverageWarning(
                        code="MISSING_GITHUB_MAPPING",
                        severity="warning",
                        package_id=node_id,
                        message=f"No GitHub repository mapping found for {node_id}.",
                    )
                )

            if dd_ver is not None and npm_ver is not None:
                node.data_completeness = "complete"
            elif dd_ver is not None or npm_ver is not None:
                node.data_completeness = "partial"
            else:
                node.data_completeness = "minimal"

        # 3. Compute scoped graph metrics & attach node attributes to NetworkX graph
        dependent_roots_map: dict[str, set[str]] = {nid: set() for nid in nodes_by_id}
        for edge in edges:
            dependent_roots_map.setdefault(edge.target_id, set()).add(edge.root_id)

        for node_id, node in nodes_by_id.items():
            valid_depths = [d for d in node.depth_by_root.values() if d is not None]
            node.min_depth = min(valid_depths) if valid_depths else None
            node.observed_in_roots = sorted(node.observed_in_roots)
            for rk in list(node.occurrence_paths_by_root.keys()):
                node.occurrence_paths_by_root[rk] = sorted(set(node.occurrence_paths_by_root[rk]))
            total_occ = sum(len(v) for v in node.occurrence_paths_by_root.values())
            node.installation_occurrences_count = max(1, total_occ)
            node.scoped_in_degree = int(graph.in_degree(node_id))
            node.scoped_out_degree = int(graph.out_degree(node_id))
            node.scoped_dependent_roots = sorted(dependent_roots_map.get(node_id, set()))
            node.evidence = _dedupe_evidence(node.evidence)

            graph.nodes[node_id].update(
                {
                    "canonical_name": node.canonical_name,
                    "version": node.version,
                    "is_seed": node.is_seed,
                    "min_depth": node.min_depth,
                    "installation_occurrences_count": node.installation_occurrences_count,
                    "scoped_in_degree": node.scoped_in_degree,
                    "scoped_out_degree": node.scoped_out_degree,
                    "observed_in_roots": node.observed_in_roots,
                    "github_repo": node.github_mapping.canonical_repo
                    if node.github_mapping
                    else None,
                }
            )

        # 4. Optional v3alpha global public dependent counts (strictly separated, concurrent)
        global_counts: list[GlobalDependentCountRecord] = []
        if v3alpha_scope != "none":
            target_nodes = sorted(
                (
                    [n for n in nodes_by_id.values() if n.is_seed]
                    if v3alpha_scope == "roots"
                    else list(nodes_by_id.values())
                ),
                key=lambda n: n.id,
            )
            gc_by_id: dict[str, GlobalDependentCountRecord] = {}
            max_workers = min(self.settings.max_concurrency, max(1, len(target_nodes)))
            if max_workers == 1 or len(target_nodes) <= 1:
                for node in target_nodes:
                    gc_by_id[node.id] = self.deps_dev.get_dependents_v3alpha(
                        node.canonical_name, node.version
                    )
            else:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    fut_map = {
                        pool.submit(
                            self.deps_dev.get_dependents_v3alpha,
                            node.canonical_name,
                            node.version,
                        ): node.id
                        for node in target_nodes
                    }
                    for fut in as_completed(fut_map):
                        nid = fut_map[fut]
                        gc_by_id[nid] = fut.result()

            for node in target_nodes:
                rec = gc_by_id[node.id]
                global_counts.append(rec)
                if rec.evidence:
                    all_evidence.append(rec.evidence)
                if rec.status in {"missing", "error"}:
                    all_warnings.append(
                        CoverageWarning(
                            code="V3ALPHA_DEPENDENTS_UNAVAILABLE",
                            severity="warning",
                            package_id=node.id,
                            source_url=rec.evidence.source_url if rec.evidence else None,
                            message=rec.warning
                            or f"v3alpha dependent count unavailable for {node.id}.",
                        )
                    )

        deduped_evidence = _dedupe_evidence(all_evidence)
        sorted_nodes = [nodes_by_id[k] for k in sorted(nodes_by_id)]
        sorted_edges = sorted(
            edges,
            key=lambda e: (
                e.root_id,
                e.source_id,
                e.target_id,
                e.from_node_index,
                e.to_node_index,
                e.edge_id,
            ),
        )
        sorted_warnings = sorted(
            all_warnings,
            key=lambda w: (w.severity, w.code, w.package_id or "", w.root_id or "", w.message),
        )
        nodes_with_gh = sum(
            1
            for n in sorted_nodes
            if n.github_mapping is not None and n.github_mapping.canonical_repo is not None
        )
        nodes_without_gh = len(sorted_nodes) - nodes_with_gh
        nodes_gh_doc = sum(
            1
            for n in sorted_nodes
            if n.github_mapping is not None and n.github_mapping.confidence == "DOCUMENTED"
        )
        nodes_gh_inf = sum(
            1
            for n in sorted_nodes
            if n.github_mapping is not None and n.github_mapping.confidence == "INFERRED"
        )

        updated_root_manifest = root_manifest.model_copy(update={"roots": updated_roots})

        edges_by_type: dict[str, int] = {}
        for edge in sorted_edges:
            edges_by_type[edge.dependency_type] = edges_by_type.get(edge.dependency_type, 0) + 1
        total_occurrences = sum(n.installation_occurrences_count for n in sorted_nodes)

        stats = SnapshotStatistics(
            seed_packages_requested=root_manifest.seed_count,
            roots_pinned=root_manifest.pinned_count,
            roots_unresolved=root_manifest.unresolved_count,
            roots_graph_ok=roots_graph_ok,
            roots_graph_partial=roots_graph_partial,
            roots_graph_failed=roots_graph_failed,
            roots_graph_unknown=roots_graph_unknown,
            roots_resolved_via_deps_dev_exact=tier_counts["deps_dev_exact"],
            roots_resolved_via_npm_lockfile=tier_counts["npm_lockfile_exact"],
            roots_resolved_via_older_indexed=tier_counts["deps_dev_older_indexed"],
            reused_roots_count=reused_roots_count,
            total_unique_nodes=len(sorted_nodes),
            total_installation_occurrences=total_occurrences,
            total_root_context_edges=len(sorted_edges),
            total_unique_package_edges=graph.number_of_edges(),
            edges_by_dependency_type=dict(sorted(edges_by_type.items())),
            nodes_with_github_mapping=nodes_with_gh,
            nodes_without_github_mapping=nodes_without_gh,
            nodes_github_documented=nodes_gh_doc,
            nodes_github_inferred=nodes_gh_inf,
            global_counts_queried=len(global_counts),
            global_counts_available=sum(1 for g in global_counts if g.status == "ok"),
            global_counts_missing_or_error=sum(
                1 for g in global_counts if g.status in {"missing", "error"}
            ),
            cache_hits=self.deps_dev.http.cache.hits,
            cache_misses=self.deps_dev.http.cache.misses,
            warnings_count=len(sorted_warnings),
        )

        snapshot_manifest = SnapshotManifest(
            method_version=METHOD_VERSION,
            snapshot_id=resolved_snapshot_id,
            created_at=now,
            ecosystem=root_manifest.ecosystem,
            is_synthetic=is_synthetic,
            python_version=platform.python_version(),
            root_manifest_path=root_manifest_path,
            outputs={
                "root_manifest": "root_manifest.json",
                "nodes": "nodes.json",
                "edges": "edges.json",
                "global_counts": "global_counts.json",
                "scoped_graph": "scoped_graph.json",
                "snapshot_manifest": "snapshot_manifest.json",
            },
            statistics=stats,
            evidence_index=deduped_evidence,
            coverage_warnings=sorted_warnings,
        )

        logger.info(
            "Collected snapshot %s: roots_ok=%d partial=%d failed=%d unknown=%d nodes=%d edges=%d",
            resolved_snapshot_id,
            roots_graph_ok,
            roots_graph_partial,
            roots_graph_failed,
            roots_graph_unknown,
            len(sorted_nodes),
            len(sorted_edges),
        )

        return CollectionResult(
            snapshot_manifest=snapshot_manifest,
            root_manifest=updated_root_manifest,
            nodes=sorted_nodes,
            edges=sorted_edges,
            global_counts=global_counts,
            graph=graph,
        )
