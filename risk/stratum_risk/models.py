"""Pydantic v2 data contracts for STRATUM Dependency Mapper.

All missing/unavailable values remain None (null in JSON) and are never converted to 0.
Global public dependent counts are isolated from scoped graph metrics.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

Ecosystem = Literal["npm", "pypi", "go", "cargo"]
WarningCategory = Literal[
    "expected_scope_limitation",
    "upstream_missing_or_unavailable",
    "actual_collection_failure",
    "data_quality_notice",
]
ResolutionTier = Literal[
    "deps_dev_exact",
    "npm_lockfile_exact",
    "deps_dev_older_indexed",
    "unknown",
]
DependencyType = Literal["REGULAR", "PEER", "OPTIONAL_PEER", "OPTIONAL", "UNKNOWN"]


def canonical_package_id(name: str, version: str, ecosystem: str = "npm") -> str:
    """Return a deterministic STRATUM package-version entity identifier."""
    return f"{ecosystem.lower()}:{name}@{version}"


def classify_warning_category(code: str, severity: str) -> WarningCategory:
    """Classify a warning code into expected limitation vs failure vs upstream gap."""
    if code in {"ECOSYSTEM_UPPER_BOUND_UNKNOWN", "NO_ROOT_RESOLUTION_CONTEXT"}:
        return "expected_scope_limitation"
    if code in {
        "V3ALPHA_DEPENDENTS_UNAVAILABLE",
        "INCOMPLETE_ROOT_GRAPH_SCOPE",
        "ANALYZED_OLDER_INDEXED_VERSION",
        "NPM_LOCKFILE_FALLBACK_USED",
        "MISSING_DEPS_DEV_VERSION",
        "MISSING_NPM_METADATA",
        "UNREACHABLE_GRAPH_NODE",
        "OMITTED_OPTIONAL_DEPENDENCY",
        "OMITTED_OPTIONAL_PEER_DEPENDENCY",
        "OLDER_VERSION_ORDER_UNVERIFIED",
    }:
        return "upstream_missing_or_unavailable"
    if code in {
        "VERSION_RESOLUTION_DIVERGENCE",
        "MISSING_GITHUB_MAPPING",
        "MALFORMED_EDGE_INDEX",
        "MISSING_NODE_VERSION_KEY",
        "UNSUPPORTED_NODE_ECOSYSTEM",
        "NODE_RESOLUTION_ERROR",
        "PARTIAL_DEPENDENCY_RESOLUTION",
        "CACHE_CORRUPT_QUARANTINED",
    }:
        return "data_quality_notice"
    if severity == "error" or code in {
        "MISSING_DEPS_DEV_GRAPH",
        "SEED_RESOLUTION_FAILED",
        "RATE_LIMITED_EXHAUSTED",
        "NETWORK_OR_TIMEOUT_EXHAUSTED",
        "HTTP_RETRY_EXHAUSTED",
        "NPM_LOCKFILE_FAILED",
        "DEPENDENCY_RESOLUTION_UNKNOWN",
        "UNRESOLVED_PEER_DEPENDENCY",
    }:
        return "actual_collection_failure"
    return "data_quality_notice"


class EvidenceRef(BaseModel):
    """Provenance record for an external API response or lockfile resolution."""

    source_url: str
    fetched_at: datetime
    sha256: str
    status_code: int
    from_cache: bool = False
    raw_response_ref: str | None = None
    envelope_id: str | None = None


class RawCacheRecord(BaseModel):
    """Disk-cached raw HTTP response or lockfile snapshot with integrity metadata."""

    source_url: str
    fetched_at: datetime
    status_code: int
    sha256: str
    content_type: str | None = None
    raw_body: str
    blob_ref: str | None = None
    envelope_id: str | None = None

    def parsed_json(self) -> Any:
        """Parse raw_body as JSON."""
        return json.loads(self.raw_body)


class CoverageWarning(BaseModel):
    """Explicit data-quality, rate-limit, partial-resolution, or missing-data warning."""

    code: str
    severity: Literal["info", "warning", "error"] = "warning"
    category: WarningCategory | None = None
    package_id: str | None = None
    root_id: str | None = None
    source_url: str | None = None
    message: str

    @model_validator(mode="after")
    def _populate_category(self) -> CoverageWarning:
        if self.category is None:
            self.category = classify_warning_category(self.code, self.severity)
        return self


class SeedPackageSpec(BaseModel):
    """Input specification for a single seed or user-supplied package."""

    name: str
    ecosystem: Ecosystem = "npm"
    requested_version: str | None = None
    category: str | None = None
    approval_status: Literal["core", "provisional_pending_team_approval", "user_supplied"] = "core"
    notes: str | None = None


class SeedSetConfig(BaseModel):
    """Configurable list of seed packages."""

    schema_version: str = "1.0.0"
    ecosystem: Ecosystem = "npm"
    target_expansion_note: str = (
        "10 core seeds + 15 provisional Ethereum/Web3 additions (25 total)."
    )
    packages: list[SeedPackageSpec]


class PinnedRootEntry(BaseModel):
    """Resolved and pinned root package version in the snapshot manifest."""

    package_id: str | None = None
    name: str
    ecosystem: Ecosystem = "npm"
    category: str | None = None
    approval_status: Literal["core", "provisional_pending_team_approval", "user_supplied"] = "core"
    requested_version: str | None = None
    resolved_version: str | None = None
    analyzed_version: str | None = None
    resolution_source: str | None = None
    resolution_tier: ResolutionTier | None = None
    npm_latest_version: str | None = None
    deps_dev_default_version: str | None = None
    resolution_status: Literal["pinned", "unresolved"]
    reused_from_snapshot_id: str | None = None
    evidence: list[EvidenceRef] = Field(default_factory=list)
    warnings: list[CoverageWarning] = Field(default_factory=list)


class RootManifest(BaseModel):
    """Manifest of pinned root versions for reproducible graph snapshots."""

    schema_version: str = "1.0.0"
    manifest_id: str
    created_at: datetime
    ecosystem: Ecosystem = "npm"
    seed_count: int
    pinned_count: int
    unresolved_count: int
    roots: list[PinnedRootEntry]


class GitHubRepoMapping(BaseModel):
    """Normalized GitHub repository mapping derived from package metadata."""

    canonical_repo: str | None = None
    owner: str | None = None
    repo: str | None = None
    subpath: str | None = None
    raw_url: str | None = None
    mapping_source: str | None = None
    confidence: Literal["DOCUMENTED", "INFERRED", "UNKNOWN"] = "UNKNOWN"
    candidate_urls: list[str] = Field(default_factory=list)


class DepsDevVersionKey(BaseModel):
    """deps.dev VersionKey structure."""

    system: str
    name: str
    version: str


class DepsDevGraphNode(BaseModel):
    """Raw node entry from deps.dev v3 :dependencies or lockfile parser."""

    version_key: DepsDevVersionKey | None = Field(default=None, alias="versionKey")
    bundled: bool | None = None
    relation: str | None = None
    occurrence_path: str | None = Field(default=None, alias="occurrencePath")
    errors: list[str] = Field(default_factory=list)

    model_config = {"populate_by_name": True}


class DepsDevGraphEdge(BaseModel):
    """Raw edge entry from deps.dev v3 :dependencies or lockfile parser."""

    from_node: int = Field(alias="fromNode")
    to_node: int = Field(alias="toNode")
    requirement: str | None = None
    dependency_type: DependencyType = Field(default="REGULAR", alias="dependencyType")
    declared_alias: str | None = Field(default=None, alias="declaredAlias")

    model_config = {"populate_by_name": True}


class DepsDevDependenciesResponse(BaseModel):
    """Parsed deps.dev v3 :dependencies or official lockfile graph response."""

    nodes: list[DepsDevGraphNode] = Field(default_factory=list)
    edges: list[DepsDevGraphEdge] = Field(default_factory=list)
    error: str | None = None
    omitted_optional_dependencies: list[str] = Field(default_factory=list)
    unresolved_peer_dependencies: list[str] = Field(default_factory=list)


class PackageNode(BaseModel):
    """Normalized package-version node exported for STRATUM Risk & Evidence engines."""

    id: str
    type: Literal["package"] = "package"
    canonical_name: str
    ecosystem: Ecosystem = "npm"
    version: str
    is_seed: bool = False

    # Requested vs analyzed version provenance (never silently substituted)
    requested_version: str | None = None
    analyzed_version: str | None = None
    resolution_tier: ResolutionTier | None = None
    reused_from_snapshot_id: str | None = None

    # Installation occurrences preserved separately from canonical identity
    installation_occurrences_count: int = 1
    occurrence_paths_by_root: dict[str, list[str]] = Field(default_factory=dict)

    # Root / graph context preserved across all collected trees
    observed_in_roots: list[str] = Field(default_factory=list)
    relations_by_root: dict[str, str] = Field(default_factory=dict)
    depth_by_root: dict[str, int | None] = Field(default_factory=dict)
    min_depth: int | None = None

    # Scoped metrics computed strictly within this collected snapshot graph
    scoped_in_degree: int = 0
    scoped_out_degree: int = 0
    scoped_dependent_roots: list[str] = Field(default_factory=list)

    # Package metadata (None means unknown/missing, never converted to 0)
    published_at: datetime | None = None
    is_default: bool | None = None
    is_deprecated: bool | None = None
    deprecated_reason: str | None = None
    licenses: list[str] | None = None
    advisory_keys: list[dict[str, Any]] | None = None
    npm_description: str | None = None
    npm_homepage: str | None = None
    npm_maintainers_count: int | None = None

    # Repository mapping
    github_mapping: GitHubRepoMapping | None = None

    # Resolution & completeness diagnostics
    dependency_resolution_status: Literal[
        "ok", "partial", "failed", "unknown", "not_queried_transitive"
    ] = "not_queried_transitive"
    dependency_resolution_error: str | None = None
    node_errors: list[str] = Field(default_factory=list)
    bundled: bool | None = None
    data_completeness: Literal["complete", "partial", "minimal"] = "minimal"
    evidence: list[EvidenceRef] = Field(default_factory=list)


class DependencyEdge(BaseModel):
    """Normalized dependency edge preserving root graph context, occurrence identity, and requirement."""

    edge_id: str
    root_id: str
    source_id: str
    target_id: str
    relation: Literal["depends_on"] = "depends_on"
    dependency_type: DependencyType = "REGULAR"
    declared_alias: str | None = None
    requirement: str | None = None
    target_relation_in_root: str | None = None
    from_node_index: int
    to_node_index: int
    source_occurrence_id: str | None = None
    target_occurrence_id: str | None = None
    source_occurrence_path: str | None = None
    target_occurrence_path: str | None = None
    source_depth_in_root: int | None = None
    target_depth_in_root: int | None = None

    # Alignment with STRATUM core Edge contract
    transaction_label: Literal["NOT_APPLICABLE"] = "NOT_APPLICABLE"
    ownership_label: Literal["NOT_APPLICABLE"] = "NOT_APPLICABLE"
    funding_label: Literal["NOT_APPLICABLE"] = "NOT_APPLICABLE"
    overall_label: Literal["DOCUMENTED", "INFERRED", "UNKNOWN"] = "DOCUMENTED"
    evidence_url: str
    evidence_sha256: str
    evidence_envelope_id: str | None = None
    raw_response_ref: str | None = None
    observed_at: datetime


class GlobalDependentCountRecord(BaseModel):
    """Global ecosystem dependent counts from deps.dev v3alpha.

    Stored strictly separate from scoped snapshot graph metrics.
    """

    package_id: str
    name: str
    version: str
    ecosystem: Ecosystem = "npm"
    scope: Literal["GLOBAL_PUBLIC_ECOSYSTEM"] = "GLOBAL_PUBLIC_ECOSYSTEM"
    source_api: Literal["deps.dev/v3alpha"] = "deps.dev/v3alpha"
    dependent_count: int | None = None
    direct_dependent_count: int | None = None
    indirect_dependent_count: int | None = None
    status: Literal["ok", "missing", "error", "disabled"]
    warning: str | None = None
    evidence: EvidenceRef | None = None


class SnapshotStatistics(BaseModel):
    """Actual observed collection statistics for the snapshot."""

    seed_packages_requested: int
    roots_pinned: int
    roots_unresolved: int
    roots_graph_ok: int
    roots_graph_partial: int
    roots_graph_failed: int
    roots_graph_unknown: int = 0
    roots_resolved_via_deps_dev_exact: int = 0
    roots_resolved_via_npm_lockfile: int = 0
    roots_resolved_via_older_indexed: int = 0
    reused_roots_count: int = 0
    total_unique_nodes: int
    total_installation_occurrences: int = 0
    total_root_context_edges: int
    total_unique_package_edges: int
    edges_by_dependency_type: dict[str, int] = Field(default_factory=dict)
    nodes_with_github_mapping: int
    nodes_without_github_mapping: int
    nodes_github_documented: int = 0
    nodes_github_inferred: int = 0
    global_counts_queried: int
    global_counts_available: int
    global_counts_missing_or_error: int
    cache_hits: int
    cache_misses: int
    warnings_count: int


class SnapshotManifest(BaseModel):
    """Top-level manifest for an exported dependency snapshot."""

    schema_version: str = "1.0.0"
    method_version: str
    snapshot_id: str
    created_at: datetime
    ecosystem: Ecosystem = "npm"
    is_synthetic: bool = False
    python_version: str
    root_manifest_path: str
    outputs: dict[str, str]
    statistics: SnapshotStatistics
    evidence_index: list[EvidenceRef] = Field(default_factory=list)
    coverage_warnings: list[CoverageWarning] = Field(default_factory=list)
    scope_disclaimer: str = (
        "Scoped dependency graph metrics reflect only the pinned seed trees in this snapshot. "
        "Global public dependent counts (deps.dev v3alpha) are exported separately in global_counts.json "
        "and must never be conflated with scoped graph counts."
    )
