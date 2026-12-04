"""SQLAlchemy 2.0 ORM models for STRATUM Feature 3 (namespaced under risk_* tables)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for STRATUM /risk tables."""


class SnapshotRow(Base):
    """Immutable snapshot header and inputs provenance."""

    __tablename__ = "risk_snapshots"

    snapshot_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    manifest_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ecosystem: Mapped[str] = mapped_column(String(32), default="npm")
    inputs_hash: Mapped[str] = mapped_column(String(64), index=True)
    mapper_method_version: Mapped[str] = mapped_column(String(64))
    intelligence_method_version: Mapped[str] = mapped_column(String(64))
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    normalization_d_max: Mapped[float] = mapped_column(Float, default=0.0)
    statistics_json: Mapped[dict[str, Any]] = mapped_column(JSON)


class RawEvidenceRow(Base):
    """Immutable content-addressed raw API or lockfile response evidence."""

    __tablename__ = "risk_raw_evidence"
    __table_args__ = (
        UniqueConstraint("source_url", "sha256", name="uq_risk_raw_evidence_url_sha"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_url: Mapped[str] = mapped_column(Text, index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status_code: Mapped[int] = mapped_column(Integer)
    content_type: Mapped[str | None] = mapped_column(String(255), nullable=True)
    blob_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    envelope_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    raw_body: Mapped[str | None] = mapped_column(Text, nullable=True)


class PackageVersionRow(Base):
    """Normalized package-version record scoped to a snapshot."""

    __tablename__ = "risk_package_versions"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "entity_id", name="uq_risk_pkg_snapshot_entity"),
        Index("ix_risk_pkg_name_ver", "canonical_name", "version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"), index=True
    )
    entity_id: Mapped[str] = mapped_column(String(255), index=True)
    canonical_name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(128))
    ecosystem: Mapped[str] = mapped_column(String(32), default="npm")
    is_seed: Mapped[bool] = mapped_column(Boolean, default=False)
    requested_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    analyzed_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolution_tier: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reused_from_snapshot_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    installation_occurrences_count: Mapped[int] = mapped_column(Integer, default=1)
    dependency_resolution_status: Mapped[str] = mapped_column(String(64))
    data_completeness: Mapped[str] = mapped_column(String(32))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_deprecated: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    deprecated_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    licenses_json: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    npm_maintainers_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    min_depth: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scoped_in_degree: Mapped[int] = mapped_column(Integer, default=0)
    scoped_out_degree: Mapped[int] = mapped_column(Integer, default=0)
    observed_in_roots_json: Mapped[list[str]] = mapped_column(JSON)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON)


class RepositoryMappingRow(Base):
    """GitHub repository mapping with explicit confidence & provenance."""

    __tablename__ = "risk_repository_mappings"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "entity_id", name="uq_risk_repo_snapshot_entity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"), index=True
    )
    entity_id: Mapped[str] = mapped_column(String(255), index=True)
    canonical_repo: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    repo: Mapped[str | None] = mapped_column(String(128), nullable=True)
    subpath: Mapped[str | None] = mapped_column(String(255), nullable=True)
    raw_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    mapping_source: Mapped[str | None] = mapped_column(String(128), nullable=True)
    confidence: Mapped[str] = mapped_column(String(32), default="UNKNOWN")
    candidate_urls_json: Mapped[list[str]] = mapped_column(JSON)


class RootGraphRow(Base):
    """Pinned root resolution context metadata."""

    __tablename__ = "risk_root_graphs"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "package_name", name="uq_risk_root_snapshot_pkg"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"), index=True
    )
    root_entity_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    package_name: Mapped[str] = mapped_column(String(255))
    approval_status: Mapped[str] = mapped_column(String(64), default="core")
    requested_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolved_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    analyzed_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolution_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolution_tier: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolution_status: Mapped[str] = mapped_column(String(32))


class DependencyEdgeRow(Base):
    """Normalized dependency edge preserving root graph context and evidence hash."""

    __tablename__ = "risk_dependency_edges"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "edge_id", name="uq_risk_edge_snapshot_edge"),
        Index("ix_risk_edge_root_target", "snapshot_id", "root_id", "target_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"), index=True
    )
    edge_id: Mapped[str] = mapped_column(String(64))
    root_id: Mapped[str] = mapped_column(String(255), index=True)
    source_id: Mapped[str] = mapped_column(String(255), index=True)
    target_id: Mapped[str] = mapped_column(String(255), index=True)
    relation: Mapped[str] = mapped_column(String(32), default="depends_on")
    dependency_type: Mapped[str] = mapped_column(String(32), default="REGULAR")
    declared_alias: Mapped[str | None] = mapped_column(String(255), nullable=True)
    requirement: Mapped[str | None] = mapped_column(String(255), nullable=True)
    target_relation_in_root: Mapped[str | None] = mapped_column(String(32), nullable=True)
    from_node_index: Mapped[int] = mapped_column(Integer)
    to_node_index: Mapped[int] = mapped_column(Integer)
    source_occurrence_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    target_occurrence_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source_occurrence_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_occurrence_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_depth_in_root: Mapped[int | None] = mapped_column(Integer, nullable=True)
    target_depth_in_root: Mapped[int | None] = mapped_column(Integer, nullable=True)
    transaction_label: Mapped[str] = mapped_column(String(32), default="NOT_APPLICABLE")
    ownership_label: Mapped[str] = mapped_column(String(32), default="NOT_APPLICABLE")
    funding_label: Mapped[str] = mapped_column(String(32), default="NOT_APPLICABLE")
    overall_label: Mapped[str] = mapped_column(String(32), default="DOCUMENTED")
    evidence_url: Mapped[str] = mapped_column(Text)
    evidence_sha256: Mapped[str] = mapped_column(String(64), index=True)
    evidence_envelope_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_response_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CriticalityMetricRow(Base):
    """STRATUM Metric contract row for dependency criticality components."""

    __tablename__ = "risk_criticality_metrics"
    __table_args__ = (
        UniqueConstraint(
            "snapshot_id",
            "entity_id",
            "component_name",
            name="uq_risk_metric_snapshot_entity_comp",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"), index=True
    )
    entity_id: Mapped[str] = mapped_column(String(255), index=True)
    component_name: Mapped[str] = mapped_column(String(128), index=True)
    value_low: Mapped[float] = mapped_column(Float)
    value_high: Mapped[float | None] = mapped_column(Float, nullable=True)
    method_version: Mapped[str] = mapped_column(String(64))
    inputs_hash: Mapped[str] = mapped_column(String(64))
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    scope: Mapped[str] = mapped_column(String(64))
    ecosystem_wide_upper_bound: Mapped[float | None] = mapped_column(Float, nullable=True)
    scope_root_ids_json: Mapped[list[str]] = mapped_column(JSON)
    evidence_references_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    bounds_explanation: Mapped[str] = mapped_column(Text)


class CoverageWarningRow(Base):
    """Coverage, scope, and failure warnings recorded for a snapshot."""

    __tablename__ = "risk_coverage_warnings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"), index=True
    )
    code: Mapped[str] = mapped_column(String(128), index=True)
    severity: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(64), index=True)
    package_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    root_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    message: Mapped[str] = mapped_column(Text)


class GlobalDependentCountRow(Base):
    """Strictly separate global public deps.dev v3alpha counts."""

    __tablename__ = "risk_global_dependent_counts"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "package_id", name="uq_risk_global_snapshot_pkg"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"), index=True
    )
    package_id: Mapped[str] = mapped_column(String(255), index=True)
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(128))
    scope: Mapped[str] = mapped_column(String(64), default="GLOBAL_PUBLIC_ECOSYSTEM")
    dependent_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    direct_dependent_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    indirect_dependent_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(32))
    warning: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
