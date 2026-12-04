"""Initial STRATUM Feature 3 (/risk) schema under risk_* tables.

Revision ID: 0001_initial_risk
Revises:
Create Date: 2026-12-04 18:45:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_risk"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "risk_snapshots",
        sa.Column("snapshot_id", sa.String(length=128), primary_key=True),
        sa.Column("manifest_id", sa.String(length=128), nullable=True),
        sa.Column("ecosystem", sa.String(length=32), nullable=False),
        sa.Column("inputs_hash", sa.String(length=64), nullable=False),
        sa.Column("mapper_method_version", sa.String(length=64), nullable=False),
        sa.Column("intelligence_method_version", sa.String(length=64), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("normalization_d_max", sa.Float(), nullable=False),
        sa.Column("statistics_json", sa.JSON(), nullable=False),
    )
    op.create_index("ix_risk_snapshots_inputs_hash", "risk_snapshots", ["inputs_hash"])

    op.create_table(
        "risk_raw_evidence",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("content_type", sa.String(length=255), nullable=True),
        sa.Column("blob_ref", sa.String(length=255), nullable=True),
        sa.Column("raw_body", sa.Text(), nullable=True),
        sa.UniqueConstraint("source_url", "sha256", name="uq_risk_raw_evidence_url_sha"),
    )
    op.create_index("ix_risk_raw_evidence_sha256", "risk_raw_evidence", ["sha256"])

    op.create_table(
        "risk_package_versions",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "snapshot_id",
            sa.String(length=128),
            sa.ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entity_id", sa.String(length=255), nullable=False),
        sa.Column("canonical_name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("ecosystem", sa.String(length=32), nullable=False),
        sa.Column("is_seed", sa.Boolean(), nullable=False),
        sa.Column("requested_version", sa.String(length=128), nullable=True),
        sa.Column("analyzed_version", sa.String(length=128), nullable=True),
        sa.Column("resolution_tier", sa.String(length=64), nullable=True),
        sa.Column("dependency_resolution_status", sa.String(length=64), nullable=False),
        sa.Column("data_completeness", sa.String(length=32), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_deprecated", sa.Boolean(), nullable=True),
        sa.Column("deprecated_reason", sa.Text(), nullable=True),
        sa.Column("licenses_json", sa.JSON(), nullable=True),
        sa.Column("npm_maintainers_count", sa.Integer(), nullable=True),
        sa.Column("min_depth", sa.Integer(), nullable=True),
        sa.Column("scoped_in_degree", sa.Integer(), nullable=False),
        sa.Column("scoped_out_degree", sa.Integer(), nullable=False),
        sa.Column("observed_in_roots_json", sa.JSON(), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.UniqueConstraint("snapshot_id", "entity_id", name="uq_risk_pkg_snapshot_entity"),
    )
    op.create_index("ix_risk_pkg_snapshot", "risk_package_versions", ["snapshot_id"])
    op.create_index("ix_risk_pkg_name_ver", "risk_package_versions", ["canonical_name", "version"])

    op.create_table(
        "risk_repository_mappings",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "snapshot_id",
            sa.String(length=128),
            sa.ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entity_id", sa.String(length=255), nullable=False),
        sa.Column("canonical_repo", sa.String(length=255), nullable=True),
        sa.Column("owner", sa.String(length=128), nullable=True),
        sa.Column("repo", sa.String(length=128), nullable=True),
        sa.Column("subpath", sa.String(length=255), nullable=True),
        sa.Column("raw_url", sa.Text(), nullable=True),
        sa.Column("mapping_source", sa.String(length=128), nullable=True),
        sa.Column("confidence", sa.String(length=32), nullable=False),
        sa.Column("candidate_urls_json", sa.JSON(), nullable=False),
        sa.UniqueConstraint("snapshot_id", "entity_id", name="uq_risk_repo_snapshot_entity"),
    )
    op.create_index("ix_risk_repo_snapshot", "risk_repository_mappings", ["snapshot_id"])

    op.create_table(
        "risk_root_graphs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "snapshot_id",
            sa.String(length=128),
            sa.ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("root_entity_id", sa.String(length=255), nullable=True),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("approval_status", sa.String(length=64), nullable=False),
        sa.Column("requested_version", sa.String(length=128), nullable=True),
        sa.Column("resolved_version", sa.String(length=128), nullable=True),
        sa.Column("analyzed_version", sa.String(length=128), nullable=True),
        sa.Column("resolution_source", sa.String(length=64), nullable=True),
        sa.Column("resolution_tier", sa.String(length=64), nullable=True),
        sa.Column("resolution_status", sa.String(length=32), nullable=False),
        sa.UniqueConstraint("snapshot_id", "package_name", name="uq_risk_root_snapshot_pkg"),
    )
    op.create_index("ix_risk_root_snapshot", "risk_root_graphs", ["snapshot_id"])

    op.create_table(
        "risk_dependency_edges",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "snapshot_id",
            sa.String(length=128),
            sa.ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("edge_id", sa.String(length=64), nullable=False),
        sa.Column("root_id", sa.String(length=255), nullable=False),
        sa.Column("source_id", sa.String(length=255), nullable=False),
        sa.Column("target_id", sa.String(length=255), nullable=False),
        sa.Column("relation", sa.String(length=32), nullable=False),
        sa.Column("requirement", sa.String(length=255), nullable=True),
        sa.Column("target_relation_in_root", sa.String(length=32), nullable=True),
        sa.Column("from_node_index", sa.Integer(), nullable=False),
        sa.Column("to_node_index", sa.Integer(), nullable=False),
        sa.Column("source_depth_in_root", sa.Integer(), nullable=True),
        sa.Column("target_depth_in_root", sa.Integer(), nullable=True),
        sa.Column("transaction_label", sa.String(length=32), nullable=False),
        sa.Column("ownership_label", sa.String(length=32), nullable=False),
        sa.Column("funding_label", sa.String(length=32), nullable=False),
        sa.Column("overall_label", sa.String(length=32), nullable=False),
        sa.Column("evidence_url", sa.Text(), nullable=False),
        sa.Column("evidence_sha256", sa.String(length=64), nullable=False),
        sa.Column("raw_response_ref", sa.String(length=255), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("snapshot_id", "edge_id", name="uq_risk_edge_snapshot_edge"),
    )
    op.create_index(
        "ix_risk_edge_root_target", "risk_dependency_edges", ["snapshot_id", "root_id", "target_id"]
    )

    op.create_table(
        "risk_criticality_metrics",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "snapshot_id",
            sa.String(length=128),
            sa.ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entity_id", sa.String(length=255), nullable=False),
        sa.Column("component_name", sa.String(length=128), nullable=False),
        sa.Column("value_low", sa.Float(), nullable=False),
        sa.Column("value_high", sa.Float(), nullable=True),
        sa.Column("method_version", sa.String(length=64), nullable=False),
        sa.Column("inputs_hash", sa.String(length=64), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scope", sa.String(length=64), nullable=False),
        sa.Column("ecosystem_wide_upper_bound", sa.Float(), nullable=True),
        sa.Column("scope_root_ids_json", sa.JSON(), nullable=False),
        sa.Column("evidence_references_json", sa.JSON(), nullable=False),
        sa.Column("bounds_explanation", sa.Text(), nullable=False),
        sa.UniqueConstraint(
            "snapshot_id",
            "entity_id",
            "component_name",
            name="uq_risk_metric_snapshot_entity_comp",
        ),
    )
    op.create_index("ix_risk_metric_snapshot", "risk_criticality_metrics", ["snapshot_id"])

    op.create_table(
        "risk_coverage_warnings",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "snapshot_id",
            sa.String(length=128),
            sa.ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("code", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("package_id", sa.String(length=255), nullable=True),
        sa.Column("root_id", sa.String(length=255), nullable=True),
        sa.Column("source_url", sa.Text(), nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
    )
    op.create_index("ix_risk_warn_snapshot", "risk_coverage_warnings", ["snapshot_id"])

    op.create_table(
        "risk_global_dependent_counts",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "snapshot_id",
            sa.String(length=128),
            sa.ForeignKey("risk_snapshots.snapshot_id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("package_id", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("scope", sa.String(length=64), nullable=False),
        sa.Column("dependent_count", sa.Integer(), nullable=True),
        sa.Column("direct_dependent_count", sa.Integer(), nullable=True),
        sa.Column("indirect_dependent_count", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("warning", sa.Text(), nullable=True),
        sa.Column("evidence_url", sa.Text(), nullable=True),
        sa.Column("evidence_sha256", sa.String(length=64), nullable=True),
        sa.UniqueConstraint("snapshot_id", "package_id", name="uq_risk_global_snapshot_pkg"),
    )
    op.create_index("ix_risk_global_snapshot", "risk_global_dependent_counts", ["snapshot_id"])


def downgrade() -> None:
    op.drop_table("risk_global_dependent_counts")
    op.drop_table("risk_coverage_warnings")
    op.drop_table("risk_criticality_metrics")
    op.drop_table("risk_dependency_edges")
    op.drop_table("risk_root_graphs")
    op.drop_table("risk_repository_mappings")
    op.drop_table("risk_package_versions")
    op.drop_table("risk_raw_evidence")
    op.drop_table("risk_snapshots")
