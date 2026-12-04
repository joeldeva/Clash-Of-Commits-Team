"""Align PostgreSQL indexes with ORM declarations and add occurrence/provenance columns.

Revision ID: 0002_align_orm_indexes
Revises: 0001_initial_risk
Create Date: 2026-12-04 20:30:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_align_orm_indexes"
down_revision = "0001_initial_risk"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "risk_raw_evidence",
        sa.Column("envelope_id", sa.String(length=64), nullable=True),
    )
    op.create_index("ix_risk_raw_evidence_envelope_id", "risk_raw_evidence", ["envelope_id"])
    op.create_index("ix_risk_raw_evidence_source_url", "risk_raw_evidence", ["source_url"])

    op.add_column(
        "risk_package_versions",
        sa.Column("reused_from_snapshot_id", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "risk_package_versions",
        sa.Column(
            "installation_occurrences_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
    )
    op.create_index("ix_risk_package_versions_entity_id", "risk_package_versions", ["entity_id"])

    op.create_index(
        "ix_risk_repository_mappings_entity_id", "risk_repository_mappings", ["entity_id"]
    )
    op.create_index(
        "ix_risk_repository_mappings_canonical_repo",
        "risk_repository_mappings",
        ["canonical_repo"],
    )

    op.create_index("ix_risk_root_graphs_root_entity_id", "risk_root_graphs", ["root_entity_id"])

    op.add_column(
        "risk_dependency_edges",
        sa.Column(
            "dependency_type",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'REGULAR'"),
        ),
    )
    op.add_column(
        "risk_dependency_edges",
        sa.Column("declared_alias", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "risk_dependency_edges",
        sa.Column("source_occurrence_id", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "risk_dependency_edges",
        sa.Column("target_occurrence_id", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "risk_dependency_edges",
        sa.Column("source_occurrence_path", sa.Text(), nullable=True),
    )
    op.add_column(
        "risk_dependency_edges",
        sa.Column("target_occurrence_path", sa.Text(), nullable=True),
    )
    op.add_column(
        "risk_dependency_edges",
        sa.Column("evidence_envelope_id", sa.String(length=64), nullable=True),
    )
    op.create_index("ix_risk_dependency_edges_snapshot_id", "risk_dependency_edges", ["snapshot_id"])
    op.create_index("ix_risk_dependency_edges_root_id", "risk_dependency_edges", ["root_id"])
    op.create_index("ix_risk_dependency_edges_source_id", "risk_dependency_edges", ["source_id"])
    op.create_index("ix_risk_dependency_edges_target_id", "risk_dependency_edges", ["target_id"])
    op.create_index(
        "ix_risk_dependency_edges_evidence_sha256",
        "risk_dependency_edges",
        ["evidence_sha256"],
    )

    op.create_index(
        "ix_risk_criticality_metrics_entity_id", "risk_criticality_metrics", ["entity_id"]
    )
    op.create_index(
        "ix_risk_criticality_metrics_component_name",
        "risk_criticality_metrics",
        ["component_name"],
    )

    op.create_index("ix_risk_coverage_warnings_code", "risk_coverage_warnings", ["code"])
    op.create_index("ix_risk_coverage_warnings_category", "risk_coverage_warnings", ["category"])

    op.create_index(
        "ix_risk_global_dependent_counts_package_id",
        "risk_global_dependent_counts",
        ["package_id"],
    )

    # Align snapshot_id index names created with short names in 0001 with ORM defaults
    _rename_map = [
        ("risk_package_versions", "ix_risk_pkg_snapshot", "ix_risk_package_versions_snapshot_id"),
        ("risk_repository_mappings", "ix_risk_repo_snapshot", "ix_risk_repository_mappings_snapshot_id"),
        ("risk_root_graphs", "ix_risk_root_snapshot", "ix_risk_root_graphs_snapshot_id"),
        ("risk_criticality_metrics", "ix_risk_metric_snapshot", "ix_risk_criticality_metrics_snapshot_id"),
        ("risk_coverage_warnings", "ix_risk_warn_snapshot", "ix_risk_coverage_warnings_snapshot_id"),
        ("risk_global_dependent_counts", "ix_risk_global_snapshot", "ix_risk_global_dependent_counts_snapshot_id"),
    ]
    for tbl, old_ix, new_ix in _rename_map:
        op.drop_index(old_ix, table_name=tbl)
        op.create_index(new_ix, tbl, ["snapshot_id"])


def downgrade() -> None:
    _rename_map = [
        ("risk_package_versions", "ix_risk_pkg_snapshot", "ix_risk_package_versions_snapshot_id"),
        ("risk_repository_mappings", "ix_risk_repo_snapshot", "ix_risk_repository_mappings_snapshot_id"),
        ("risk_root_graphs", "ix_risk_root_snapshot", "ix_risk_root_graphs_snapshot_id"),
        ("risk_criticality_metrics", "ix_risk_metric_snapshot", "ix_risk_criticality_metrics_snapshot_id"),
        ("risk_coverage_warnings", "ix_risk_warn_snapshot", "ix_risk_coverage_warnings_snapshot_id"),
        ("risk_global_dependent_counts", "ix_risk_global_snapshot", "ix_risk_global_dependent_counts_snapshot_id"),
    ]
    for tbl, old_ix, new_ix in reversed(_rename_map):
        op.drop_index(new_ix, table_name=tbl)
        op.create_index(old_ix, tbl, ["snapshot_id"])

    op.drop_index(
        "ix_risk_global_dependent_counts_package_id",
        table_name="risk_global_dependent_counts",
    )
    op.drop_index("ix_risk_coverage_warnings_category", table_name="risk_coverage_warnings")
    op.drop_index("ix_risk_coverage_warnings_code", table_name="risk_coverage_warnings")
    op.drop_index("ix_risk_criticality_metrics_component_name", table_name="risk_criticality_metrics")
    op.drop_index("ix_risk_criticality_metrics_entity_id", table_name="risk_criticality_metrics")

    op.drop_index("ix_risk_dependency_edges_evidence_sha256", table_name="risk_dependency_edges")
    op.drop_index("ix_risk_dependency_edges_target_id", table_name="risk_dependency_edges")
    op.drop_index("ix_risk_dependency_edges_source_id", table_name="risk_dependency_edges")
    op.drop_index("ix_risk_dependency_edges_root_id", table_name="risk_dependency_edges")
    op.drop_index("ix_risk_dependency_edges_snapshot_id", table_name="risk_dependency_edges")
    op.drop_column("risk_dependency_edges", "evidence_envelope_id")
    op.drop_column("risk_dependency_edges", "target_occurrence_path")
    op.drop_column("risk_dependency_edges", "source_occurrence_path")
    op.drop_column("risk_dependency_edges", "target_occurrence_id")
    op.drop_column("risk_dependency_edges", "source_occurrence_id")
    op.drop_column("risk_dependency_edges", "declared_alias")
    op.drop_column("risk_dependency_edges", "dependency_type")

    op.drop_index("ix_risk_root_graphs_root_entity_id", table_name="risk_root_graphs")
    op.drop_index("ix_risk_repository_mappings_canonical_repo", table_name="risk_repository_mappings")
    op.drop_index("ix_risk_repository_mappings_entity_id", table_name="risk_repository_mappings")

    op.drop_index("ix_risk_package_versions_entity_id", table_name="risk_package_versions")
    op.drop_column("risk_package_versions", "installation_occurrences_count")
    op.drop_column("risk_package_versions", "reused_from_snapshot_id")

    op.drop_index("ix_risk_raw_evidence_source_url", table_name="risk_raw_evidence")
    op.drop_index("ix_risk_raw_evidence_envelope_id", table_name="risk_raw_evidence")
    op.drop_column("risk_raw_evidence", "envelope_id")
