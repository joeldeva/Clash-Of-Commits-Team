"""Live PostgreSQL 16 verification tests (runs when STRATUM_POSTGRES_TEST_URL is reachable)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from stratum_risk.db.models import Base
from stratum_risk.db.repository import DatabaseStorageAdapter


RISK_ROOT = Path(__file__).resolve().parent.parent


def _test_pg_url() -> str | None:
    url = os.environ.get("STRATUM_POSTGRES_TEST_URL")
    if not url:
        return None
    try:
        adapter = DatabaseStorageAdapter(url)
        with adapter.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return url
    except Exception:
        return None


@pytest.mark.skipif(
    _test_pg_url() is None,
    reason="STRATUM_POSTGRES_TEST_URL not set or PostgreSQL instance unavailable.",
)
def test_live_postgres16_migrations_indexes_ingest_query_export_and_constraints(
    tmp_path: Path,
) -> None:
    pg_url = _test_pg_url()
    assert pg_url is not None

    alembic_cfg = Config(str(RISK_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(RISK_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", pg_url)

    # Full migration lifecycle: clean -> 0001 -> head -> downgrade 0001 -> head
    command.downgrade(alembic_cfg, "base")
    command.upgrade(alembic_cfg, "0001_initial_risk")
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, "0001_initial_risk")
    command.upgrade(alembic_cfg, "head")

    adapter = DatabaseStorageAdapter(pg_url)
    with adapter.engine.connect() as conn:
        pg_version = conn.execute(text("SELECT version()")).scalar_one()
        assert "PostgreSQL 16" in pg_version

        rows = conn.execute(
            text(
                "SELECT tablename, indexname FROM pg_indexes "
                "WHERE schemaname='public' AND tablename LIKE 'risk_%'"
            )
        ).fetchall()
        pg_indexes = {(r[0], r[1]) for r in rows}

    # Verify every ORM-declared index is present in PostgreSQL 16
    missing_indexes: list[tuple[str, str]] = []
    for table in Base.metadata.sorted_tables:
        for idx in table.indexes:
            if (table.name, idx.name) not in pg_indexes:
                missing_indexes.append((table.name, str(idx.name)))
    assert not missing_indexes

    snap_dir = RISK_ROOT / "data" / "snapshots" / "latest"
    cache_dir = RISK_ROOT / "data" / "cache" / "raw"
    snap_id = adapter.ingest_snapshot(snap_dir, cache_dir=cache_dir, verify_checksums=True)
    assert snap_id == "snapshot-20261204T151000Z"

    # Idempotency on identical snapshot
    assert (
        adapter.ingest_snapshot(
            snap_dir, cache_dir=cache_dir, skip_if_exists=True, verify_checksums=True
        )
        == snap_id
    )

    # Rankings, snapshot listing, and SQL edge query
    listed = adapter.list_snapshots()
    assert any(s["snapshot_id"] == snap_id for s in listed)

    top5 = adapter.query_top_criticality(snap_id, limit=5)
    assert len(top5) == 5
    assert top5[0]["entity_id"] == "npm:@solana/errors@8.6.0"
    assert top5[0]["normalized_criticality"] == pytest.approx(1.0)
    assert top5[1]["entity_id"] == "npm:@noble/hashes@1.8.0"
    assert top5[1]["normalized_criticality"] == pytest.approx(0.9329866929689448)

    with Session(adapter.engine) as session:
        rev_count = session.execute(
            text(
                "SELECT count(*) FROM risk_dependency_edges "
                "WHERE snapshot_id = :sid AND target_id = :tid"
            ),
            {"sid": snap_id, "tid": "npm:@noble/hashes@1.8.0"},
        ).scalar_one()
    assert rev_count > 0

    # Round-trip export preserves occurrence IDs and dependency types
    export_dir = tmp_path / "pg_export"
    exported = adapter.export_snapshot_json(snap_id, export_dir)
    edges_payload = json.loads(Path(exported["edges"]).read_text(encoding="utf-8"))
    assert edges_payload["count"] == 1609
    assert all(
        e.get("source_occurrence_id") and e.get("target_occurrence_id")
        for e in edges_payload["edges"]
    )
    dep_types = {e["dependency_type"] for e in edges_payload["edges"]}
    assert {"REGULAR", "PEER", "OPTIONAL", "OPTIONAL_PEER"}.issubset(dep_types)

    # Transaction rollback + FK constraint enforcement
    with pytest.raises(IntegrityError):
        with Session(adapter.engine) as session:
            session.execute(
                text(
                    "INSERT INTO risk_dependency_edges "
                    "(snapshot_id, edge_id, root_id, source_id, target_id, relation, "
                    "from_node_index, to_node_index, transaction_label, ownership_label, "
                    "funding_label, overall_label, evidence_url, evidence_sha256, observed_at) "
                    "VALUES ('nonexistent-snap', 'e1', 'r1', 's1', 't1', 'depends_on', "
                    "0, 1, 'NOT_APPLICABLE', 'NOT_APPLICABLE', 'NOT_APPLICABLE', 'DOCUMENTED', "
                    "'https://example.com', '0000', NOW())"
                )
            )
            session.commit()
