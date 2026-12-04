"""Tests for TTL caching, immutable history, snapshot diffs, Alembic/DB adapter, and portable bundles."""

from __future__ import annotations

import io
import json
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from stratum_risk import (
    compare_snapshots_report,
    export_snapshot_bundle,
    import_snapshot_bundle,
)
from stratum_risk.bundle import BundleEntry, PortableBundleManifest
from stratum_risk.cache import RawResponseCache, sha256_bytes
from stratum_risk.config import Settings
from stratum_risk.db import DatabaseStorageAdapter
from stratum_risk.integration import PipelineValidationError, run_pipeline, validate_seed_config
from stratum_risk.models import SeedPackageSpec, SeedSetConfig
from tests.test_mapper_offline import build_fixture_transport

RISK_ROOT = Path(__file__).resolve().parent.parent


def test_cache_ttl_and_immutable_blobs(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    cache = RawResponseCache(
        cache_dir=cache_dir, blobs_dir=blobs_dir, mode="read_write", default_ttl_seconds=60.0
    )
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    rec1 = cache.put("https://registry.npmjs.org/-/package/viem/dist-tags", 200, '{"latest":"2.0.0"}', fetched_at=t0)
    assert cache.get(rec1.source_url, now=t0 + timedelta(seconds=30)) is not None
    # Expired in read_write mode
    assert cache.get(rec1.source_url, now=t0 + timedelta(seconds=120)) is None

    # Refresh writes new active cache entry, but old SHA-256 blob remains immutable on disk
    rec2 = cache.put("https://registry.npmjs.org/-/package/viem/dist-tags", 200, '{"latest":"2.1.0"}', fetched_at=t0 + timedelta(seconds=120))
    assert rec1.sha256 != rec2.sha256
    assert cache.read_blob(rec1.sha256) is not None
    assert cache.read_blob(rec2.sha256) is not None

    # read_only mode ignores TTL expiration so historical offline replays never fail
    ro_cache = RawResponseCache(
        cache_dir=cache_dir, blobs_dir=blobs_dir, mode="read_only", default_ttl_seconds=1.0
    )
    assert ro_cache.get(rec2.source_url, now=t0 + timedelta(days=365)) is not None

    with pytest.raises(ValueError, match="64 lowercase hexadecimal"):
        cache.read_blob("../outside")


def test_bundle_import_rejects_path_traversal_before_writing(tmp_path: Path) -> None:
    payload = b"owned"
    malicious_path = "snapshot/../../outside.txt"
    manifest = PortableBundleManifest(
        snapshot_id="malicious",
        created_at=datetime(2026, 12, 4, tzinfo=timezone.utc),
        snapshot_files=[
            BundleEntry(
                archive_path=malicious_path,
                sha256=sha256_bytes(payload),
                bytes=len(payload),
            )
        ],
    )
    bundle_path = tmp_path / "malicious.tar.gz"
    with tarfile.open(bundle_path, mode="w:gz") as tar:
        payload_info = tarfile.TarInfo(malicious_path)
        payload_info.size = len(payload)
        tar.addfile(payload_info, io.BytesIO(payload))
        manifest_bytes = manifest.model_dump_json().encode("utf-8")
        manifest_info = tarfile.TarInfo("bundle_manifest.json")
        manifest_info.size = len(manifest_bytes)
        tar.addfile(manifest_info, io.BytesIO(manifest_bytes))

    target = tmp_path / "imported" / "snapshot"
    with pytest.raises(ValueError, match="Invalid snapshot archive path"):
        import_snapshot_bundle(bundle_path, target)
    assert not target.exists()
    assert not (tmp_path / "outside.txt").exists()


@pytest.mark.parametrize(
    "requested_version",
    ["file:../../private-package", "git+https://example.invalid/repo.git", "^1.2.3"],
)
def test_seed_validation_rejects_non_exact_npm_specs(requested_version: str) -> None:
    config = SeedSetConfig(
        packages=[SeedPackageSpec(name="probe", requested_version=requested_version)]
    )
    errors = validate_seed_config(config)
    assert [error.code for error in errors] == ["NON_EXACT_NPM_VERSION"]

    exact_config = SeedSetConfig(
        packages=[SeedPackageSpec(name="probe", requested_version="1.2.3-rc.1+build.5")]
    )
    assert validate_seed_config(exact_config) == []


def test_immutable_history_incremental_diff_db_and_bundle(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    hist_dir = tmp_path / "history"
    snap1_dir = tmp_path / "snap1"
    snap2_dir = tmp_path / "snap2"

    settings = Settings(
        data_dir=tmp_path,
        cache_dir=cache_dir,
        blobs_dir=blobs_dir,
        output_dir=snap1_dir,
        max_retries=1,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
        max_concurrency=2,
    )
    transport = build_fixture_transport()

    seeds_v1 = SeedSetConfig(
        packages=[
            SeedPackageSpec(name="@noble/hashes", requested_version="1.4.0"),
            SeedPackageSpec(name="@scure/base", requested_version="1.1.7"),
        ]
    )
    res1 = run_pipeline(
        settings=settings,
        seed_config=seeds_v1,
        output_dir=snap1_dir,
        history_dir=hist_dir,
        snapshot_id="snap-v1",
        computed_at=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
        is_synthetic=True,
        transport=transport,
    )
    assert (hist_dir / "snap-v1" / "integration_manifest.json").is_file()

    # Refusing to overwrite immutable historical snapshot
    with pytest.raises(PipelineValidationError) as exc_info:
        run_pipeline(
            settings=settings,
            seed_config=seeds_v1,
            output_dir=snap1_dir,
            history_dir=hist_dir,
            snapshot_id="snap-v1",
            is_synthetic=True,
            transport=transport,
        )
    assert exc_info.value.errors[0].code == "IMMUTABLE_SNAPSHOT_EXISTS"

    # Incremental second run adding viem
    seeds_v2 = SeedSetConfig(
        packages=[
            SeedPackageSpec(name="@noble/hashes", requested_version="1.4.0"),
            SeedPackageSpec(name="@scure/base", requested_version="1.1.7"),
            SeedPackageSpec(name="viem", requested_version="2.21.0"),
        ]
    )
    res2 = run_pipeline(
        settings=settings,
        seed_config=seeds_v2,
        output_dir=snap2_dir,
        history_dir=hist_dir,
        incremental_base_dir=snap1_dir,
        snapshot_id="snap-v2",
        computed_at=datetime(2026, 12, 4, 11, 0, 0, tzinfo=timezone.utc),
        is_synthetic=True,
        transport=transport,
    )
    assert res2.criticality.count > res1.criticality.count
    for artifact in res2.integration_manifest.artifacts.values():
        artifact_bytes = (snap2_dir / artifact.path).read_bytes()
        assert artifact.bytes == len(artifact_bytes)
        assert artifact.sha256 == sha256_bytes(artifact_bytes)

    # Snapshot comparison
    diff = compare_snapshots_report(snap1_dir, snap2_dir)
    assert diff.added_roots == ["viem"]
    assert "npm:viem@2.21.0" in diff.added_nodes
    assert len(diff.added_edges) > 0

    # Alembic migration + DatabaseStorageAdapter round-trip (SQLite test target)
    db_file = tmp_path / "test_risk.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    alembic_cfg = Config(str(RISK_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(RISK_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")

    adapter = DatabaseStorageAdapter(db_url)
    assert adapter.ingest_snapshot(snap2_dir, cache_dir=cache_dir) == "snap-v2"
    with pytest.raises(ValueError, match="refusing to overwrite"):
        adapter.ingest_snapshot(snap2_dir, cache_dir=cache_dir)
    assert adapter.list_snapshots()[0]["snapshot_id"] == "snap-v2"
    top_db = adapter.query_top_criticality("snap-v2", limit=5)
    assert top_db and top_db[0]["ecosystem_wide_upper_bound"] is None

    db_export_dir = tmp_path / "db_exported"
    exported = adapter.export_snapshot_json("snap-v2", db_export_dir)
    gc_db = json.loads(exported["global_counts"].read_text(encoding="utf-8"))
    scure_gc = next(r for r in gc_db["records"] if r["package_id"] == "npm:@scure/base@1.1.7")
    assert scure_gc["dependent_count"] is None  # Null preserved in DB!

    # Portable sanitized bundle export + import + offline replay
    snapshot_manifest = json.loads(
        (snap2_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    historical_evidence = snapshot_manifest["evidence_index"][0]
    RawResponseCache(cache_dir=cache_dir, blobs_dir=blobs_dir).put(
        historical_evidence["source_url"], 200, '{"newer":"response"}'
    )
    bundle_file = tmp_path / "snap-v2.tar.gz"
    bm = export_snapshot_bundle(snap2_dir, bundle_file, cache_dir=cache_dir)
    assert bm.sanitized is True
    assert len(bm.raw_evidence_files) > 0
    with tarfile.open(bundle_file, mode="r:gz") as tar:
        bundled_records = [
            json.loads(tar.extractfile(member).read())
            for member in tar.getmembers()
            if member.isfile() and member.name.startswith("raw_evidence/")
        ]
    bundled_historical = next(
        record
        for record in bundled_records
        if record["source_url"] == historical_evidence["source_url"]
    )
    assert bundled_historical["sha256"] == historical_evidence["sha256"]

    imported_snap = tmp_path / "imported" / "snapshots" / "snap-v2"
    imported_cache = tmp_path / "imported" / "cache" / "raw"
    imported_bm = import_snapshot_bundle(bundle_file, imported_snap, target_cache_dir=imported_cache)
    assert imported_bm.snapshot_id == "snap-v2"
    assert (imported_snap / "criticality.json").read_text(encoding="utf-8") == (
        snap2_dir / "criticality.json"
    ).read_text(encoding="utf-8")
