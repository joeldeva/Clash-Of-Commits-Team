"""Tests for snapshot file exports and CLI inspection/verification commands."""

from __future__ import annotations

import json
from pathlib import Path

from stratum_risk.cache import RawResponseCache
from stratum_risk.cli import main as cli_main
from stratum_risk.clients.deps_dev import DepsDevClient
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.exporters import export_collection
from stratum_risk.http_client import ResilientHttpClient
from stratum_risk.mapper import DependencyMapper
from stratum_risk.models import SeedPackageSpec, SeedSetConfig
from tests.test_mapper_offline import build_fixture_transport


def test_export_and_cli_inspect_verify(tmp_path: Path, monkeypatch) -> None:
    cache_dir = tmp_path / "cache"
    snap_dir = tmp_path / "snapshot"
    settings = Settings(
        data_dir=tmp_path,
        cache_dir=cache_dir,
        output_dir=snap_dir,
        max_retries=2,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )
    cache = RawResponseCache(cache_dir)
    transport = build_fixture_transport()

    seeds = SeedSetConfig(
        packages=[
            SeedPackageSpec(name="@noble/hashes", requested_version="1.4.0"),
            SeedPackageSpec(name="@scure/base", requested_version="1.1.7"),
        ]
    )

    with ResilientHttpClient(settings=settings, cache=cache, transport=transport) as http:
        mapper = DependencyMapper(
            settings=settings,
            deps_dev=DepsDevClient(http=http, enable_v3alpha_dependents=True),
            npm_registry=NpmRegistryClient(http=http),
        )
        manifest = mapper.resolve_seeds(seeds, manifest_id="cli-test-roots")
        result = mapper.collect_snapshot(
            manifest, snapshot_id="cli-test-snap", v3alpha_scope="roots", is_synthetic=True
        )

    written = export_collection(result, snap_dir)
    for path in written.values():
        assert path.is_file()

    # Check global_counts.json is strictly separate and labelled
    global_json = json.loads((snap_dir / "global_counts.json").read_text(encoding="utf-8"))
    assert global_json["scope"] == "GLOBAL_PUBLIC_ECOSYSTEM"
    assert global_json["is_synthetic"] is True

    # Point CLI env to tmp_path cache and verify CLI commands work offline
    monkeypatch.setenv("STRATUM_CACHE_DIR", str(cache_dir))
    assert cli_main(["inspect", "--snapshot-dir", str(snap_dir), "--top", "5"]) == 0
    assert cli_main(["analyze", "--snapshot-dir", str(snap_dir)]) == 0
    intelligence_json = json.loads(
        (snap_dir / "dependency_intelligence.json").read_text(encoding="utf-8")
    )
    metric_json = json.loads((snap_dir / "metric_records.json").read_text(encoding="utf-8"))
    assert intelligence_json["scope"] == "SCOPED_SEED_SNAPSHOT"
    assert metric_json["records"]
    assert set(metric_json["records"][0]) >= {
        "entity_id",
        "component_name",
        "value_low",
        "value_high",
        "method_version",
        "inputs_hash",
        "computed_at",
        "scope",
        "evidence_references",
    }
    assert cli_main(["verify-cache", "--snapshot-dir", str(snap_dir)]) == 0
