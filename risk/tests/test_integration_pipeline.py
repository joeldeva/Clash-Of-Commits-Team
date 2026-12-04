"""Integration tests for end-to-end pipeline, deterministic exports, replay, and Member 4 API."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from stratum_risk import (
    BlastRadiusQueryRequest,
    CytoscapeQueryRequest,
    PipelineRunRequest,
    get_blast_radius,
    get_criticality_report,
    get_cytoscape_graph,
    get_global_counts,
    get_integration_manifest,
    get_repository_mappings,
    query_blast_radius,
    query_cytoscape_graph,
    run_dependency_pipeline,
)
from stratum_risk.cli import main as cli_main
from stratum_risk.config import Settings
from stratum_risk.integration import (
    PipelineValidationError,
    run_pipeline,
    validate_root_manifest,
    validate_seed_config,
)
from stratum_risk.models import PinnedRootEntry, RootManifest, SeedPackageSpec, SeedSetConfig
from tests.test_mapper_offline import build_fixture_transport

FIXED_TS = datetime(2026, 12, 4, 12, 30, 0, tzinfo=timezone.utc)
RISK_ROOT = Path(__file__).resolve().parent.parent


def test_end_to_end_pipeline_is_deterministic_and_exports_all_schemas(tmp_path: Path) -> None:
    seeds = SeedSetConfig(
        packages=[
            SeedPackageSpec(name="viem", requested_version="latest"),
            SeedPackageSpec(name="@noble/hashes", requested_version="latest"),
            SeedPackageSpec(name="@scure/base", requested_version="latest"),
            SeedPackageSpec(name="zero-deps-pkg", requested_version="latest"),
        ]
    )
    transport = build_fixture_transport()

    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"
    out_b2 = tmp_path / "run_b2"
    out_c = tmp_path / "run_c"
    shared_cache = tmp_path / "shared_cache"

    settings_a = Settings(
        data_dir=tmp_path / "data_a",
        cache_dir=shared_cache,
        output_dir=out_a,
        cache_mode="read_write",
        max_retries=2,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )
    settings_b = Settings(
        data_dir=tmp_path / "data_b",
        cache_dir=shared_cache,
        output_dir=out_b,
        cache_mode="read_only",
        max_retries=2,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )

    res_a = run_pipeline(
        settings=settings_a,
        seed_config=seeds,
        output_dir=out_a,
        snapshot_id="deterministic-snap",
        computed_at=FIXED_TS,
        include_html_preview=True,
        is_synthetic=True,
        transport=transport,
    )
    res_b = run_pipeline(
        settings=settings_b,
        seed_config=seeds,
        output_dir=out_b,
        snapshot_id="deterministic-snap",
        computed_at=FIXED_TS,
        include_html_preview=True,
        is_synthetic=True,
    )
    res_b2 = run_pipeline(
        settings=settings_b,
        seed_config=seeds,
        output_dir=out_b2,
        snapshot_id="deterministic-snap",
        computed_at=FIXED_TS,
        include_html_preview=True,
        is_synthetic=True,
    )
    res_c = run_pipeline(
        snapshot_dir=out_a,
        output_dir=out_c,
        snapshot_id="deterministic-snap",
        computed_at=FIXED_TS,
        include_html_preview=True,
        is_synthetic=True,
    )

    expected_files = {
        "root_manifest.json",
        "nodes.json",
        "edges.json",
        "global_counts.json",
        "scoped_graph.json",
        "snapshot_manifest.json",
        "dependency_intelligence.json",
        "metric_records.json",
        "criticality.json",
        "blast_radius.json",
        "package_repository_mapping.json",
        "cytoscape_elements.json",
        "integration_manifest.json",
        "preview.html",
    }
    assert expected_files.issubset({p.name for p in out_a.iterdir()})
    assert res_a.integration_manifest.inputs_hash == res_b.integration_manifest.inputs_hash
    assert res_a.integration_manifest.inputs_hash == res_b2.integration_manifest.inputs_hash
    assert res_a.integration_manifest.inputs_hash == res_c.integration_manifest.inputs_hash

    for fname in [
        "criticality.json",
        "blast_radius.json",
        "cytoscape_elements.json",
        "dependency_intelligence.json",
        "metric_records.json",
    ]:
        text_a = (out_a / fname).read_text(encoding="utf-8")
        assert text_a == (out_b / fname).read_text(encoding="utf-8")
        assert text_a == (out_c / fname).read_text(encoding="utf-8")

    # Re-analyzing an existing snapshot and repeated cache replays are byte-for-byte identical across all exported artifacts
    for fname in [
        "criticality.json",
        "blast_radius.json",
        "package_repository_mapping.json",
        "cytoscape_elements.json",
        "dependency_intelligence.json",
        "metric_records.json",
        "integration_manifest.json",
        "preview.html",
    ]:
        assert (out_a / fname).read_text(encoding="utf-8") == (out_c / fname).read_text(
            encoding="utf-8"
        )
        assert (out_b / fname).read_text(encoding="utf-8") == (out_b2 / fname).read_text(
            encoding="utf-8"
        )

    # Check team schema compatibility & no invented funding/maintainer data
    edges_json = json.loads((out_a / "edges.json").read_text(encoding="utf-8"))
    for edge in edges_json["edges"]:
        assert edge["relation"] == "depends_on"
        assert edge["funding_label"] == "NOT_APPLICABLE"
        assert edge["transaction_label"] == "NOT_APPLICABLE"
        assert edge["ownership_label"] == "NOT_APPLICABLE"

    crit_json = json.loads((out_a / "criticality.json").read_text(encoding="utf-8"))
    assert crit_json["scope"] == "SCOPED_SEED_SNAPSHOT"
    for rec in crit_json["metric_records"]:
        assert rec["ecosystem_wide_upper_bound"] is None

    # Verify Member 4 Python API against exported snapshot
    manifest = get_integration_manifest(out_a)
    assert manifest.snapshot_id == "deterministic-snap"
    assert manifest.is_synthetic is True

    crit_all = get_criticality_report(out_a)
    assert crit_all.count == len(res_a.criticality.packages)
    scure_crit = get_criticality_report(out_a, "npm:@scure/base@1.1.7")
    assert scure_crit.unique_total_dependent_count == 2
    assert scure_crit.direct_dependent_count == 1
    assert scure_crit.indirect_only_dependent_count == 1

    blast_cached = get_blast_radius(out_a, "npm:@scure/base@1.1.7")
    blast_recomputed = query_blast_radius(
        BlastRadiusQueryRequest(
            snapshot_dir=str(out_a),
            target_entity_id="npm:@scure/base@1.1.7",
            recompute=True,
        )
    )
    assert blast_cached == blast_recomputed
    assert blast_cached.exposure_only is True
    assert blast_cached.actual_failure_observed is False

    cy_all = get_cytoscape_graph(out_a)
    assert cy_all.edge_count == len(edges_json["edges"])
    cy_viem = query_cytoscape_graph(
        CytoscapeQueryRequest(snapshot_dir=str(out_a), root_id="npm:viem@2.21.0")
    )
    assert all(e["data"]["root_id"] == "npm:viem@2.21.0" for e in cy_viem.elements["edges"])

    repo_map = get_repository_mappings(out_a)
    assert repo_map.unmapped_count >= 1  # no-gh-pkg and zero-deps-pkg have no GitHub repo
    gc = get_global_counts(out_a)
    assert gc["scope"] == "GLOBAL_PUBLIC_ECOSYSTEM"


def test_validation_and_structured_errors(tmp_path: Path, capsys) -> None:
    empty_errs = validate_seed_config(SeedSetConfig(packages=[]))
    assert empty_errs[0].code == "EMPTY_SEED_LIST"

    dup_errs = validate_seed_config(
        SeedSetConfig(
            packages=[
                SeedPackageSpec(name="ethers"),
                SeedPackageSpec(name="ethers"),
            ]
        )
    )
    assert dup_errs[0].code == "DUPLICATE_SEED_PACKAGE"

    bad_manifest = RootManifest(
        manifest_id="bad",
        created_at=FIXED_TS,
        seed_count=1,
        pinned_count=1,
        unresolved_count=0,
        roots=[
            PinnedRootEntry(
                package_id="npm:ethers@1.0.0",
                name="ethers",
                resolved_version="2.0.0",
                resolution_status="pinned",
            )
        ],
    )
    manifest_errs = validate_root_manifest(bad_manifest)
    assert manifest_errs[0].code == "MISMATCHED_ROOT_PACKAGE_ID"

    with pytest.raises(PipelineValidationError):
        run_pipeline(seed_config=SeedSetConfig(packages=[]), output_dir=tmp_path / "out")

    # Conflicting snapshot_dir + manifest_path must error explicitly
    with pytest.raises(PipelineValidationError) as conflict_exc:
        run_pipeline(
            snapshot_dir=tmp_path / "snap",
            manifest_path=tmp_path / "manifest.json",
            output_dir=tmp_path / "out",
        )
    assert conflict_exc.value.errors[0].code == "CONFLICTING_PIPELINE_INPUTS"

    # Malformed JSON seeds file produces structured validation error
    bad_seeds_file = tmp_path / "bad_seeds.json"
    bad_seeds_file.write_text("{not valid json", encoding="utf-8")
    bad_resp = run_dependency_pipeline(
        PipelineRunRequest(
            seeds_file=str(bad_seeds_file),
            output_dir=str(tmp_path / "out"),
        )
    )
    assert bad_resp.ok is False
    assert bad_resp.errors[0].code == "INVALID_SEEDS_FILE"

    # Member 4 Python facade returns structured error response instead of crashing
    resp = run_dependency_pipeline(
        PipelineRunRequest(
            snapshot_dir=str(tmp_path / "does_not_exist"),
            output_dir=str(tmp_path / "out"),
        )
    )
    assert resp.ok is False
    assert resp.errors[0].code == "MISSING_SNAPSHOT_FILE"

    # CLI structured JSON error reporting
    exit_code = cli_main(
        [
            "run-pipeline",
            "--snapshot-dir",
            str(tmp_path / "does_not_exist"),
            "--out-dir",
            str(tmp_path / "out"),
            "--json-errors",
        ]
    )
    assert exit_code == 2
    stderr_json = json.loads(capsys.readouterr().err)
    assert stderr_json["ok"] is False
    assert stderr_json["errors"][0]["code"] == "MISSING_SNAPSHOT_FILE"


def test_offline_replay_with_captured_real_snapshot_if_present(
    tmp_path: Path, monkeypatch
) -> None:
    real_manifest = RISK_ROOT / "data" / "snapshots" / "root_manifest.json"
    real_cache = RISK_ROOT / "data" / "cache" / "raw"
    if not real_manifest.is_file() or not real_cache.is_dir():
        pytest.skip("Captured real snapshot cache not present in workspace.")

    monkeypatch.setenv("STRATUM_CACHE_DIR", str(real_cache))
    out_dir = tmp_path / "real_replay"
    exit_code = cli_main(
        [
            "run-pipeline",
            "--manifest",
            str(real_manifest),
            "--cache-mode",
            "read_only",
            "--out-dir",
            str(out_dir),
            "--snapshot-id",
            "real-replay-test",
            "--computed-at",
            "2026-12-04T12:20:00Z",
        ]
    )
    assert exit_code == 0

    manifest = get_integration_manifest(out_dir)
    assert manifest.is_synthetic is False
    assert manifest.statistics["roots_pinned"] == 10
    assert manifest.statistics["roots_graph_ok"] == 10
    assert manifest.statistics["total_unique_nodes"] == 184
    assert manifest.statistics["total_root_context_edges"] == 332
    assert (out_dir / "preview.html").is_file()

    real_25_manifest = RISK_ROOT / "data" / "snapshots" / "latest" / "root_manifest.json"
    if real_25_manifest.is_file():
        out_25 = tmp_path / "real_replay_25"
        exit_25 = cli_main(
            [
                "run-pipeline",
                "--manifest",
                str(real_25_manifest),
                "--cache-mode",
                "read_only",
                "--out-dir",
                str(out_25),
                "--snapshot-id",
                "real-replay-25-test",
                "--computed-at",
                "2026-12-04T13:40:25Z",
                "--no-html-preview",
            ]
        )
        assert exit_25 == 0
        m25 = get_integration_manifest(out_25)
        assert m25.statistics["roots_pinned"] == 25
        assert m25.statistics["roots_graph_ok"] == 25
        assert m25.statistics["total_unique_nodes"] == 558
        assert m25.statistics["total_root_context_edges"] == 1609
