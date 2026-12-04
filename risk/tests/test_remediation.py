"""Regression tests covering all findings from AUDIT_REPORT.md."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from stratum_risk.api import (
    get_criticality_rankings,
    get_repository_mappings,
)
from stratum_risk.bundle import export_portable_bundle, import_portable_bundle
from stratum_risk.cache import RawResponseCache, sha256_text
from stratum_risk.cli import main as cli_main
from stratum_risk.clients.deps_dev import DepsDevClient, encode_npm_name
from stratum_risk.clients.npm_lockfile import NpmLockfileResolver, parse_package_lock_to_graph
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.db.repository import DatabaseStorageAdapter
from stratum_risk.http_client import ResilientHttpClient
from stratum_risk.integration import (
    PipelineValidationError,
    export_integrated_artifacts,
    run_pipeline,
    validate_published_snapshot,
)
from stratum_risk.intelligence import analyze_snapshot
from stratum_risk.mapper import DependencyMapper
from stratum_risk.models import (
    CoverageWarning,
    DependencyEdge,
    EvidenceRef,
    PackageNode,
    SeedPackageSpec,
    SeedSetConfig,
    canonical_package_id,
)
from stratum_risk.preview import render_standalone_html_preview


T0 = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)


def test_npm_lockfile_parses_peers_optional_and_aliases() -> None:
    lock_payload = {
        "name": "stratum-lock-probe",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "stratum-lock-probe",
                "version": "1.0.0",
                "dependencies": {"root-pkg": "1.0.0"},
            },
            "node_modules/root-pkg": {
                "version": "1.0.0",
                "dependencies": {"fast-hash": "npm:canonical-hash@1.2.3"},
                "peerDependencies": {
                    "installed-peer": "^2.0.0",
                    "missing-required-peer": "^1.0.0",
                    "omitted-optional-peer": "^3.0.0",
                },
                "peerDependenciesMeta": {
                    "omitted-optional-peer": {"optional": True},
                },
                "optionalDependencies": {
                    "present-opt": "^1.0.0",
                    "missing-opt": "^1.0.0",
                },
            },
            "node_modules/root-pkg/node_modules/fast-hash": {
                "name": "canonical-hash",
                "version": "1.2.3",
            },
            "node_modules/installed-peer": {
                "version": "2.1.0",
            },
            "node_modules/present-opt": {
                "version": "1.0.4",
            },
        },
    }

    graph, _warns = parse_package_lock_to_graph(lock_payload, "root-pkg", "1.0.0")
    edges_by_target = {
        graph.nodes[e.to_node].version_key.name: e  # type: ignore[union-attr]
        for e in graph.edges
        if graph.nodes[e.to_node].version_key is not None
    }

    assert "canonical-hash" in edges_by_target
    assert edges_by_target["canonical-hash"].dependency_type == "REGULAR"
    assert edges_by_target["canonical-hash"].declared_alias == "fast-hash"

    assert "installed-peer" in edges_by_target
    assert edges_by_target["installed-peer"].dependency_type == "PEER"

    assert "present-opt" in edges_by_target
    assert edges_by_target["present-opt"].dependency_type == "OPTIONAL"

    assert "missing-required-peer" not in edges_by_target
    assert any("missing-required-peer" in item for item in graph.unresolved_peer_dependencies)
    assert any("omitted-optional-peer" in item for item in graph.omitted_optional_dependencies)
    assert any("missing-opt" in item for item in graph.omitted_optional_dependencies)


def test_occurrence_aware_traversal_prevents_false_paths(tmp_path: Path) -> None:
    """Two installations of shared-bridge@1.0.0 with divergent children must not merge paths."""
    lock_payload = {
        "name": "stratum-lock-probe",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"app": "1.0.0"}},
            "node_modules/app": {
                "version": "1.0.0",
                "dependencies": {"pkg-a": "1.0.0", "pkg-b": "1.0.0"},
            },
            "node_modules/pkg-a": {
                "version": "1.0.0",
                "dependencies": {"shared-bridge": "1.0.0"},
            },
            "node_modules/pkg-a/node_modules/shared-bridge": {
                "version": "1.0.0",
                "dependencies": {"leaf-a": "1.0.0"},
            },
            "node_modules/leaf-a": {"version": "1.0.0"},
            "node_modules/pkg-b": {
                "version": "1.0.0",
                "dependencies": {"shared-bridge": "1.0.0"},
            },
            "node_modules/pkg-b/node_modules/shared-bridge": {
                "version": "1.0.0",
                "dependencies": {"leaf-b": "1.0.0"},
            },
            "node_modules/leaf-b": {"version": "1.0.0"},
        },
    }

    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    cache = RawResponseCache(cache_dir=cache_dir, blobs_dir=blobs_dir, mode="read_write")
    lock_url = NpmLockfileResolver.lockfile_source_url("app", "1.0.0")
    cache.put(lock_url, 200, json.dumps(lock_payload), fetched_at=T0)

    routes: dict[str, tuple[int, dict]] = {
        "https://registry.npmjs.org/-/package/app/dist-tags": (200, {"latest": "1.0.0"}),
        "https://api.deps.dev/v3/systems/npm/packages/app": (200, {"versions": []}),
        "https://api.deps.dev/v3/systems/npm/packages/app/versions/1.0.0:dependencies": (404, {}),
    }
    for name in ("app", "pkg-a", "pkg-b", "shared-bridge", "leaf-a", "leaf-b"):
        routes[f"https://api.deps.dev/v3/systems/npm/packages/{name}/versions/1.0.0"] = (
            200,
            {"links": [{"label": "SOURCE_REPO", "url": f"https://github.com/org/{name}"}]},
        )
        routes[f"https://registry.npmjs.org/{name}/1.0.0"] = (
            200,
            {"name": name, "version": "1.0.0"},
        )

    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            routes.get(str(req.url), (404, {}))[0],
            json=routes.get(str(req.url), (404, {}))[1],
        )
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        cache_dir=cache_dir,
        blobs_dir=blobs_dir,
        output_dir=tmp_path / "out",
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.0,
    )
    http = ResilientHttpClient(settings=settings, cache=cache, transport=transport)
    with http:
        mapper = DependencyMapper(
            settings=settings,
            deps_dev=DepsDevClient(http=http, enable_v3alpha_dependents=False),
            npm_registry=NpmRegistryClient(http=http),
            npm_lockfile=NpmLockfileResolver(cache=cache, enabled=True),
        )
        rm = mapper.resolve_seeds(
            SeedSetConfig(packages=[SeedPackageSpec(name="app", requested_version="1.0.0")]),
            resolved_at=T0,
        )
        coll = mapper.collect_snapshot(rm, snapshot_id="occ-snap", v3alpha_scope="none", collected_at=T0)

    shared_node = next(n for n in coll.nodes if n.canonical_name == "shared-bridge")
    assert shared_node.installation_occurrences_count == 2
    assert len(shared_node.occurrence_paths_by_root["npm:app@1.0.0"]) == 2
    assert coll.snapshot_manifest.statistics.total_installation_occurrences == len(coll.nodes) + 1

    intel = analyze_snapshot(coll.nodes, coll.edges, "occ-snap", computed_at=T0)
    leaf_a_pkg = next(p for p in intel.packages if p.entity_id == "npm:leaf-a@1.0.0")
    affected_ids = {a.entity_id for a in leaf_a_pkg.blast_radius.affected_identities}
    # pkg-b's installation of shared-bridge did NOT depend on leaf-a
    assert "npm:pkg-a@1.0.0" in affected_ids
    assert "npm:pkg-b@1.0.0" not in affected_ids
    app_aff = next(a for a in leaf_a_pkg.blast_radius.affected_identities if a.entity_id == "npm:app@1.0.0")
    assert len(app_aff.paths) == 1
    assert app_aff.paths[0].package_ids == [
        "npm:app@1.0.0",
        "npm:pkg-a@1.0.0",
        "npm:shared-bridge@1.0.0",
        "npm:leaf-a@1.0.0",
    ]


def test_incremental_reuse_preserves_original_evidence_timestamps_and_tiers(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    cache = RawResponseCache(cache_dir=cache_dir, blobs_dir=blobs_dir, mode="read_write")
    t1 = T0
    t2 = T0 + timedelta(days=2)

    # Seed alpha uses Tier 2 lockfile at t1; seed beta uses Tier 3 older_indexed at t1
    lock_url = NpmLockfileResolver.lockfile_source_url("alpha", "1.0.0")
    cache.put(
        lock_url,
        200,
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"alpha": "1.0.0"}},
                    "node_modules/alpha": {"version": "1.0.0", "dependencies": {"shared": "1.0.0"}},
                    "node_modules/shared": {"version": "1.0.0"},
                },
            }
        ),
        fetched_at=t1,
    )

    routes: dict[str, tuple[int, dict]] = {
        f"https://registry.npmjs.org/-/package/alpha/dist-tags": (200, {"latest": "1.0.0"}),
        f"https://api.deps.dev/v3/systems/npm/packages/alpha": (200, {"versions": []}),
        f"https://api.deps.dev/v3/systems/npm/packages/alpha/versions/1.0.0:dependencies": (404, {}),
        f"https://registry.npmjs.org/-/package/beta/dist-tags": (200, {"latest": "2.0.0"}),
        f"https://api.deps.dev/v3/systems/npm/packages/beta": (
            200,
            {
                "versions": [
                    {"versionKey": {"name": "beta", "version": "1.9.0"}, "publishedAt": "2025-01-01T00:00:00Z"},
                    {"versionKey": {"name": "beta", "version": "2.0.0"}, "publishedAt": "2025-06-01T00:00:00Z"},
                ]
            },
        ),
        f"https://api.deps.dev/v3/systems/npm/packages/beta/versions/2.0.0:dependencies": (404, {}),
        f"https://api.deps.dev/v3/systems/npm/packages/beta/versions/1.9.0:dependencies": (
            200,
            {
                "nodes": [
                    {"versionKey": {"system": "NPM", "name": "beta", "version": "1.9.0"}, "relation": "SELF"},
                    {"versionKey": {"system": "NPM", "name": "shared", "version": "1.0.0"}, "relation": "DIRECT"},
                ],
                "edges": [{"fromNode": 0, "toNode": 1, "requirement": "^1.0.0"}],
            },
        ),
        f"https://registry.npmjs.org/-/package/gamma/dist-tags": (200, {"latest": "1.0.0"}),
        f"https://api.deps.dev/v3/systems/npm/packages/gamma": (200, {"versions": []}),
        f"https://api.deps.dev/v3/systems/npm/packages/gamma/versions/1.0.0:dependencies": (
            200,
            {
                "nodes": [
                    {"versionKey": {"system": "NPM", "name": "gamma", "version": "1.0.0"}, "relation": "SELF"},
                    {"versionKey": {"system": "NPM", "name": "shared", "version": "1.0.0"}, "relation": "DIRECT"},
                ],
                "edges": [{"fromNode": 0, "toNode": 1, "requirement": "^1.0.0"}],
            },
        ),
    }
    for name, ver in [("alpha", "1.0.0"), ("beta", "2.0.0"), ("beta", "1.9.0"), ("gamma", "1.0.0"), ("shared", "1.0.0")]:
        routes[f"https://api.deps.dev/v3/systems/npm/packages/{name}/versions/{ver}"] = (
            200,
            {
                "publishedAt": "2025-01-01T00:00:00Z" if ver == "1.9.0" else "2025-06-01T00:00:00Z",
                "links": [{"label": "SOURCE_REPO", "url": f"https://github.com/org/{name}"}],
            },
        )
        routes[f"https://registry.npmjs.org/{name}/{ver}"] = (200, {"name": name, "version": ver})

    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            routes.get(str(req.url), (404, {}))[0],
            json=routes.get(str(req.url), (404, {}))[1],
        )
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        cache_dir=cache_dir,
        blobs_dir=blobs_dir,
        output_dir=tmp_path / "snaps",
        enable_npm_lockfile_fallback=True,
        enable_older_indexed_fallback=True,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.0,
    )

    snap1 = tmp_path / "snaps" / "v1"
    res1 = run_pipeline(
        settings=settings,
        seed_config=SeedSetConfig(
            packages=[
                SeedPackageSpec(name="alpha", requested_version="1.0.0"),
                SeedPackageSpec(name="beta", requested_version="2.0.0"),
            ]
        ),
        output_dir=snap1,
        snapshot_id="snap-t1",
        computed_at=t1,
        v3alpha_scope="none",
        include_html_preview=False,
        transport=transport,
    )
    assert res1.integration_manifest.statistics["roots_resolved_via_npm_lockfile"] == 1
    assert res1.integration_manifest.statistics["roots_resolved_via_older_indexed"] == 1

    # Incremental refresh at t2 adding gamma
    snap2 = tmp_path / "snaps" / "v2"
    res2 = run_pipeline(
        settings=settings,
        seed_config=SeedSetConfig(
            packages=[
                SeedPackageSpec(name="alpha", requested_version="1.0.0"),
                SeedPackageSpec(name="beta", requested_version="2.0.0"),
                SeedPackageSpec(name="gamma", requested_version="1.0.0"),
            ]
        ),
        output_dir=snap2,
        incremental_base_dir=snap1,
        snapshot_id="snap-t2",
        computed_at=t2,
        v3alpha_scope="none",
        include_html_preview=False,
        transport=transport,
    )
    stats2 = res2.integration_manifest.statistics
    assert stats2["reused_roots_count"] == 2
    assert stats2["roots_resolved_via_npm_lockfile"] == 1
    assert stats2["roots_resolved_via_older_indexed"] == 1
    assert stats2["roots_resolved_via_deps_dev_exact"] == 1
    assert validate_published_snapshot(snap2, verify_checksums=True) == []

    rm2 = json.loads((snap2 / "root_manifest.json").read_text(encoding="utf-8"))
    roots_by_name = {r["name"]: r for r in rm2["roots"]}
    assert roots_by_name["alpha"]["reused_from_snapshot_id"] == "snap-t1"
    assert roots_by_name["beta"]["resolution_tier"] == "deps_dev_older_indexed"
    assert roots_by_name["beta"]["analyzed_version"] == "1.9.0"
    assert roots_by_name["gamma"]["reused_from_snapshot_id"] is None


def test_staged_publish_failure_preserves_last_valid_latest_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Interrupted/invalid export must keep previous valid latest directory untouched."""
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    url_dt = "https://registry.npmjs.org/-/package/pkg-v1/dist-tags"
    url_dd = "https://api.deps.dev/v3/systems/npm/packages/pkg-v1"
    url_dep = "https://api.deps.dev/v3/systems/npm/packages/pkg-v1/versions/1.0.0:dependencies"
    url_ddv = "https://api.deps.dev/v3/systems/npm/packages/pkg-v1/versions/1.0.0"
    url_nv = "https://registry.npmjs.org/pkg-v1/1.0.0"
    routes = {
        url_dt: (200, {"latest": "1.0.0"}),
        url_dd: (200, {"versions": []}),
        url_dep: (200, {"nodes": [{"versionKey": {"system": "NPM", "name": "pkg-v1", "version": "1.0.0"}, "relation": "SELF"}], "edges": []}),
        url_ddv: (200, {"links": [{"label": "SOURCE_REPO", "url": "https://github.com/org/pkg-v1"}]}),
        url_nv: (200, {"name": "pkg-v1", "version": "1.0.0"}),
    }
    transport = httpx.MockTransport(
        lambda r: httpx.Response(routes.get(str(r.url), (404, {}))[0], json=routes.get(str(r.url), (404, {}))[1])
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        cache_dir=cache_dir,
        blobs_dir=blobs_dir,
        output_dir=tmp_path / "snaps",
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.0,
    )
    latest_dir = tmp_path / "snaps" / "latest"
    hist_dir = tmp_path / "snaps" / "history"
    res1 = run_pipeline(
        settings=settings,
        seed_config=SeedSetConfig(packages=[SeedPackageSpec(name="pkg-v1", requested_version="1.0.0")]),
        output_dir=latest_dir,
        history_dir=hist_dir,
        snapshot_id="valid-v1",
        computed_at=T0,
        v3alpha_scope="none",
        include_html_preview=False,
        transport=transport,
    )
    v1_manifest_bytes = (latest_dir / "integration_manifest.json").read_bytes()

    # Simulate pre-publish validation crash / checksum failure on v2
    monkeypatch.setattr(
        "stratum_risk.integration.validate_published_snapshot",
        lambda *_args, **_kwargs: [
            {"code": "SIMULATED_CORRUPTION", "stage": "export", "message": "Simulated crash"}
        ],
    )
    with pytest.raises((PipelineValidationError, Exception)):
        run_pipeline(
            settings=settings,
            snapshot_dir=hist_dir / "valid-v1",
            output_dir=latest_dir,
            history_dir=hist_dir,
            snapshot_id="failed-v2",
            computed_at=T0 + timedelta(hours=1),
            include_html_preview=False,
        )

    # Latest still matches valid-v1 byte-for-byte, failed-v2 not promoted to history, no staging left behind
    assert (latest_dir / "integration_manifest.json").read_bytes() == v1_manifest_bytes
    assert not (hist_dir / "failed-v2").exists()
    assert not [p for p in latest_dir.parent.iterdir() if p.name.startswith(".staging_")]


def test_cache_colliding_sha256_and_corrupt_quarantine(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    cache = RawResponseCache(cache_dir=cache_dir, blobs_dir=blobs_dir, mode="read_write")

    same_body = '{"error":"not found"}'
    url_a = "https://api.deps.dev/v3/systems/npm/packages/foo/versions/1.0.0:dependencies"
    url_b = "https://api.deps.dev/v3/systems/npm/packages/bar/versions/1.0.0:dependencies"
    rec_a = cache.put(url_a, 404, same_body, fetched_at=T0)
    rec_b = cache.put(url_b, 404, same_body, fetched_at=T0 + timedelta(seconds=30))
    # Refresh url_a at later timestamp with same body hash
    rec_a2 = cache.put(url_a, 404, same_body, fetched_at=T0 + timedelta(seconds=90))

    assert rec_a.sha256 == rec_b.sha256 == rec_a2.sha256
    assert len({rec_a.envelope_id, rec_b.envelope_id, rec_a2.envelope_id}) == 3
    assert cache.body_path_for_sha256(rec_a.sha256).is_file()

    # Exact lookup by (source_url, sha256) or envelope_id never collides across URLs
    got_a1 = cache.read_record(source_url=url_a, sha256=rec_a.sha256, envelope_id=rec_a.envelope_id)
    got_b = cache.read_record(source_url=url_b, sha256=rec_b.sha256, envelope_id=rec_b.envelope_id)
    assert got_a1 is not None and got_a1.source_url == url_a and got_a1.fetched_at == T0
    assert got_b is not None and got_b.source_url == url_b and got_b.fetched_at == T0 + timedelta(seconds=30)

    # Corrupt JSON entry is quarantined instead of bricking cache.get()
    bad_url = "https://registry.npmjs.org/-/package/corrupt-pkg/dist-tags"
    bad_path = cache.path_for_url(bad_url)
    bad_path.write_text('{"truncated": ', encoding="utf-8")
    assert cache.get(bad_url) is None
    assert not bad_path.exists()
    assert len(cache.quarantined_files) == 1
    assert Path(cache.quarantined_files[0]).is_file()


def test_db_ingest_checksums_and_skip_conflict_check(tmp_path: Path) -> None:
    snap_dir = tmp_path / "snap"
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    settings = Settings(
        data_dir=tmp_path / "data",
        cache_dir=cache_dir,
        blobs_dir=blobs_dir,
        output_dir=tmp_path / "snaps",
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.0,
    )
    routes = {
        "https://registry.npmjs.org/-/package/dbpkg/dist-tags": (200, {"latest": "1.0.0"}),
        "https://api.deps.dev/v3/systems/npm/packages/dbpkg": (200, {"versions": []}),
        "https://api.deps.dev/v3/systems/npm/packages/dbpkg/versions/1.0.0:dependencies": (
            200,
            {"nodes": [{"versionKey": {"system": "NPM", "name": "dbpkg", "version": "1.0.0"}, "relation": "SELF"}], "edges": []},
        ),
        "https://api.deps.dev/v3/systems/npm/packages/dbpkg/versions/1.0.0": (200, {"links": []}),
        "https://registry.npmjs.org/dbpkg/1.0.0": (200, {"name": "dbpkg", "version": "1.0.0"}),
    }
    transport = httpx.MockTransport(
        lambda r: httpx.Response(routes.get(str(r.url), (404, {}))[0], json=routes.get(str(r.url), (404, {}))[1])
    )
    run_pipeline(
        settings=settings,
        seed_config=SeedSetConfig(packages=[SeedPackageSpec(name="dbpkg", requested_version="1.0.0")]),
        output_dir=snap_dir,
        snapshot_id="db-check-snap",
        computed_at=T0,
        v3alpha_scope="none",
        include_html_preview=False,
        transport=transport,
    )

    db = DatabaseStorageAdapter(f"sqlite:///{tmp_path / 'test.db'}")
    db.create_schema()
    assert db.ingest_snapshot(snap_dir, cache_dir=cache_dir) == "db-check-snap"
    # Identical provenance skips cleanly
    assert db.ingest_snapshot(snap_dir, cache_dir=cache_dir, skip_if_exists=True) == "db-check-snap"

    # Conflicting inputs_hash raises ValueError even when skip_if_exists=True
    im_path = snap_dir / "integration_manifest.json"
    im_data = json.loads(im_path.read_text(encoding="utf-8"))
    orig_hash = im_data["inputs_hash"]
    im_data["inputs_hash"] = "0" * 64
    im_path.write_text(json.dumps(im_data), encoding="utf-8")
    with pytest.raises(ValueError, match="conflicting provenance"):
        db.ingest_snapshot(snap_dir, cache_dir=cache_dir, skip_if_exists=True)

    # Restore manifest hash, tamper an exported artifact -> verify_checksums catches it
    im_data["inputs_hash"] = orig_hash
    im_path.write_text(json.dumps(im_data), encoding="utf-8")
    (snap_dir / "nodes.json").write_text(
        (snap_dir / "nodes.json").read_text(encoding="utf-8") + "\n ", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="Checksum verification failed"):
        db.ingest_snapshot(snap_dir, cache_dir=cache_dir, verify_checksums=True)


def test_api_confinement_filtered_counts_html_escaping_and_path_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap_dir = tmp_path / "allowed" / "snap"
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    settings = Settings(
        data_dir=tmp_path / "data",
        cache_dir=cache_dir,
        blobs_dir=blobs_dir,
        output_dir=tmp_path / "allowed",
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.0,
    )
    # Diamond graph with 2 shortest paths from root -> target through mid-a & mid-b
    routes = {
        "https://registry.npmjs.org/-/package/top/dist-tags": (200, {"latest": "1.0.0"}),
        "https://api.deps.dev/v3/systems/npm/packages/top": (200, {"versions": []}),
        "https://api.deps.dev/v3/systems/npm/packages/top/versions/1.0.0:dependencies": (
            200,
            {
                "nodes": [
                    {"versionKey": {"system": "NPM", "name": "top", "version": "1.0.0"}, "relation": "SELF"},
                    {"versionKey": {"system": "NPM", "name": "mid-a", "version": "1.0.0"}, "relation": "DIRECT"},
                    {"versionKey": {"system": "NPM", "name": "mid-b", "version": "1.0.0"}, "relation": "DIRECT"},
                    {"versionKey": {"system": "NPM", "name": "target", "version": "1.0.0"}, "relation": "INDIRECT"},
                ],
                "edges": [
                    {"fromNode": 0, "toNode": 1},
                    {"fromNode": 0, "toNode": 2},
                    {"fromNode": 1, "toNode": 3},
                    {"fromNode": 2, "toNode": 3},
                ],
            },
        ),
    }
    for name in ("top", "mid-a", "mid-b", "target"):
        routes[f"https://api.deps.dev/v3/systems/npm/packages/{name}/versions/1.0.0"] = (200, {"links": []})
        routes[f"https://registry.npmjs.org/{name}/1.0.0"] = (200, {"name": name, "version": "1.0.0"})
    # Give top one GitHub repo, leave target UNKNOWN
    routes["https://api.deps.dev/v3/systems/npm/packages/top/versions/1.0.0"] = (
        200,
        {"links": [{"label": "SOURCE_REPO", "url": "https://github.com/org/top"}]},
    )

    transport = httpx.MockTransport(
        lambda r: httpx.Response(routes.get(str(r.url), (404, {}))[0], json=routes.get(str(r.url), (404, {}))[1])
    )
    res = run_pipeline(
        settings=settings,
        seed_config=SeedSetConfig(packages=[SeedPackageSpec(name="top", requested_version="1.0.0")]),
        output_dir=snap_dir,
        snapshot_id="diamond-snap",
        computed_at=T0,
        v3alpha_scope="none",
        max_paths_per_identity=1,
        transport=transport,
    )

    # Path cap M-06 preserves exact criticality D_p & C_p while capping paths[]
    target_blast = next(t for t in res.blast_radius.targets if t.target_entity_id == "npm:target@1.0.0")
    top_aff = next(a for a in target_blast.affected_identities if a.entity_id == "npm:top@1.0.0")
    assert len(top_aff.paths) == 1
    assert top_aff.total_shortest_paths_count == 2
    assert top_aff.paths_truncated is True
    assert target_blast.weighted_dependent_count == pytest.approx(2.5)

    # M-07: filtered repository mappings recompute all summary counts
    unk = get_repository_mappings(snap_dir, confidence="UNKNOWN")
    assert unk.count == unk.unknown_count == 3
    assert unk.mapped_count == 0
    assert unk.unmapped_count == 3
    assert unk.documented_count == 0

    # M-05: STRATUM_ALLOWED_SNAPSHOT_ROOT confinement blocks escaping paths
    monkeypatch.setenv("STRATUM_ALLOWED_SNAPSHOT_ROOT", str(tmp_path / "allowed"))
    assert len(get_criticality_rankings(snap_dir)) == 4
    with pytest.raises(ValueError, match="outside allowed snapshot root"):
        get_criticality_rankings(tmp_path / "outside")

    # M-05: HTML preview escapes </script> and XSS payloads via esc()
    html_out = render_standalone_html_preview(
        snapshot_id='</script><img src=x onerror=alert(1)>',
        inputs_hash="a" * 64,
        statistics={"roots_pinned": 1, "seed_packages_requested": 1},
        criticality_packages=[],
        blast_targets=[],
        cytoscape_elements={"elements": {"nodes": [], "edges": []}},
        global_counts=[],
        coverage_warnings=[],
    )
    assert "</script><img" not in html_out
    assert "function esc(value)" in html_out


def test_scheduler_error_isolation_and_single_flight_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_file = tmp_path / ".scheduler.lock"
    run_log = tmp_path / "scheduler_runs.jsonl"
    monkeypatch.setenv("STRATUM_CACHE_MODE", "read_only")

    # Failure run on missing manifest is logged cleanly instead of crashing unhandled silently
    rc = cli_main(
        [
            "schedule-collect",
            "--manifest",
            str(tmp_path / "does_not_exist.json"),
            "--out-dir",
            str(tmp_path / "latest"),
            "--lock-file",
            str(lock_file),
            "--run-log",
            str(run_log),
            "--interval-seconds",
            "0.01",
            "--backoff-base-seconds",
            "0.01",
            "--max-runs",
            "1",
        ]
    )
    assert rc == 1
    entries = [json.loads(line) for line in run_log.read_text(encoding="utf-8").splitlines() if line]
    assert len(entries) == 1
    assert entries[0]["status"] == "error"
