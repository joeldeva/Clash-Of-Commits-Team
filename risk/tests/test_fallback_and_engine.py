"""Tests for 4-tier fallback resolution, lockfile parsing, general engine, and warning grouping."""

from __future__ import annotations

import json
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from stratum_risk import (
    PackageSearchRequest,
    analyze_user_packages,
    get_criticality_rankings,
    get_dependency_graph,
    get_evidence_record,
    get_reverse_dependencies,
    inspect_paths,
    list_evidence_references,
    search_packages,
)
from stratum_risk.cache import RawResponseCache
from stratum_risk.clients.deps_dev import DepsDevClient
from stratum_risk.clients.npm_lockfile import NpmLockfileResolver, parse_package_lock_to_graph
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.http_client import ResilientHttpClient
from stratum_risk.integration import group_coverage_warnings
from stratum_risk.mapper import DependencyMapper
from stratum_risk.models import CoverageWarning, SeedPackageSpec, SeedSetConfig
from tests.test_mapper_offline import build_fixture_transport


def test_parse_package_lock_v3_preserves_nested_and_hoisted_edges() -> None:
    lock_data = {
        "name": "probe",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "probe", "dependencies": {"viem": "2.58.10"}},
            "node_modules/viem": {
                "version": "2.58.10",
                "dependencies": {
                    "@noble/curves": "^1.9.1",
                    "abitype": "1.0.8",
                },
            },
            "node_modules/@noble/curves": {
                "version": "1.9.1",
                "dependencies": {"@noble/hashes": "1.8.0"},
            },
            "node_modules/@noble/curves/node_modules/@noble/hashes": {
                "version": "1.8.0",
            },
            "node_modules/@noble/hashes": {
                "version": "2.4.0",
            },
            "node_modules/abitype": {
                "version": "1.0.8",
            },
        },
    }

    graph, missing = parse_package_lock_to_graph(lock_data, "viem", "2.58.10")
    assert missing == []
    assert graph.error is None
    nodes_by_idx = {i: n for i, n in enumerate(graph.nodes)}
    assert nodes_by_idx[0].version_key.name == "viem"
    assert nodes_by_idx[0].relation == "SELF"

    # Must resolve nested @noble/hashes@1.8.0 for @noble/curves@1.9.1, NOT hoisted 2.4.0
    edge_pairs = {
        (
            f"{nodes_by_idx[e.from_node].version_key.name}@{nodes_by_idx[e.from_node].version_key.version}",
            f"{nodes_by_idx[e.to_node].version_key.name}@{nodes_by_idx[e.to_node].version_key.version}",
            e.requirement,
        )
        for e in graph.edges
    }
    assert ("viem@2.58.10", "@noble/curves@1.9.1", "^1.9.1") in edge_pairs
    assert ("@noble/curves@1.9.1", "@noble/hashes@1.8.0", "1.8.0") in edge_pairs
    assert ("viem@2.58.10", "abitype@1.0.8", "1.0.8") in edge_pairs


def test_four_tier_fallback_hierarchy(tmp_path: Path) -> None:
    # Seed 1: lockfile-pkg@2.0.0 -> 404 on deps.dev :dependencies, recovered via cached lockfile (Tier 2)
    # Seed 2: older-pkg@3.0.0 -> 404 on deps.dev :dependencies, no lockfile, falls back to 2.5.0 (Tier 3)
    # Seed 3: unknown-pkg@1.0.0 -> 404 everywhere, no older indexed version -> Tier 4 unknown
    cache_dir = tmp_path / "cache" / "raw"
    blobs_dir = tmp_path / "cache" / "blobs"
    cache = RawResponseCache(cache_dir=cache_dir, blobs_dir=blobs_dir, mode="read_write")

    lock_url = NpmLockfileResolver.lockfile_source_url("lockfile-pkg", "2.0.0")
    lock_payload = {
        "name": "probe",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lockfile-pkg": "2.0.0"}},
            "node_modules/lockfile-pkg": {
                "version": "2.0.0",
                "dependencies": {"leaf-lib": "^1.0.0"},
            },
            "node_modules/leaf-lib": {"version": "1.2.0"},
        },
    }
    cache.put(lock_url, 200, json.dumps(lock_payload))

    def handler(req: httpx.Request) -> httpx.Response:
        raw_path = req.url.raw_path.decode("ascii").split("?", 1)[0]
        if req.url.host == "api.deps.dev":
            segs = raw_path.strip("/").split("/")
            if len(segs) == 5 and segs[3] == "packages":
                pkg = urllib.parse.unquote(segs[4])
                if pkg == "older-pkg":
                    return httpx.Response(
                        200,
                        json={
                            "versions": [
                                {"versionKey": {"system": "NPM", "name": "older-pkg", "version": "2.5.0"}, "publishedAt": "2025-05-01T00:00:00Z"},
                                {"versionKey": {"system": "NPM", "name": "older-pkg", "version": "3.0.0"}, "publishedAt": "2026-01-01T00:00:00Z"},
                                {"versionKey": {"system": "NPM", "name": "older-pkg", "version": "4.0.0"}, "publishedAt": "2026-06-01T00:00:00Z"},
                            ]
                        },
                    )
                if pkg in {"lockfile-pkg", "unknown-pkg"}:
                    return httpx.Response(200, json={"versions": []})
            if len(segs) == 7 and segs[6] == "4.0.0:dependencies":
                return httpx.Response(
                    200,
                    json={
                        "nodes": [
                            {"versionKey": {"system": "NPM", "name": "older-pkg", "version": "4.0.0"}, "relation": "SELF", "errors": []},
                        ],
                        "edges": [],
                    },
                )
            if len(segs) == 7 and segs[6] == "2.5.0:dependencies":
                return httpx.Response(
                    200,
                    json={
                        "nodes": [
                            {"versionKey": {"system": "NPM", "name": "older-pkg", "version": "2.5.0"}, "relation": "SELF", "errors": []},
                            {"versionKey": {"system": "NPM", "name": "leaf-lib", "version": "1.2.0"}, "relation": "DIRECT", "errors": []},
                        ],
                        "edges": [{"fromNode": 0, "toNode": 1, "requirement": "1.2.0"}],
                    },
                )
        return httpx.Response(404, text="not found")

    settings = Settings(
        cache_dir=cache_dir,
        blobs_dir=blobs_dir,
        max_retries=1,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
        enable_npm_lockfile_fallback=True,
        enable_older_indexed_fallback=True,
        fetch_transitive_metadata=False,
        max_concurrency=1,
    )
    seeds = SeedSetConfig(
        packages=[
            SeedPackageSpec(name="lockfile-pkg", requested_version="2.0.0"),
            SeedPackageSpec(name="older-pkg", requested_version="3.0.0"),
            SeedPackageSpec(name="unknown-pkg", requested_version="1.0.0"),
        ]
    )

    with ResilientHttpClient(settings=settings, cache=cache, transport=httpx.MockTransport(handler)) as http:
        dd = DepsDevClient(http=http, enable_v3alpha_dependents=False)
        npm = NpmRegistryClient(http=http)
        # Mock npm_lockfile with cache_mode read_only-like behavior for unknown-pkg / older-pkg by using a custom resolver without npm binary
        lock_resolver = NpmLockfileResolver(cache=cache, enabled=True)
        # Ensure unknown-pkg/older-pkg don't invoke live npm subprocess in unit test
        orig_resolve = lock_resolver.resolve_dependencies

        def fake_lock(name: str, ver: str):
            if name == "lockfile-pkg":
                return orig_resolve(name, ver)
            return None, None, []

        lock_resolver.resolve_dependencies = fake_lock  # type: ignore[method-assign]
        mapper = DependencyMapper(
            settings=settings, deps_dev=dd, npm_registry=npm, npm_lockfile=lock_resolver
        )
        manifest = mapper.resolve_seeds(seeds)
        result = mapper.collect_snapshot(manifest, v3alpha_scope="none", is_synthetic=True)

    roots_by_name = {r.name: r for r in result.root_manifest.roots}
    assert roots_by_name["lockfile-pkg"].resolution_tier == "npm_lockfile_exact"
    assert roots_by_name["lockfile-pkg"].analyzed_version == "2.0.0"

    assert roots_by_name["older-pkg"].resolution_tier == "deps_dev_older_indexed"
    assert roots_by_name["older-pkg"].resolved_version == "3.0.0"
    assert roots_by_name["older-pkg"].analyzed_version == "2.5.0"

    assert roots_by_name["unknown-pkg"].resolution_tier == "unknown"
    assert roots_by_name["unknown-pkg"].analyzed_version is None

    nodes_by_id = {n.id: n for n in result.nodes}
    assert nodes_by_id["npm:unknown-pkg@1.0.0"].dependency_resolution_status == "unknown"
    assert nodes_by_id["npm:older-pkg@2.5.0"].requested_version == "3.0.0"
    assert nodes_by_id["npm:older-pkg@2.5.0"].analyzed_version == "2.5.0"

    warning_codes = {w.code for w in result.snapshot_manifest.coverage_warnings}
    assert {"NPM_LOCKFILE_FALLBACK_USED", "ANALYZED_OLDER_INDEXED_VERSION", "DEPENDENCY_RESOLUTION_UNKNOWN"} <= warning_codes


def test_general_purpose_engine_queries_and_warning_grouping(tmp_path: Path) -> None:
    out_dir = tmp_path / "custom_snap"
    cache_dir = tmp_path / "cache" / "raw"
    settings = Settings(
        data_dir=tmp_path,
        cache_dir=cache_dir,
        blobs_dir=tmp_path / "cache" / "blobs",
        output_dir=out_dir,
        max_retries=1,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )
    res = analyze_user_packages(
        ["viem@2.21.0", "@noble/hashes@1.4.0"],
        output_dir=out_dir,
        settings=settings,
        snapshot_id="engine-test",
        transport=build_fixture_transport(),
    )
    assert res.criticality.count >= 3

    found = search_packages(PackageSearchRequest(snapshot_dir=str(out_dir), query="@scure/base"))
    assert len(found) == 1
    assert found[0].entity_id == "npm:@scure/base@1.1.7"

    fwd = get_dependency_graph(out_dir, "npm:viem@2.21.0")
    assert any(d.entity_id == "npm:@noble/hashes@1.4.0" for d in fwd.direct_dependencies)
    assert any(d.entity_id == "npm:@scure/base@1.1.7" for d in fwd.transitive_dependencies)

    rev = get_reverse_dependencies(out_dir, "npm:@scure/base@1.1.7")
    assert set(rev.direct_dependents) == {"npm:@noble/hashes@1.4.0"}
    assert set(rev.indirect_only_dependents) == {"npm:viem@2.21.0"}

    path_report = inspect_paths(out_dir, "npm:viem@2.21.0", "npm:@scure/base@1.1.7")
    assert path_report.reachable is True
    assert path_report.minimum_depth == 2
    assert path_report.paths[0].package_ids == [
        "npm:viem@2.21.0",
        "npm:@noble/hashes@1.4.0",
        "npm:@scure/base@1.1.7",
    ]

    rankings = get_criticality_rankings(out_dir, limit=2)
    assert rankings[0].normalized_criticality >= rankings[1].normalized_criticality

    refs = list_evidence_references(out_dir)
    assert refs
    raw_rec = get_evidence_record(refs[0].sha256, cache_dir=cache_dir)
    assert raw_rec.sha256 == refs[0].sha256

    groups = group_coverage_warnings(
        [
            CoverageWarning(code="ECOSYSTEM_UPPER_BOUND_UNKNOWN", severity="info", package_id="a", message="m"),
            CoverageWarning(code="ECOSYSTEM_UPPER_BOUND_UNKNOWN", severity="info", package_id="b", message="m"),
            CoverageWarning(code="MISSING_DEPS_DEV_GRAPH", severity="error", package_id="c", message="fail"),
        ]
    )
    by_code = {g.code: g for g in groups}
    assert by_code["ECOSYSTEM_UPPER_BOUND_UNKNOWN"].category == "expected_scope_limitation"
    assert by_code["ECOSYSTEM_UPPER_BOUND_UNKNOWN"].count == 2
    assert by_code["MISSING_DEPS_DEV_GRAPH"].category == "actual_collection_failure"
