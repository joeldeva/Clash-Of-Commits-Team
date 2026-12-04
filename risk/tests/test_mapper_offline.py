"""Offline end-to-end tests for DependencyMapper using synthetic fixtures."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

import httpx

from stratum_risk.cache import RawResponseCache
from stratum_risk.clients.deps_dev import DepsDevClient
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.http_client import ResilientHttpClient
from stratum_risk.mapper import DependencyMapper
from stratum_risk.models import SeedPackageSpec, SeedSetConfig

FIXTURES_PATH = Path(__file__).parent / "fixtures" / "synthetic_api_fixtures.json"


def build_fixture_transport() -> httpx.MockTransport:
    fixtures: dict[str, Any] = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))

    def handler(request: httpx.Request) -> httpx.Response:
        # Use raw_path so %2F in scoped package names stays a single path segment
        raw_path = request.url.raw_path.decode("ascii").split("?", 1)[0]
        host = request.url.host

        if host == "registry.npmjs.org":
            parts = [urllib.parse.unquote(p) for p in raw_path.strip("/").split("/")]
            if len(parts) == 4 and parts[0] == "-" and parts[1] == "package" and parts[3] == "dist-tags":
                pkg = parts[2]
                if pkg in fixtures["npm_packuments"]:
                    return httpx.Response(200, json=fixtures["npm_packuments"][pkg]["dist-tags"])
                return httpx.Response(404, json={"error": "Not found"})
            if len(parts) == 1:
                pkg = parts[0]
                if pkg in fixtures["npm_packuments"]:
                    return httpx.Response(200, json=fixtures["npm_packuments"][pkg])
                return httpx.Response(404, json={"error": "Not found"})
            if len(parts) == 2:
                key = f"{parts[0]}@{parts[1]}"
                if key in fixtures["npm_versions"]:
                    return httpx.Response(200, json=fixtures["npm_versions"][key])
                return httpx.Response(404, json={"error": "Not found"})

        if host == "api.deps.dev":
            # /v3/systems/npm/packages/<name>
            # /v3/systems/npm/packages/<name>/versions/<ver>
            # /v3/systems/npm/packages/<name>/versions/<ver>:dependencies
            # /v3alpha/systems/npm/packages/<name>/versions/<ver>:dependents
            segments = raw_path.strip("/").split("/")
            if len(segments) == 5 and segments[0] == "v3" and segments[3] == "packages":
                pkg = urllib.parse.unquote(segments[4])
                if pkg in fixtures["deps_dev_packages"]:
                    return httpx.Response(200, json=fixtures["deps_dev_packages"][pkg])
                return httpx.Response(404, json={"error": "Not found"})

            if len(segments) == 7 and segments[5] == "versions":
                pkg = urllib.parse.unquote(segments[4])
                ver_part = urllib.parse.unquote(segments[6])
                if segments[0] == "v3" and ver_part.endswith(":dependencies"):
                    ver = ver_part[: -len(":dependencies")]
                    key = f"{pkg}@{ver}"
                    if key in fixtures["deps_dev_graphs"]:
                        return httpx.Response(200, json=fixtures["deps_dev_graphs"][key])
                    return httpx.Response(404, json={"error": "Not found"})
                if segments[0] == "v3alpha" and ver_part.endswith(":dependents"):
                    ver = ver_part[: -len(":dependents")]
                    key = f"{pkg}@{ver}"
                    if key in fixtures["deps_dev_dependents"]:
                        return httpx.Response(200, json=fixtures["deps_dev_dependents"][key])
                    return httpx.Response(404, json={"error": "Not found"})
                if segments[0] == "v3":
                    key = f"{pkg}@{ver_part}"
                    if key in fixtures["deps_dev_versions"]:
                        return httpx.Response(200, json=fixtures["deps_dev_versions"][key])
                    return httpx.Response(404, json={"error": "Not found"})

        return httpx.Response(404, json={"error": f"Unmocked path: {request.url}"})

    return httpx.MockTransport(handler)


def test_offline_resolve_and_collect_preserves_context_and_nulls(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "data" / "cache",
        output_dir=tmp_path / "data" / "snapshots",
        max_retries=2,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )
    cache = RawResponseCache(settings.cache_dir)
    transport = build_fixture_transport()

    seeds = SeedSetConfig(
        packages=[
            SeedPackageSpec(name="viem", requested_version="latest"),
            SeedPackageSpec(name="@noble/hashes", requested_version="latest"),
            SeedPackageSpec(name="@scure/base", requested_version="latest"),
            SeedPackageSpec(name="zero-deps-pkg", requested_version="latest"),
            SeedPackageSpec(name="nonexistent-pkg", requested_version="latest"),
        ]
    )

    with ResilientHttpClient(settings=settings, cache=cache, transport=transport) as http:
        dd = DepsDevClient(http=http, enable_v3alpha_dependents=True)
        npm = NpmRegistryClient(http=http)
        mapper = DependencyMapper(settings=settings, deps_dev=dd, npm_registry=npm)

        root_manifest = mapper.resolve_seeds(seeds, manifest_id="test-roots")
        assert root_manifest.seed_count == 5
        assert root_manifest.pinned_count == 4
        assert root_manifest.unresolved_count == 1

        result = mapper.collect_snapshot(
            root_manifest,
            snapshot_id="test-snapshot",
            v3alpha_scope="roots",
            is_synthetic=True,
        )

    assert result.snapshot_manifest.is_synthetic is True
    nodes_by_id = {n.id: n for n in result.nodes}

    # Shared transitive + root node @noble/hashes@1.4.0 observed in both viem and @noble/hashes
    noble = nodes_by_id["npm:@noble/hashes@1.4.0"]
    assert set(noble.observed_in_roots) == {"npm:viem@2.21.0", "npm:@noble/hashes@1.4.0"}
    assert noble.depth_by_root["npm:viem@2.21.0"] == 1
    assert noble.depth_by_root["npm:@noble/hashes@1.4.0"] == 0
    assert noble.min_depth == 0
    assert noble.scoped_in_degree == 1

    # @scure/base@1.1.7 appears in viem (depth 2), @noble/hashes (depth 1), and as root (depth 0)
    scure = nodes_by_id["npm:@scure/base@1.1.7"]
    assert scure.depth_by_root == {
        "npm:viem@2.21.0": 2,
        "npm:@noble/hashes@1.4.0": 1,
        "npm:@scure/base@1.1.7": 0,
    }
    assert scure.github_mapping is not None
    assert scure.github_mapping.canonical_repo == "github.com/paulmillr/scure-base"

    # Preserved root context and requirements on edges
    scure_edges = [e for e in result.edges if e.target_id == "npm:@scure/base@1.1.7"]
    assert len(scure_edges) == 2
    reqs_by_root = {e.root_id: e.requirement for e in scure_edges}
    assert reqs_by_root == {
        "npm:viem@2.21.0": "~1.1.6",
        "npm:@noble/hashes@1.4.0": "1.1.7",
    }

    # Partial resolution and malformed edge recorded as warnings without crashing
    viem_node = nodes_by_id["npm:viem@2.21.0"]
    assert viem_node.dependency_resolution_status == "partial"
    warning_codes = {w.code for w in result.snapshot_manifest.coverage_warnings}
    assert "VERSION_RESOLUTION_DIVERGENCE" in warning_codes
    assert "PARTIAL_DEPENDENCY_RESOLUTION" in warning_codes
    assert "MALFORMED_EDGE_INDEX" in warning_codes
    assert "MISSING_GITHUB_MAPPING" in warning_codes
    assert "SEED_RESOLUTION_FAILED" in warning_codes

    # Missing values NEVER converted to zero; explicit 0 preserved separately
    zero_node = nodes_by_id["npm:zero-deps-pkg@1.0.0"]
    assert zero_node.published_at is None
    assert zero_node.licenses is None
    assert zero_node.npm_maintainers_count is None

    global_by_id = {g.package_id: g for g in result.global_counts}
    # @scure/base returned 404 in v3alpha -> must remain None, NOT 0
    assert global_by_id["npm:@scure/base@1.1.7"].status == "missing"
    assert global_by_id["npm:@scure/base@1.1.7"].dependent_count is None
    # zero-deps-pkg explicitly returned 0 -> preserved as 0
    assert global_by_id["npm:zero-deps-pkg@1.0.0"].status == "ok"
    assert global_by_id["npm:zero-deps-pkg@1.0.0"].dependent_count == 0
    # Ensure global counts are NOT attached to PackageNode
    assert not hasattr(viem_node, "dependent_count")
