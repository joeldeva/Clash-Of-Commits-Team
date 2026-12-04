"""Tests for URL encoding of scoped npm package names and versions."""

from pathlib import Path

from stratum_risk.cache import RawResponseCache
from stratum_risk.clients.deps_dev import DepsDevClient, encode_npm_name, encode_version
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.http_client import ResilientHttpClient


def test_scoped_package_url_encoding(tmp_path: Path) -> None:
    assert encode_npm_name("@openzeppelin/contracts") == "%40openzeppelin%2Fcontracts"
    assert encode_npm_name("@noble/hashes") == "%40noble%2Fhashes"
    assert encode_npm_name("@scure/bip39") == "%40scure%2Fbip39"
    assert encode_npm_name("ethers") == "ethers"
    assert encode_version("1.2.3+build.1") == "1.2.3%2Bbuild.1"

    settings = Settings(cache_dir=tmp_path / "cache")
    http = ResilientHttpClient(settings=settings, cache=RawResponseCache(settings.cache_dir))
    with http:
        dd = DepsDevClient(http=http)
        npm = NpmRegistryClient(http=http)

        assert dd.package_url("@openzeppelin/contracts").endswith(
            "/v3/systems/npm/packages/%40openzeppelin%2Fcontracts"
        )
        assert dd.dependencies_url("@noble/curves", "1.4.0").endswith(
            "/v3/systems/npm/packages/%40noble%2Fcurves/versions/1.4.0:dependencies"
        )
        assert dd.dependents_v3alpha_url("@scure/base", "1.1.7").endswith(
            "/v3alpha/systems/npm/packages/%40scure%2Fbase/versions/1.1.7:dependents"
        )
        assert npm.packument_url("@openzeppelin/contracts").endswith(
            "/%40openzeppelin%2Fcontracts"
        )
        assert npm.dist_tags_url("@openzeppelin/contracts").endswith(
            "/-/package/%40openzeppelin%2Fcontracts/dist-tags"
        )
        assert npm.version_url("@noble/hashes", "1.4.0").endswith(
            "/%40noble%2Fhashes/1.4.0"
        )
