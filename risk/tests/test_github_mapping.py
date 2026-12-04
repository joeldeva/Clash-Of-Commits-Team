"""Tests for GitHub repository URL normalization and provenance mapping."""

from stratum_risk.github_mapping import map_github_repository, parse_github_url


def test_parse_github_url_variants() -> None:
    assert parse_github_url("git+https://github.com/paulmillr/noble-hashes.git") == (
        "github.com/paulmillr/noble-hashes",
        "paulmillr",
        "noble-hashes",
        None,
    )
    assert parse_github_url("git://github.com/ethers-io/ethers.js.git") == (
        "github.com/ethers-io/ethers.js",
        "ethers-io",
        "ethers.js",
        None,
    )
    assert parse_github_url("git@github.com:OpenZeppelin/openzeppelin-contracts.git") == (
        "github.com/openzeppelin/openzeppelin-contracts",
        "openzeppelin",
        "openzeppelin-contracts",
        None,
    )
    assert parse_github_url("github:wevm/wagmi", directory="packages/core") == (
        "github.com/wevm/wagmi",
        "wevm",
        "wagmi",
        "packages/core",
    )
    assert parse_github_url("https://github.com/NomicFoundation/hardhat/tree/main/v-next/hardhat") == (
        "github.com/nomicfoundation/hardhat",
        "nomicfoundation",
        "hardhat",
        "v-next/hardhat",
    )
    assert parse_github_url("https://gitlab.com/org/repo.git") is None


def test_map_github_repository_precedence_and_missing() -> None:
    dd_meta = {
        "relatedProjects": [
            {"projectKey": {"id": "github.com/wevm/viem"}, "relationType": "SOURCE_REPO"}
        ],
        "links": [],
    }
    npm_meta = {"repository": {"type": "git", "url": "git+https://github.com/wevm/viem.git"}}
    mapped = map_github_repository(dd_meta, npm_meta)
    assert mapped.canonical_repo == "github.com/wevm/viem"
    assert mapped.confidence == "DOCUMENTED"
    assert mapped.mapping_source == "deps_dev_related_source_repo"

    inferred = map_github_repository(
        None,
        {"bugs": {"url": "https://github.com/example/lib/issues"}},
    )
    assert inferred.canonical_repo == "github.com/example/lib"
    assert inferred.confidence == "INFERRED"
    assert inferred.mapping_source == "npm_bugs"

    unmapped = map_github_repository(
        None,
        {"repository": {"type": "git", "url": "https://gitlab.com/example/lib.git"}},
    )
    assert unmapped.canonical_repo is None
    assert unmapped.confidence == "UNKNOWN"
