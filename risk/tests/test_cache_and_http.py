"""Tests for raw SHA-256 disk caching, timeouts, and bounded 429 retries."""

import json
from pathlib import Path

import httpx
import pytest

from stratum_risk.cache import RawResponseCache, sha256_text
from stratum_risk.config import Settings
from stratum_risk.http_client import ResilientHttpClient


def test_cache_stores_sha256_and_detects_tampering(tmp_path: Path) -> None:
    url = "https://api.deps.dev/v3/systems/npm/packages/ethers"
    body = json.dumps({"packageKey": {"system": "NPM", "name": "ethers"}})

    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, text=body, headers={"Content-Type": "application/json"})
    )
    settings = Settings(cache_dir=tmp_path / "cache", max_retries=2)
    cache = RawResponseCache(settings.cache_dir, mode="read_write")

    with ResilientHttpClient(settings=settings, cache=cache, transport=transport) as client:
        r1 = client.get_json(url)
        assert r1.ok is True
        assert r1.from_cache is False
        assert r1.evidence is not None
        assert r1.evidence.sha256 == sha256_text(body)

        r2 = client.get_json(url)
        assert r2.ok is True
        assert r2.from_cache is True
        assert cache.hits == 1
        assert cache.misses == 1

    # Tamper with cached raw_body and verify read_only mode catches it
    cached_file = cache.path_for_url(url)
    payload = json.loads(cached_file.read_text(encoding="utf-8"))
    payload["raw_body"] = '{"tampered": true}'
    cached_file.write_text(json.dumps(payload), encoding="utf-8")

    ro_cache = RawResponseCache(settings.cache_dir, mode="read_only")
    with pytest.raises(ValueError, match="Cache integrity check failed"):
        ro_cache.get(url)


def test_429_retries_and_succeeds(tmp_path: Path) -> None:
    attempts = {"count": 0}

    def handler(_: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] < 3:
            return httpx.Response(429, headers={"Retry-After": "0"}, text="rate limited")
        return httpx.Response(200, json={"ok": True})

    settings = Settings(
        cache_dir=tmp_path / "cache",
        max_retries=4,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )
    cache = RawResponseCache(settings.cache_dir)
    with ResilientHttpClient(
        settings=settings, cache=cache, transport=httpx.MockTransport(handler)
    ) as client:
        res = client.get_json("https://api.deps.dev/v3/test")
        assert res.ok is True
        assert attempts["count"] == 3
        assert res.json() == {"ok": True}


def test_429_exhausted_returns_structured_failure(tmp_path: Path) -> None:
    attempts = {"count": 0}

    def handler(_: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        return httpx.Response(429, headers={"Retry-After": "0"}, text="still limited")

    settings = Settings(
        cache_dir=tmp_path / "cache",
        max_retries=3,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )
    cache = RawResponseCache(settings.cache_dir)
    with ResilientHttpClient(
        settings=settings, cache=cache, transport=httpx.MockTransport(handler)
    ) as client:
        res = client.get_json("https://api.deps.dev/v3/rate-limited")
        assert res.ok is False
        assert attempts["count"] == 3
        assert res.status_code == 429
        assert res.error_code == "RATE_LIMITED_EXHAUSTED"
        # Transient 429 must never be cached
        assert not cache.path_for_url("https://api.deps.dev/v3/rate-limited").exists()


def test_timeout_exhausted_returns_structured_failure(tmp_path: Path) -> None:
    attempts = {"count": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        raise httpx.ReadTimeout("timed out", request=req)

    settings = Settings(
        cache_dir=tmp_path / "cache",
        max_retries=2,
        retry_min_wait_seconds=0.0,
        retry_max_wait_seconds=0.05,
    )
    cache = RawResponseCache(settings.cache_dir)
    with ResilientHttpClient(
        settings=settings, cache=cache, transport=httpx.MockTransport(handler)
    ) as client:
        res = client.get_json("https://api.deps.dev/v3/timeout")
        assert res.ok is False
        assert attempts["count"] == 2
        assert res.error_code == "NETWORK_OR_TIMEOUT_EXHAUSTED"
