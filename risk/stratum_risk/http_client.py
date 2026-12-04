"""Resilient HTTP client with raw response caching, timeouts, and bounded retries."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import httpx
from tenacity import (
    RetryCallState,
    Retrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential_jitter,
)

from stratum_risk.cache import RawResponseCache
from stratum_risk.config import Settings
from stratum_risk.models import EvidenceRef, RawCacheRecord

logger = logging.getLogger(__name__)


class RetryableHTTPError(Exception):
    """Raised on transient HTTP statuses (429, 5xx) to trigger bounded tenacity retry."""

    def __init__(
        self,
        url: str,
        status_code: int,
        retry_after_seconds: float | None = None,
        message: str = "",
    ) -> None:
        super().__init__(message or f"HTTP {status_code} for {url}")
        self.url = url
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds


@dataclass
class FetchResult:
    """Outcome of fetching a URL through cache + resilient HTTP client."""

    url: str
    ok: bool
    status_code: int | None
    record: RawCacheRecord | None = None
    evidence: EvidenceRef | None = None
    from_cache: bool = False
    error_code: str | None = None
    error_message: str | None = None

    def json(self) -> Any:
        """Decode cached/fetched JSON body."""
        if self.record is None:
            raise ValueError(f"No response body available for {self.url}")
        return self.record.parsed_json()


def _parse_retry_after(header_value: str | None, max_wait: float) -> float | None:
    if not header_value:
        return None
    try:
        seconds = float(header_value.strip())
        if seconds < 0:
            return None
        return min(seconds, max_wait)
    except ValueError:
        return None


class _RetryAfterWait:
    """Wait strategy honoring Retry-After headers when present, else exponential backoff with jitter."""

    def __init__(self, min_wait: float, max_wait: float) -> None:
        self._fallback = wait_exponential_jitter(
            multiplier=min_wait,
            max=max_wait,
            jitter=min(1.0, max_wait),
        )
        self._max_wait = max_wait

    def __call__(self, retry_state: RetryCallState) -> float:
        exc = retry_state.outcome.exception() if retry_state.outcome else None
        if isinstance(exc, RetryableHTTPError) and exc.retry_after_seconds is not None:
            return min(exc.retry_after_seconds, self._max_wait)
        return self._fallback(retry_state)


class ResilientHttpClient:
    """Sync HTTP client using httpx + tenacity + RawResponseCache."""

    RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}

    def __init__(
        self,
        settings: Settings,
        cache: RawResponseCache,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.cache = cache
        timeout = httpx.Timeout(
            timeout=settings.http_timeout_seconds,
            connect=settings.http_connect_timeout_seconds,
        )
        headers = {
            "User-Agent": settings.user_agent,
            "Accept": "application/json",
        }
        limits = httpx.Limits(
            max_connections=max(8, settings.max_concurrency * 2),
            max_keepalive_connections=max(4, settings.max_concurrency),
        )
        self._client = httpx.Client(
            timeout=timeout,
            headers=headers,
            limits=limits,
            follow_redirects=True,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ResilientHttpClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_json(
        self,
        url: str,
        *,
        cache_not_found: bool = True,
        ttl_seconds: float | None = None,
    ) -> FetchResult:
        """Fetch JSON from cache or network with bounded retries on 429/5xx/timeouts."""
        cached = self.cache.get(url, ttl_seconds=ttl_seconds)
        if cached is not None:
            evidence = self.cache.to_evidence_ref(cached, from_cache=True)
            if 200 <= cached.status_code < 300:
                return FetchResult(
                    url=url,
                    ok=True,
                    status_code=cached.status_code,
                    record=cached,
                    evidence=evidence,
                    from_cache=True,
                )
            return FetchResult(
                url=url,
                ok=False,
                status_code=cached.status_code,
                record=cached,
                evidence=evidence,
                from_cache=True,
                error_code=f"HTTP_{cached.status_code}",
                error_message=f"Cached non-2xx status {cached.status_code} for {url}",
            )

        self.cache.record_miss()
        if self.settings.cache_mode == "read_only":
            return FetchResult(
                url=url,
                ok=False,
                status_code=None,
                error_code="CACHE_MISS_OFFLINE",
                error_message=f"Cache miss in read_only mode for {url}",
            )

        wait_strategy = _RetryAfterWait(
            min_wait=self.settings.retry_min_wait_seconds,
            max_wait=self.settings.retry_max_wait_seconds,
        )
        last_status: int | None = None

        def _attempt() -> httpx.Response:
            nonlocal last_status
            resp = self._client.get(url)
            last_status = resp.status_code
            if resp.status_code in self.RETRYABLE_STATUS_CODES:
                retry_after = _parse_retry_after(
                    resp.headers.get("Retry-After"),
                    self.settings.max_retry_after_seconds,
                )
                raise RetryableHTTPError(
                    url=url,
                    status_code=resp.status_code,
                    retry_after_seconds=retry_after,
                )
            return resp

        try:
            retrying = Retrying(
                stop=stop_after_attempt(self.settings.max_retries),
                wait=wait_strategy,
                retry=retry_if_exception_type(
                    (RetryableHTTPError, httpx.TimeoutException, httpx.TransportError)
                ),
                reraise=True,
            )
            response = retrying(_attempt)
        except RetryableHTTPError as exc:
            code = (
                "RATE_LIMITED_EXHAUSTED"
                if exc.status_code == 429
                else "HTTP_RETRY_EXHAUSTED"
            )
            logger.warning("Bounded retries exhausted (%s) for %s", exc.status_code, url)
            return FetchResult(
                url=url,
                ok=False,
                status_code=exc.status_code,
                error_code=code,
                error_message=str(exc),
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            logger.warning("Network/timeout retries exhausted for %s: %s", url, exc)
            return FetchResult(
                url=url,
                ok=False,
                status_code=last_status,
                error_code="NETWORK_OR_TIMEOUT_EXHAUSTED",
                error_message=f"{type(exc).__name__}: {exc}",
            )

        body_text = response.text
        content_type = response.headers.get("Content-Type")
        if 200 <= response.status_code < 300:
            record = self.cache.put(
                source_url=url,
                status_code=response.status_code,
                raw_body=body_text,
                content_type=content_type,
            )
            return FetchResult(
                url=url,
                ok=True,
                status_code=response.status_code,
                record=record,
                evidence=self.cache.to_evidence_ref(record, from_cache=False),
                from_cache=False,
            )

        # Non-retryable 4xx (e.g., 404 Not Found, 400 Bad Request)
        record: RawCacheRecord | None = None
        evidence: EvidenceRef | None = None
        if cache_not_found and response.status_code in {400, 404, 410}:
            record = self.cache.put(
                source_url=url,
                status_code=response.status_code,
                raw_body=body_text,
                content_type=content_type,
            )
            evidence = self.cache.to_evidence_ref(record, from_cache=False)

        return FetchResult(
            url=url,
            ok=False,
            status_code=response.status_code,
            record=record,
            evidence=evidence,
            from_cache=False,
            error_code=f"HTTP_{response.status_code}",
            error_message=f"HTTP {response.status_code} for {url}",
        )
