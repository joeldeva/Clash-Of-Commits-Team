"""npm Registry HTTP client with URL-encoded scoped package support."""

from __future__ import annotations

from typing import Any

from stratum_risk.clients.deps_dev import encode_npm_name, encode_version
from stratum_risk.http_client import ResilientHttpClient
from stratum_risk.models import CoverageWarning, EvidenceRef, canonical_package_id


class NpmRegistryClient:
    """Client for https://registry.npmjs.org package and version metadata."""

    def __init__(
        self,
        http: ResilientHttpClient,
        base_url: str = "https://registry.npmjs.org",
        mutable_ttl_seconds: float | None = None,
        immutable_ttl_seconds: float | None = None,
    ) -> None:
        self.http = http
        self.base_url = base_url.rstrip("/")
        self.mutable_ttl_seconds = mutable_ttl_seconds
        self.immutable_ttl_seconds = immutable_ttl_seconds

    def packument_url(self, name: str) -> str:
        return f"{self.base_url}/{encode_npm_name(name)}"

    def dist_tags_url(self, name: str) -> str:
        return f"{self.base_url}/-/package/{encode_npm_name(name)}/dist-tags"

    def version_url(self, name: str, version: str) -> str:
        return f"{self.base_url}/{encode_npm_name(name)}/{encode_version(version)}"

    def get_dist_tags(
        self, name: str
    ) -> tuple[dict[str, Any] | None, EvidenceRef | None, CoverageWarning | None]:
        """Fetch lightweight dist-tags (e.g., latest) without downloading huge packuments."""
        url = self.dist_tags_url(name)
        res = self.http.get_json(url, ttl_seconds=self.mutable_ttl_seconds)
        if not res.ok:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code="MISSING_NPM_DIST_TAGS"
                    if res.status_code == 404
                    else (res.error_code or "NPM_DIST_TAGS_UNAVAILABLE"),
                    severity="warning",
                    package_id=f"npm:{name}",
                    source_url=url,
                    message=res.error_message or f"Failed to fetch npm dist-tags for {name}",
                ),
            )
        try:
            data = res.json()
        except ValueError as exc:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code="INVALID_JSON_RESPONSE",
                    severity="error",
                    package_id=f"npm:{name}",
                    source_url=url,
                    message=f"Malformed JSON from npm dist-tags for {name}: {exc}",
                ),
            )
        return data, res.evidence, None

    def get_packument(
        self, name: str
    ) -> tuple[dict[str, Any] | None, EvidenceRef | None, CoverageWarning | None]:
        """Fetch full packument (useful for dist-tags.latest during seed resolution)."""
        url = self.packument_url(name)
        res = self.http.get_json(url)
        if not res.ok:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code="MISSING_NPM_PACKUMENT"
                    if res.status_code == 404
                    else (res.error_code or "NPM_PACKUMENT_UNAVAILABLE"),
                    severity="warning",
                    package_id=f"npm:{name}",
                    source_url=url,
                    message=res.error_message or f"Failed to fetch npm packument for {name}",
                ),
            )
        try:
            data = res.json()
        except ValueError as exc:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code="INVALID_JSON_RESPONSE",
                    severity="error",
                    package_id=f"npm:{name}",
                    source_url=url,
                    message=f"Malformed JSON from npm packument for {name}: {exc}",
                ),
            )
        return data, res.evidence, None

    def get_version_metadata(
        self, name: str, version: str
    ) -> tuple[dict[str, Any] | None, EvidenceRef | None, CoverageWarning | None]:
        """Fetch lightweight version-specific metadata from registry.npmjs.org/{pkg}/{ver}."""
        url = self.version_url(name, version)
        pkg_id = canonical_package_id(name, version)
        res = self.http.get_json(url, ttl_seconds=self.immutable_ttl_seconds)
        if not res.ok:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code="MISSING_NPM_METADATA"
                    if res.status_code == 404
                    else (res.error_code or "NPM_METADATA_UNAVAILABLE"),
                    severity="warning",
                    package_id=pkg_id,
                    source_url=url,
                    message=res.error_message or f"npm version metadata unavailable for {pkg_id}",
                ),
            )
        try:
            data = res.json()
        except ValueError as exc:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code="INVALID_JSON_RESPONSE",
                    severity="error",
                    package_id=pkg_id,
                    source_url=url,
                    message=f"Malformed JSON from npm version endpoint for {pkg_id}: {exc}",
                ),
            )
        return data, res.evidence, None
