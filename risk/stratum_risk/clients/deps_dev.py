"""deps.dev v3 (stable) and optional v3alpha API client for npm packages."""

from __future__ import annotations

import urllib.parse
from typing import Any

from stratum_risk.http_client import FetchResult, ResilientHttpClient
from stratum_risk.models import (
    CoverageWarning,
    DepsDevDependenciesResponse,
    EvidenceRef,
    GlobalDependentCountRecord,
    canonical_package_id,
)


def encode_npm_name(name: str) -> str:
    """Percent-encode npm package names (including scoped names like @noble/hashes)."""
    return urllib.parse.quote(name, safe="")


def encode_version(version: str) -> str:
    """Percent-encode package version strings."""
    return urllib.parse.quote(version, safe="")


class DepsDevClient:
    """Client for api.deps.dev stable v3 endpoints and optional v3alpha dependents."""

    def __init__(
        self,
        http: ResilientHttpClient,
        base_url: str = "https://api.deps.dev",
        enable_v3alpha_dependents: bool = True,
        mutable_ttl_seconds: float | None = None,
        immutable_ttl_seconds: float | None = None,
    ) -> None:
        self.http = http
        self.base_url = base_url.rstrip("/")
        self.enable_v3alpha_dependents = enable_v3alpha_dependents
        self.mutable_ttl_seconds = mutable_ttl_seconds
        self.immutable_ttl_seconds = immutable_ttl_seconds

    def package_url(self, name: str) -> str:
        return f"{self.base_url}/v3/systems/npm/packages/{encode_npm_name(name)}"

    def version_url(self, name: str, version: str) -> str:
        return (
            f"{self.base_url}/v3/systems/npm/packages/{encode_npm_name(name)}"
            f"/versions/{encode_version(version)}"
        )

    def dependencies_url(self, name: str, version: str) -> str:
        return f"{self.version_url(name, version)}:dependencies"

    def dependents_v3alpha_url(self, name: str, version: str) -> str:
        return (
            f"{self.base_url}/v3alpha/systems/npm/packages/{encode_npm_name(name)}"
            f"/versions/{encode_version(version)}:dependents"
        )

    def get_package(
        self, name: str
    ) -> tuple[dict[str, Any] | None, EvidenceRef | None, CoverageWarning | None]:
        """Fetch package overview and available versions from deps.dev v3."""
        url = self.package_url(name)
        res = self.http.get_json(url, ttl_seconds=self.mutable_ttl_seconds)
        if not res.ok:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code=res.error_code or "DEPS_DEV_PACKAGE_UNAVAILABLE",
                    severity="warning",
                    package_id=f"npm:{name}",
                    source_url=url,
                    message=res.error_message or f"Failed to fetch deps.dev package {name}",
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
                    message=f"Malformed JSON from deps.dev package endpoint: {exc}",
                ),
            )
        return data, res.evidence, None

    def get_version(
        self, name: str, version: str
    ) -> tuple[dict[str, Any] | None, EvidenceRef | None, CoverageWarning | None]:
        """Fetch version metadata (publishedAt, licenses, advisories, links, relatedProjects)."""
        url = self.version_url(name, version)
        pkg_id = canonical_package_id(name, version)
        res = self.http.get_json(url, ttl_seconds=self.immutable_ttl_seconds)
        if not res.ok:
            return (
                None,
                res.evidence,
                CoverageWarning(
                    code="MISSING_DEPS_DEV_VERSION"
                    if res.status_code == 404
                    else (res.error_code or "DEPS_DEV_VERSION_UNAVAILABLE"),
                    severity="warning",
                    package_id=pkg_id,
                    source_url=url,
                    message=res.error_message
                    or f"deps.dev version metadata unavailable for {pkg_id}",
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
                    message=f"Malformed JSON from deps.dev version endpoint: {exc}",
                ),
            )
        return data, res.evidence, None

    def get_dependencies(
        self, name: str, version: str
    ) -> tuple[DepsDevDependenciesResponse | None, EvidenceRef | None, list[CoverageWarning]]:
        """Fetch resolved dependency graph (nodes[] + edges[]) from deps.dev v3."""
        url = self.dependencies_url(name, version)
        pkg_id = canonical_package_id(name, version)
        warnings: list[CoverageWarning] = []
        res: FetchResult = self.http.get_json(url, ttl_seconds=self.immutable_ttl_seconds)
        if not res.ok:
            warnings.append(
                CoverageWarning(
                    code="MISSING_DEPS_DEV_GRAPH"
                    if res.status_code == 404
                    else (res.error_code or "DEPS_DEV_GRAPH_UNAVAILABLE"),
                    severity="error",
                    package_id=pkg_id,
                    root_id=pkg_id,
                    source_url=url,
                    message=res.error_message
                    or f"deps.dev dependency graph unavailable for {pkg_id}",
                )
            )
            return None, res.evidence, warnings

        try:
            payload = res.json()
            parsed = DepsDevDependenciesResponse.model_validate(payload)
        except Exception as exc:
            warnings.append(
                CoverageWarning(
                    code="INVALID_DEPS_DEV_GRAPH_PAYLOAD",
                    severity="error",
                    package_id=pkg_id,
                    root_id=pkg_id,
                    source_url=url,
                    message=f"Failed to parse deps.dev :dependencies response: {exc}",
                )
            )
            return None, res.evidence, warnings

        if parsed.error:
            warnings.append(
                CoverageWarning(
                    code="PARTIAL_DEPENDENCY_RESOLUTION",
                    severity="warning",
                    package_id=pkg_id,
                    root_id=pkg_id,
                    source_url=url,
                    message=f"deps.dev reported resolution error for {pkg_id}: {parsed.error}",
                )
            )
        return parsed, res.evidence, warnings

    def find_latest_indexed_dependencies(
        self,
        name: str,
        *,
        exclude_version: str | None = None,
        max_probes: int = 8,
    ) -> tuple[str | None, DepsDevDependenciesResponse | None, list[EvidenceRef], list[CoverageWarning]]:
        """Tier 3 fallback: find newest older indexed version on deps.dev sorted by publishedAt."""
        warnings: list[CoverageWarning] = []
        evidence: list[EvidenceRef] = []
        pkg_data, pkg_ev, pkg_warn = self.get_package(name)
        if pkg_ev:
            evidence.append(pkg_ev)
        if pkg_warn:
            warnings.append(pkg_warn)
        if not isinstance(pkg_data, dict):
            return None, None, evidence, warnings

        version_entries = pkg_data.get("versions") or []
        excluded_published_at: str | None = None
        if exclude_version is not None:
            for entry in version_entries:
                if not isinstance(entry, dict):
                    continue
                vk = entry.get("versionKey") or {}
                if str(vk.get("version") or "").strip() == exclude_version:
                    excluded_published_at = str(entry.get("publishedAt") or "").strip() or None
                    break
            if excluded_published_at is None:
                warnings.append(
                    CoverageWarning(
                        code="OLDER_VERSION_ORDER_UNVERIFIED",
                        severity="warning",
                        package_id=canonical_package_id(name, exclude_version),
                        message=(
                            "Cannot safely select an older indexed version because the requested "
                            "version has no publishedAt value in deps.dev package metadata."
                        ),
                    )
                )
                return None, None, evidence, warnings

        candidates: list[tuple[str, str]] = []
        for entry in version_entries:
            if not isinstance(entry, dict):
                continue
            vk = entry.get("versionKey") or {}
            ver = str(vk.get("version") or "").strip()
            if not ver or ver == exclude_version or "-" in ver:
                continue
            pub = str(entry.get("publishedAt") or "")
            if excluded_published_at is not None and (not pub or pub >= excluded_published_at):
                continue
            candidates.append((pub, ver))

        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        for _, candidate_ver in candidates[:max_probes]:
            graph, graph_ev, graph_warns = self.get_dependencies(name, candidate_ver)
            if graph_ev:
                evidence.append(graph_ev)
            if graph is not None and graph.nodes:
                return candidate_ver, graph, evidence, warnings
            # Ignore 404 probe warnings while scanning older candidates
            non_404 = [w for w in graph_warns if w.code != "MISSING_DEPS_DEV_GRAPH"]
            warnings.extend(non_404)

        return None, None, evidence, warnings

    def get_dependents_v3alpha(self, name: str, version: str) -> GlobalDependentCountRecord:
        """Fetch optional global public dependent counts from deps.dev v3alpha.

        Never converts missing values to 0. Preserves explicit 0 only when returned by API.
        """
        pkg_id = canonical_package_id(name, version)
        if not self.enable_v3alpha_dependents:
            return GlobalDependentCountRecord(
                package_id=pkg_id,
                name=name,
                version=version,
                status="disabled",
                warning="v3alpha dependents collection is disabled by configuration.",
            )

        url = self.dependents_v3alpha_url(name, version)
        res = self.http.get_json(url, ttl_seconds=self.mutable_ttl_seconds)
        if not res.ok:
            status = "missing" if res.status_code == 404 else "error"
            return GlobalDependentCountRecord(
                package_id=pkg_id,
                name=name,
                version=version,
                status=status,
                warning=res.error_message or f"v3alpha dependents unavailable ({res.error_code})",
                evidence=res.evidence,
            )

        try:
            data = res.json()
        except ValueError as exc:
            return GlobalDependentCountRecord(
                package_id=pkg_id,
                name=name,
                version=version,
                status="error",
                warning=f"Malformed JSON from v3alpha dependents: {exc}",
                evidence=res.evidence,
            )

        if not isinstance(data, dict):
            return GlobalDependentCountRecord(
                package_id=pkg_id,
                name=name,
                version=version,
                status="error",
                warning="Unexpected non-object payload from v3alpha dependents.",
                evidence=res.evidence,
            )

        dep_count = data.get("dependentCount")
        direct_count = data.get("directDependentCount")
        indirect_count = data.get("indirectDependentCount")
        missing_fields = [
            k
            for k, v in [
                ("dependentCount", dep_count),
                ("directDependentCount", direct_count),
                ("indirectDependentCount", indirect_count),
            ]
            if v is None
        ]
        warning_msg = (
            f"Missing fields in v3alpha response: {', '.join(missing_fields)}"
            if missing_fields
            else None
        )
        return GlobalDependentCountRecord(
            package_id=pkg_id,
            name=name,
            version=version,
            dependent_count=int(dep_count) if dep_count is not None else None,
            direct_dependent_count=int(direct_count) if direct_count is not None else None,
            indirect_dependent_count=int(indirect_count) if indirect_count is not None else None,
            status="ok" if not missing_fields else "missing",
            warning=warning_msg,
            evidence=res.evidence,
        )
