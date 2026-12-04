"""Normalize GitHub repository mappings from deps.dev and npm metadata."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from stratum_risk.models import GitHubRepoMapping

_GITHUB_SHORTHAND_RE = re.compile(
    r"^(?:github:)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:#.*)?$"
)
_SSH_SCP_RE = re.compile(
    r"^(?:git\+ssh://)?(?:git@)?github\.com:([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$",
    re.IGNORECASE,
)


def parse_github_url(
    raw_url: str | None, directory: str | None = None
) -> tuple[str, str, str, str | None] | None:
    """Parse a GitHub URL/shorthand into (canonical_repo, owner, repo, subpath).

    Returns None if the URL does not reference GitHub.
    """
    if not raw_url or not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None

    # Strip git+ prefix if present for URL parsing
    normalized = cleaned[4:] if cleaned.lower().startswith("git+") else cleaned

    # Check SCP-like SSH form: git@github.com:owner/repo.git
    scp_match = _SSH_SCP_RE.match(cleaned)
    if scp_match:
        owner, repo = scp_match.group(1), scp_match.group(2)
        owner_l, repo_l = owner.lower(), repo.lower()
        return f"github.com/{owner_l}/{repo_l}", owner_l, repo_l, directory

    # Check shorthand: github:owner/repo or owner/repo (only with github: prefix to avoid false positives)
    if normalized.lower().startswith("github:"):
        short = _GITHUB_SHORTHAND_RE.match(normalized)
        if short:
            owner_l, repo_l = short.group(1).lower(), short.group(2).lower()
            return f"github.com/{owner_l}/{repo_l}", owner_l, repo_l, directory

    # Check bare domain/path form from deps.dev projectKey.id: "github.com/owner/repo"
    if normalized.lower().startswith("github.com/"):
        normalized = f"https://{normalized}"

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    if host not in {"github.com", "www.github.com"}:
        return None

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None

    owner = parts[0].lower()
    repo = parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    repo = repo.lower()
    if not owner or not repo:
        return None

    subpath = directory
    if subpath is None and len(parts) >= 4 and parts[2] in {"tree", "blob"}:
        # e.g., /owner/repo/tree/main/packages/core -> packages/core
        if len(parts) > 4:
            subpath = "/".join(parts[4:])

    return f"github.com/{owner}/{repo}", owner, repo, subpath


def map_github_repository(
    deps_dev_version: dict[str, Any] | None,
    npm_version: dict[str, Any] | None,
) -> GitHubRepoMapping:
    """Resolve the best GitHub repository mapping without inventing unverified links."""
    candidates: list[tuple[str, str, str | None, str]] = []
    # Tuple: (url, mapping_source, directory, confidence)

    if deps_dev_version:
        related = deps_dev_version.get("relatedProjects") or []
        # Prefer SOURCE_REPO first, then ISSUE_TRACKER / HOMEPAGE
        priority_order = {"SOURCE_REPO": 0, "ISSUE_TRACKER": 1, "HOMEPAGE": 2}
        sorted_related = sorted(
            related,
            key=lambda r: priority_order.get(str(r.get("relationType", "")), 9),
        )
        for item in sorted_related:
            pk = (item.get("projectKey") or {}).get("id")
            rel_type = str(item.get("relationType") or "")
            if pk:
                conf = "DOCUMENTED" if rel_type == "SOURCE_REPO" else "INFERRED"
                candidates.append((str(pk), f"deps_dev_related_{rel_type.lower()}", None, conf))

        links = deps_dev_version.get("links") or []
        sorted_links = sorted(
            links,
            key=lambda l: priority_order.get(str(l.get("label", "")), 9),
        )
        for link in sorted_links:
            url = link.get("url")
            label = str(link.get("label") or "")
            if url:
                conf = "DOCUMENTED" if label == "SOURCE_REPO" else "INFERRED"
                candidates.append((str(url), f"deps_dev_link_{label.lower()}", None, conf))

    if npm_version:
        repo_field = npm_version.get("repository")
        if isinstance(repo_field, str):
            candidates.append((repo_field, "npm_repository", None, "DOCUMENTED"))
        elif isinstance(repo_field, dict):
            repo_url = repo_field.get("url")
            directory = repo_field.get("directory")
            if isinstance(repo_url, str):
                candidates.append(
                    (
                        repo_url,
                        "npm_repository",
                        directory if isinstance(directory, str) else None,
                        "DOCUMENTED",
                    )
                )

        bugs = npm_version.get("bugs")
        if isinstance(bugs, str):
            candidates.append((bugs, "npm_bugs", None, "INFERRED"))
        elif isinstance(bugs, dict) and isinstance(bugs.get("url"), str):
            candidates.append((bugs["url"], "npm_bugs", None, "INFERRED"))

        homepage = npm_version.get("homepage")
        if isinstance(homepage, str):
            candidates.append((homepage, "npm_homepage", None, "INFERRED"))

    candidate_urls: list[str] = []
    seen_urls: set[str] = set()
    for url, _, _, _ in candidates:
        if url not in seen_urls:
            seen_urls.add(url)
            candidate_urls.append(url)

    for url, source, directory, confidence in candidates:
        parsed = parse_github_url(url, directory=directory)
        if parsed is not None:
            canonical_repo, owner, repo, subpath = parsed
            return GitHubRepoMapping(
                canonical_repo=canonical_repo,
                owner=owner,
                repo=repo,
                subpath=subpath,
                raw_url=url,
                mapping_source=source,
                confidence=confidence,  # type: ignore[arg-type]
                candidate_urls=candidate_urls,
            )

    return GitHubRepoMapping(
        canonical_repo=None,
        owner=None,
        repo=None,
        subpath=None,
        raw_url=None,
        mapping_source=None,
        confidence="UNKNOWN",
        candidate_urls=candidate_urls,
    )
