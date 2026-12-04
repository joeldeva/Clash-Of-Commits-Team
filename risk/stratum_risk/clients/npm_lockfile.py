"""Official npm package-lock.json resolver (Tier 2 fallback when deps.dev graph is missing)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from stratum_risk.cache import RawResponseCache
from stratum_risk.clients.deps_dev import encode_npm_name, encode_version
from stratum_risk.models import (
    CoverageWarning,
    DependencyType,
    DepsDevDependenciesResponse,
    DepsDevGraphEdge,
    DepsDevGraphNode,
    DepsDevVersionKey,
    EvidenceRef,
    canonical_package_id,
)


def _find_npm_executable() -> str | None:
    if os.name == "nt":
        return shutil.which("npm.cmd") or shutil.which("npm")
    return shutil.which("npm")


def _build_npm_command(prefix_dir: Path) -> list[str] | None:
    """Prefer invoking node.exe + npm-cli.js directly on Windows so timeouts kill cleanly."""
    npm_bin = _find_npm_executable()
    if npm_bin is None:
        return None
    npm_path = Path(npm_bin)
    node_exe = shutil.which("node") or str(npm_path.parent / "node.exe")
    npm_cli_js = npm_path.parent / "node_modules" / "npm" / "bin" / "npm-cli.js"
    args = [
        "install",
        "--prefix",
        str(prefix_dir),
        "--package-lock-only",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--omit=optional",
        "--fetch-retries=1",
        "--fetch-timeout=15000",
    ]
    if os.name == "nt" and Path(node_exe).is_file() and npm_cli_js.is_file():
        return [str(node_exe), str(npm_cli_js), *args]
    return [npm_bin, *args]


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
        )
    else:
        proc.kill()


def _package_name_from_lock_path(lock_path: str, entry: dict[str, Any]) -> str | None:
    if isinstance(entry.get("name"), str) and entry["name"].strip():
        return entry["name"].strip()
    marker = "node_modules/"
    idx = lock_path.rfind(marker)
    if idx == -1:
        return None
    return lock_path[idx + len(marker) :]


def _resolve_lock_child_path(
    parent_path: str, dep_name: str, packages: dict[str, Any]
) -> str | None:
    """Resolve dependency path following Node/npm hierarchical node_modules lookup."""
    if parent_path:
        nested = f"{parent_path}/node_modules/{dep_name}"
        if nested in packages:
            return nested
        parts = parent_path.split("/")
        while len(parts) > 2:
            if parts[-2].startswith("@") and len(parts) >= 4 and parts[-3] == "node_modules":
                parts = parts[:-3]
            elif parts[-2] == "node_modules":
                parts = parts[:-2]
            else:
                parts = parts[:-1]
            prefix = "/".join(parts)
            candidate = f"{prefix}/node_modules/{dep_name}" if prefix else f"node_modules/{dep_name}"
            if candidate in packages:
                return candidate
    top_level = f"node_modules/{dep_name}"
    if top_level in packages:
        return top_level
    return None


def _declared_dependencies(
    entry: dict[str, Any],
) -> list[tuple[str, str, DependencyType]]:
    """Collect declared regular, optional, peer, and optional-peer dependencies deterministically."""
    # If the same dep appears in both peerDependencies and dependencies, REGULAR wins.
    collected: dict[str, tuple[str, DependencyType]] = {}

    peer_meta = entry.get("peerDependenciesMeta")
    if not isinstance(peer_meta, dict):
        peer_meta = {}

    if isinstance(entry.get("peerDependencies"), dict):
        for k, v in entry["peerDependencies"].items():
            dep_name = str(k)
            is_opt_peer = bool(
                isinstance(peer_meta.get(dep_name), dict)
                and peer_meta[dep_name].get("optional") is True
            )
            collected[dep_name] = (
                str(v),
                "OPTIONAL_PEER" if is_opt_peer else "PEER",
            )

    if isinstance(entry.get("optionalDependencies"), dict):
        for k, v in entry["optionalDependencies"].items():
            collected[str(k)] = (str(v), "OPTIONAL")

    if isinstance(entry.get("dependencies"), dict):
        for k, v in entry["dependencies"].items():
            collected[str(k)] = (str(v), "REGULAR")

    return [
        (dep_name, req, dep_type)
        for dep_name, (req, dep_type) in sorted(collected.items(), key=lambda kv: kv[0])
    ]


def parse_package_lock_to_graph(
    lock_data: dict[str, Any],
    root_name: str,
    root_version: str,
) -> tuple[DepsDevDependenciesResponse, list[str]]:
    """Convert npm package-lock.json (v2/v3) into DepsDevDependenciesResponse preserving occurrences and peers."""
    packages = lock_data.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("package-lock.json missing v2/v3 'packages' map")

    root_lock_path = f"node_modules/{root_name}"
    if root_lock_path not in packages:
        raise ValueError(f"Root package {root_lock_path!r} not materialized in package-lock.json")

    root_entry = packages[root_lock_path]
    actual_version = str(root_entry.get("version") or "").strip()
    if actual_version and actual_version != root_version:
        raise ValueError(
            f"Lockfile materialized {root_name}@{actual_version}, expected exact {root_version}"
        )

    ordered_paths: list[str] = [root_lock_path]
    path_to_idx: dict[str, int] = {root_lock_path: 0}
    raw_edges: list[tuple[int, int, str, DependencyType, str | None]] = []
    missing_regular: list[str] = []
    unresolved_peers: list[str] = []
    omitted_optionals: list[str] = []

    cursor = 0
    while cursor < len(ordered_paths):
        cur_path = ordered_paths[cursor]
        cur_idx = path_to_idx[cur_path]
        entry = packages.get(cur_path) or {}
        if entry.get("link") is True and isinstance(entry.get("resolved"), str):
            linked = str(entry["resolved"])
            entry = packages.get(linked) or entry

        for dep_name, req, dep_type in _declared_dependencies(entry):
            child_path = _resolve_lock_child_path(cur_path, dep_name, packages)
            if child_path is None:
                desc = f"{cur_path} -> {dep_name} ({req}) [{dep_type}]"
                if dep_type in {"OPTIONAL", "OPTIONAL_PEER"}:
                    omitted_optionals.append(desc)
                elif dep_type == "PEER":
                    unresolved_peers.append(desc)
                else:
                    missing_regular.append(desc)
                continue

            child_entry = packages.get(child_path) or {}
            if child_entry.get("link") is True and isinstance(child_entry.get("resolved"), str):
                linked_target = str(child_entry["resolved"])
                if linked_target in packages:
                    child_path = linked_target
                    child_entry = packages[child_path]

            resolved_pkg_name = _package_name_from_lock_path(child_path, child_entry) or dep_name
            declared_alias = dep_name if dep_name != resolved_pkg_name else None

            if child_path not in path_to_idx:
                path_to_idx[child_path] = len(ordered_paths)
                ordered_paths.append(child_path)
            raw_edges.append(
                (cur_idx, path_to_idx[child_path], req, dep_type, declared_alias)
            )
        cursor += 1

    direct_targets = {dst for src, dst, _, _, _ in raw_edges if src == 0}
    nodes: list[DepsDevGraphNode] = []
    for idx, lpath in enumerate(ordered_paths):
        entry = packages.get(lpath) or {}
        pkg_name = _package_name_from_lock_path(lpath, entry) or root_name
        pkg_ver = str(entry.get("version") or root_version)
        relation = "SELF" if idx == 0 else ("DIRECT" if idx in direct_targets else "INDIRECT")
        nodes.append(
            DepsDevGraphNode(
                versionKey=DepsDevVersionKey(system="NPM", name=pkg_name, version=pkg_ver),
                bundled=bool(entry.get("inBundle", False)),
                relation=relation,
                occurrencePath=lpath,
                errors=[],
            )
        )

    edges = [
        DepsDevGraphEdge(
            fromNode=src,
            toNode=dst,
            requirement=req,
            dependencyType=dep_type,
            declaredAlias=alias,
        )
        for src, dst, req, dep_type, alias in raw_edges
    ]
    err_parts: list[str] = []
    if missing_regular:
        err_parts.append(
            f"Unresolved regular lockfile dependencies: {', '.join(missing_regular[:5])}"
        )
    if unresolved_peers:
        err_parts.append(
            f"Unresolved required peer dependencies: {', '.join(unresolved_peers[:5])}"
        )
    err_msg = "; ".join(err_parts) if err_parts else None
    return (
        DepsDevDependenciesResponse(
            nodes=nodes,
            edges=edges,
            error=err_msg,
            omitted_optional_dependencies=omitted_optionals,
            unresolved_peer_dependencies=unresolved_peers,
        ),
        missing_regular + unresolved_peers,
    )


class NpmLockfileResolver:
    """Resolves exact npm version dependency graphs via official npm --package-lock-only."""

    def __init__(
        self,
        cache: RawResponseCache,
        *,
        timeout_seconds: float = 60.0,
        enabled: bool = True,
    ) -> None:
        self.cache = cache
        self.timeout_seconds = timeout_seconds
        self.enabled = enabled

    @staticmethod
    def lockfile_source_url(name: str, version: str) -> str:
        return f"npm-lockfile://npm/{encode_npm_name(name)}@{encode_version(version)}"

    @staticmethod
    def _emit_lockfile_warnings(
        pkg_id: str,
        source_url: str,
        graph: DepsDevDependenciesResponse,
        warnings: list[CoverageWarning],
    ) -> None:
        for item in graph.unresolved_peer_dependencies:
            warnings.append(
                CoverageWarning(
                    code="UNRESOLVED_PEER_DEPENDENCY",
                    severity="warning",
                    package_id=pkg_id,
                    root_id=pkg_id,
                    source_url=source_url,
                    message=f"Required peer dependency could not be resolved in lockfile for {pkg_id}: {item}",
                )
            )
        for item in graph.omitted_optional_dependencies:
            is_peer = "[OPTIONAL_PEER]" in item
            warnings.append(
                CoverageWarning(
                    code=(
                        "OMITTED_OPTIONAL_PEER_DEPENDENCY"
                        if is_peer
                        else "OMITTED_OPTIONAL_DEPENDENCY"
                    ),
                    severity="info",
                    package_id=pkg_id,
                    root_id=pkg_id,
                    source_url=source_url,
                    message=f"Optional dependency not materialized in lockfile for {pkg_id}: {item}",
                )
            )

    def resolve_dependencies(
        self, name: str, version: str
    ) -> tuple[DepsDevDependenciesResponse | None, EvidenceRef | None, list[CoverageWarning]]:
        """Resolve exact package@version using cached or live official npm lockfile."""
        pkg_id = canonical_package_id(name, version)
        source_url = self.lockfile_source_url(name, version)
        warnings: list[CoverageWarning] = []

        if not self.enabled:
            return None, None, warnings

        cached = self.cache.get(source_url)
        if cached is not None and cached.status_code == 200:
            evidence = self.cache.to_evidence_ref(cached, from_cache=True)
            try:
                lock_data = cached.parsed_json()
                graph, _ = parse_package_lock_to_graph(lock_data, name, version)
                warnings.append(
                    CoverageWarning(
                        code="NPM_LOCKFILE_FALLBACK_USED",
                        severity="info",
                        package_id=pkg_id,
                        root_id=pkg_id,
                        source_url=source_url,
                        message=(
                            f"Resolved {pkg_id} via cached official npm package-lock.json fallback "
                            "(deps.dev :dependencies unavailable)."
                        ),
                    )
                )
                self._emit_lockfile_warnings(pkg_id, source_url, graph, warnings)
                return graph, evidence, warnings
            except Exception as exc:
                warnings.append(
                    CoverageWarning(
                        code="NPM_LOCKFILE_FAILED",
                        severity="warning",
                        package_id=pkg_id,
                        root_id=pkg_id,
                        source_url=source_url,
                        message=f"Cached npm lockfile parse failed for {pkg_id}: {exc}",
                    )
                )
                return None, evidence, warnings

        if self.cache.mode == "read_only":
            return None, None, warnings

        if _find_npm_executable() is None:
            warnings.append(
                CoverageWarning(
                    code="NPM_LOCKFILE_FAILED",
                    severity="warning",
                    package_id=pkg_id,
                    root_id=pkg_id,
                    source_url=source_url,
                    message=f"npm executable not found for exact lockfile fallback on {pkg_id}.",
                )
            )
            return None, None, warnings

        self.cache.record_miss()
        with tempfile.TemporaryDirectory(prefix="stratum_npm_lock_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            pkg_json = {
                "name": "stratum-lock-probe",
                "version": "1.0.0",
                "private": True,
                "dependencies": {name: version},
            }
            (tmp_path / "package.json").write_text(
                json.dumps(pkg_json, indent=2), encoding="utf-8"
            )
            cmd = _build_npm_command(tmp_path)
            assert cmd is not None
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                stdout_text, stderr_text = proc.communicate(timeout=self.timeout_seconds)
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc)
                try:
                    proc.communicate(timeout=5)
                except Exception:
                    pass
                warnings.append(
                    CoverageWarning(
                        code="NPM_LOCKFILE_FAILED",
                        severity="warning",
                        package_id=pkg_id,
                        root_id=pkg_id,
                        source_url=source_url,
                        message=f"npm lockfile generation timed out after {self.timeout_seconds}s for {pkg_id}.",
                    )
                )
                return None, None, warnings

            lock_file = tmp_path / "package-lock.json"
            if proc.returncode != 0 or not lock_file.is_file():
                err_tail = (stderr_text or stdout_text or "").strip()[-300:]
                warnings.append(
                    CoverageWarning(
                        code="NPM_LOCKFILE_FAILED",
                        severity="warning",
                        package_id=pkg_id,
                        root_id=pkg_id,
                        source_url=source_url,
                        message=f"npm lockfile generation failed for {pkg_id} (rc={proc.returncode}): {err_tail}",
                    )
                )
                return None, None, warnings

            raw_lock_text = lock_file.read_text(encoding="utf-8")

        record = self.cache.put(
            source_url=source_url,
            status_code=200,
            raw_body=raw_lock_text,
            content_type="application/vnd.npm.lockfile+json",
        )
        evidence = self.cache.to_evidence_ref(record, from_cache=False)
        try:
            graph, _ = parse_package_lock_to_graph(json.loads(raw_lock_text), name, version)
        except Exception as exc:
            warnings.append(
                CoverageWarning(
                    code="NPM_LOCKFILE_FAILED",
                    severity="warning",
                    package_id=pkg_id,
                    root_id=pkg_id,
                    source_url=source_url,
                    message=f"Failed to parse generated npm lockfile for {pkg_id}: {exc}",
                )
            )
            return None, evidence, warnings

        warnings.append(
            CoverageWarning(
                code="NPM_LOCKFILE_FALLBACK_USED",
                severity="info",
                package_id=pkg_id,
                root_id=pkg_id,
                source_url=source_url,
                message=(
                    f"Resolved {pkg_id} via official npm package-lock.json fallback "
                    "(deps.dev :dependencies returned 404)."
                ),
            )
        )
        self._emit_lockfile_warnings(pkg_id, source_url, graph, warnings)
        return graph, evidence, warnings
