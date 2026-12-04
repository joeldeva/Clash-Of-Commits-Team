"""Command-line interface for STRATUM Feature 3: Dependency Mapper."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Literal, Sequence

from stratum_risk.bundle import export_portable_bundle, import_portable_bundle
from stratum_risk.cache import RawResponseCache, sha256_text
from stratum_risk.clients.deps_dev import DepsDevClient
from stratum_risk.clients.npm_lockfile import NpmLockfileResolver
from stratum_risk.clients.npm_registry import NpmRegistryClient
from stratum_risk.config import Settings
from stratum_risk.db.repository import DatabaseStorageAdapter
from stratum_risk.engine import (
    analyze_user_packages,
    compare_snapshots,
    parse_package_spec,
)
from stratum_risk.exporters import export_collection
from stratum_risk.http_client import ResilientHttpClient
from stratum_risk.integration import (
    PipelineValidationError,
    StructuredError,
    run_pipeline,
)
from stratum_risk.intelligence import analyze_snapshot_directory
from stratum_risk.logging_utils import configure_logging
from stratum_risk.mapper import CollectionProgress, DependencyMapper
from stratum_risk.models import (
    RawCacheRecord,
    RootManifest,
    SeedSetConfig,
    SnapshotManifest,
)


def _load_seeds(seeds_file: Path | None, inline_seeds: list[str] | None) -> SeedSetConfig:
    if inline_seeds:
        return SeedSetConfig(packages=[parse_package_spec(s) for s in inline_seeds])
    target = seeds_file or Path("seeds/default_seeds.json")
    return SeedSetConfig.model_validate_json(target.read_text(encoding="utf-8"))


def _build_mapper(settings: Settings) -> tuple[ResilientHttpClient, DependencyMapper]:
    cache = RawResponseCache(
        cache_dir=settings.cache_dir,
        mode=settings.cache_mode,
        blobs_dir=settings.blobs_dir,
        default_ttl_seconds=settings.cache_ttl_seconds,
    )
    http = ResilientHttpClient(settings=settings, cache=cache)
    deps_dev = DepsDevClient(
        http=http,
        base_url=settings.deps_dev_base_url,
        enable_v3alpha_dependents=settings.enable_v3alpha_dependents,
        mutable_ttl_seconds=settings.cache_ttl_seconds,
        immutable_ttl_seconds=settings.immutable_cache_ttl_seconds,
    )
    npm_reg = NpmRegistryClient(
        http=http,
        base_url=settings.npm_registry_base_url,
        mutable_ttl_seconds=settings.cache_ttl_seconds,
        immutable_ttl_seconds=settings.immutable_cache_ttl_seconds,
    )
    npm_lock = NpmLockfileResolver(
        cache=cache,
        timeout_seconds=settings.npm_lockfile_timeout_seconds,
        enabled=settings.enable_npm_lockfile_fallback,
    )
    return http, DependencyMapper(
        settings=settings,
        deps_dev=deps_dev,
        npm_registry=npm_reg,
        npm_lockfile=npm_lock,
    )


def _cmd_resolve_seeds(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_format)
    if args.cache_mode:
        settings.cache_mode = args.cache_mode
    seed_cfg = _load_seeds(Path(args.seeds_file) if args.seeds_file else None, args.seed)
    http, mapper = _build_mapper(settings)
    with http:
        manifest = mapper.resolve_seeds(seed_cfg, manifest_id=args.manifest_id)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")

    print(f"Resolved root manifest written to: {out_path}")
    print(
        f"Seeds: {manifest.seed_count} | Pinned: {manifest.pinned_count} | Unresolved: {manifest.unresolved_count}"
    )
    for root in manifest.roots:
        print(
            f"  - {root.name}: {root.resolved_version or 'UNRESOLVED'} "
            f"[{root.resolution_status}, source={root.resolution_source}, status={root.approval_status}]"
        )
    return 0 if manifest.unresolved_count == 0 else 2


def _cmd_collect(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_format)
    if args.cache_mode:
        settings.cache_mode = args.cache_mode
    if args.no_dependents:
        settings.enable_v3alpha_dependents = False
    if args.no_transitive_metadata:
        settings.fetch_transitive_metadata = False

    dependents_scope: Literal["roots", "all", "none"] = (
        "none" if not settings.enable_v3alpha_dependents else args.dependents_scope
    )
    out_dir = Path(args.out_dir) if args.out_dir else (settings.output_dir / "latest")

    http, mapper = _build_mapper(settings)
    with http:
        if args.manifest:
            manifest_path = Path(args.manifest)
            root_manifest = RootManifest.model_validate_json(
                manifest_path.read_text(encoding="utf-8")
            )
            manifest_ref = str(manifest_path)
        else:
            seed_cfg = _load_seeds(
                Path(args.seeds_file) if args.seeds_file else None,
                args.seed,
            )
            root_manifest = mapper.resolve_seeds(seed_cfg)
            manifest_ref = str(out_dir / "root_manifest.json")

        result = mapper.collect_snapshot(
            root_manifest,
            snapshot_id=args.snapshot_id,
            root_manifest_path=manifest_ref,
            v3alpha_scope=dependents_scope,
        )

    written = export_collection(result, out_dir)
    stats = result.snapshot_manifest.statistics
    print(f"Snapshot ID: {result.snapshot_manifest.snapshot_id}")
    print(f"Output dir : {out_dir}")
    for key, path in written.items():
        print(f"  {key:18s}: {path}")
    print("\nCollection Statistics:")
    print(f"  Seeds requested       : {stats.seed_packages_requested}")
    print(f"  Roots pinned          : {stats.roots_pinned}")
    print(f"  Roots unresolved      : {stats.roots_unresolved}")
    print(
        f"  Root graphs (ok/part/fail/unk): "
        f"{stats.roots_graph_ok}/{stats.roots_graph_partial}/"
        f"{stats.roots_graph_failed}/{stats.roots_graph_unknown}"
    )
    print(
        f"  Tiers (depsdev/lock/older): "
        f"{stats.roots_resolved_via_deps_dev_exact}/"
        f"{stats.roots_resolved_via_npm_lockfile}/"
        f"{stats.roots_resolved_via_older_indexed}"
    )
    print(f"  Unique package nodes  : {stats.total_unique_nodes}")
    print(f"  Root-context edges    : {stats.total_root_context_edges}")
    print(f"  Unique DiGraph edges  : {stats.total_unique_package_edges}")
    print(
        f"  GitHub mapped / missing: "
        f"{stats.nodes_with_github_mapping}/{stats.nodes_without_github_mapping} "
        f"(documented={stats.nodes_github_documented}, inferred={stats.nodes_github_inferred})"
    )
    print(
        f"  v3alpha global counts : {stats.global_counts_available}/{stats.global_counts_queried} "
        f"available ({stats.global_counts_missing_or_error} missing/error)"
    )
    print(f"  Cache hits / misses   : {stats.cache_hits} / {stats.cache_misses}")
    print(f"  Coverage warnings     : {stats.warnings_count}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    snap_dir = Path(args.snapshot_dir)
    manifest = SnapshotManifest.model_validate_json(
        (snap_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    nodes_data = json.loads((snap_dir / "nodes.json").read_text(encoding="utf-8"))
    global_data = json.loads((snap_dir / "global_counts.json").read_text(encoding="utf-8"))

    print(f"Snapshot ID   : {manifest.snapshot_id} (synthetic={manifest.is_synthetic})")
    print(f"Created at    : {manifest.created_at.isoformat()}")
    print(f"Method version: {manifest.method_version}")
    print(f"Statistics    : {manifest.statistics.model_dump()}")

    nodes = nodes_data.get("nodes", [])
    top_nodes = sorted(
        nodes,
        key=lambda n: (len(n.get("observed_in_roots", [])), n.get("scoped_in_degree", 0)),
        reverse=True,
    )[: args.top]

    print(f"\nTop {len(top_nodes)} nodes in SCOPED snapshot (by roots count, scoped_in_degree):")
    for n in top_nodes:
        gh = (n.get("github_mapping") or {}).get("canonical_repo") or "UNMAPPED"
        print(
            f"  - {n['id']:42s} roots={len(n.get('observed_in_roots', [])):2d} "
            f"in_deg={n.get('scoped_in_degree', 0):2d} min_depth={str(n.get('min_depth')):4s} "
            f"gh={gh}"
        )

    print("\nGlobal Public Dependent Counts (deps.dev v3alpha, SEPARATE from scoped graph):")
    for rec in global_data.get("records", []):
        print(
            f"  - {rec['package_id']:36s} status={rec['status']:8s} "
            f"total={rec['dependent_count']} direct={rec['direct_dependent_count']} "
            f"indirect={rec['indirect_dependent_count']}"
        )

    warning_counts = Counter(w.code for w in manifest.coverage_warnings)
    if warning_counts:
        print("\nCoverage Warnings Summary:")
        for code, cnt in warning_counts.most_common():
            print(f"  - {code}: {cnt}")
    return 0


def _cmd_verify_cache(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    snap_dir = Path(args.snapshot_dir)
    manifest = SnapshotManifest.model_validate_json(
        (snap_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    cache = RawResponseCache(
        cache_dir=settings.cache_dir,
        mode="read_only",
        blobs_dir=settings.blobs_dir,
    )

    verified = 0
    missing = 0
    mismatched = 0
    for ev in manifest.evidence_index:
        rec = cache.read_record(
            source_url=ev.source_url,
            sha256=ev.sha256,
            envelope_id=ev.envelope_id,
        )
        if rec is None:
            missing += 1
            continue
        computed = sha256_text(rec.raw_body)
        if computed != rec.sha256 or computed != ev.sha256:
            mismatched += 1
        else:
            verified += 1

    print(
        f"Evidence verification for {manifest.snapshot_id}: "
        f"verified={verified}, missing={missing}, mismatched={mismatched}"
    )
    return 0 if (missing == 0 and mismatched == 0) else 1


def _cmd_analyze(args: argparse.Namespace) -> int:
    snapshot_dir = Path(args.snapshot_dir)
    output_dir = Path(args.out_dir) if args.out_dir else snapshot_dir
    result, written = analyze_snapshot_directory(snapshot_dir, output_dir=output_dir)
    print(f"Dependency intelligence for snapshot: {result.snapshot_id}")
    print(f"Inputs hash : {result.inputs_hash}")
    print(f"Dmax        : {result.normalization_d_max}")
    print(f"Packages    : {len(result.packages)}")
    for key, path in written.items():
        print(f"  {key:24s}: {path}")
    return 0


def _parse_computed_at(raw: str | None) -> datetime | None:
    if not raw:
        return None
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


def _emit_structured_errors(
    errors: Sequence[StructuredError], *, json_errors: bool
) -> None:
    if json_errors:
        payload = {"ok": False, "errors": [e.model_dump(mode="json") for e in errors]}
        print(json.dumps(payload, indent=2), file=sys.stderr)
        return
    for err in errors:
        print(f"ERROR [{err.stage}:{err.code}] {err.message}", file=sys.stderr)


def _cmd_run_pipeline(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    configure_logging(
        args.log_level or settings.log_level,
        args.log_format or settings.log_format,
    )
    if args.refresh:
        settings.cache_mode = "refresh"
    elif args.cache_mode:
        settings.cache_mode = args.cache_mode
    if args.no_dependents:
        settings.enable_v3alpha_dependents = False
    if args.no_transitive_metadata:
        settings.fetch_transitive_metadata = False

    dependents_scope: Literal["roots", "all", "none"] = (
        "none" if not settings.enable_v3alpha_dependents else args.dependents_scope
    )
    out_dir = Path(args.out_dir) if args.out_dir else (settings.output_dir / "latest")

    def _progress(p: CollectionProgress) -> None:
        if args.progress and (p.completed == p.total or p.completed % 10 == 0 or p.stage == "dependency_graphs"):
            print(
                f"  [{p.stage}] {p.completed}/{p.total} {p.item_id} ({p.status})",
                file=sys.stderr,
            )

    t0 = time.perf_counter()
    try:
        seed_cfg = _load_seeds(None, args.seed) if args.seed else None
        computed_at = _parse_computed_at(args.computed_at)
        result = run_pipeline(
            settings=settings,
            manifest_path=Path(args.manifest) if args.manifest else None,
            snapshot_dir=Path(args.snapshot_dir) if args.snapshot_dir else None,
            seeds_file=(
                Path(args.seeds_file)
                if (args.seeds_file and not args.manifest and not args.snapshot_dir and not args.seed)
                else None
            ),
            seed_config=seed_cfg,
            output_dir=out_dir,
            snapshot_id=args.snapshot_id,
            computed_at=computed_at,
            v3alpha_scope=dependents_scope,
            include_html_preview=args.html_preview,
            incremental_base_dir=Path(args.incremental_from) if args.incremental_from else None,
            history_dir=Path(args.history_dir) if args.history_dir else None,
            max_paths_per_identity=args.max_paths_per_pair,
            supersedes_snapshot_id=args.supersedes,
            on_progress=_progress if args.progress else None,
        )
    except PipelineValidationError as exc:
        _emit_structured_errors(exc.errors, json_errors=args.json_errors)
        return 2
    except Exception as exc:
        _emit_structured_errors(
            [StructuredError(code="PIPELINE_FAILED", stage="collection", message=str(exc))],
            json_errors=args.json_errors,
        )
        return 1

    elapsed = time.perf_counter() - t0
    manifest = result.integration_manifest
    stats = manifest.statistics
    print("STRATUM Feature 3 Pipeline Complete")
    print(f"Snapshot ID : {manifest.snapshot_id}")
    print(f"Inputs Hash : {manifest.inputs_hash}")
    print(f"Output Dir  : {out_dir}")
    print(f"Elapsed     : {elapsed:.2f}s")
    print(f"Dmax        : {result.criticality.normalization_d_max}")
    print(f"Packages    : {result.criticality.count}")
    print(f"Edges (root): {result.cytoscape.edge_count}")
    print(
        f"Tiers       : deps_dev={stats.get('roots_resolved_via_deps_dev_exact', 0)}, "
        f"npm_lockfile={stats.get('roots_resolved_via_npm_lockfile', 0)}, "
        f"older_indexed={stats.get('roots_resolved_via_older_indexed', 0)}, "
        f"unknown={stats.get('roots_graph_unknown', 0)}"
    )
    print(
        f"GitHub Map  : {result.repository_mapping.mapped_count}/{result.repository_mapping.count} mapped "
        f"(documented={result.repository_mapping.documented_count}, inferred={result.repository_mapping.inferred_count})"
    )
    print(
        f"Warnings    : {len(manifest.coverage_warnings)} total "
        f"({len(manifest.warning_groups)} grouped categories)"
    )
    print("Artifacts:")
    for key, path in result.written_files.items():
        print(f"  {key:28s}: {path}")
    return 0


def _cmd_analyze_packages(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_format)
    if args.cache_mode:
        settings.cache_mode = args.cache_mode
    result = analyze_user_packages(
        args.package,
        output_dir=Path(args.out_dir),
        settings=settings,
        ecosystem=args.ecosystem,
        snapshot_id=args.snapshot_id,
        v3alpha_scope="none" if args.no_dependents else "roots",
        include_html_preview=args.html_preview,
    )
    print(f"Analyzed {len(args.package)} user-supplied package(s) -> {args.out_dir}")
    print(f"Snapshot ID : {result.integration_manifest.snapshot_id}")
    print(f"Inputs Hash : {result.integration_manifest.inputs_hash}")
    print(f"Nodes/Edges : {result.criticality.count} / {result.cytoscape.edge_count}")
    return 0


def _cmd_compare_snapshots(args: argparse.Namespace) -> int:
    diff = compare_snapshots(Path(args.before), Path(args.after))
    text = json.dumps(diff.model_dump(mode="json"), indent=2, sort_keys=True)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"Snapshot diff written to: {args.out}")
    else:
        print(text)
    return 0


@contextmanager
def _single_flight_scheduler_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive non-blocking cross-process lock for scheduled runs."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            if lock_path.stat().st_size == 0:
                fh.write(b"\0")
                fh.flush()
            fh.seek(0)
            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise RuntimeError(
                    f"Another scheduler process already holds {lock_path}; aborting overlap."
                ) from exc
        else:
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise RuntimeError(
                    f"Another scheduler process already holds {lock_path}; aborting overlap."
                ) from exc
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                import fcntl

                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            fh.close()


def _append_scheduler_log(log_path: Path, entry: dict[str, object]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")


def _cmd_migrate_cache(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    cache = RawResponseCache(
        cache_dir=Path(args.cache_dir) if args.cache_dir else settings.cache_dir,
        mode="read_write",
        blobs_dir=Path(args.blobs_dir) if args.blobs_dir else settings.blobs_dir,
    )
    summary = cache.migrate_legacy_cache()
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_schedule_collect(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_format)
    out_dir = Path(args.out_dir)
    hist_dir = Path(args.history_dir) if args.history_dir else None
    lock_path = Path(args.lock_file) if args.lock_file else (out_dir.parent / ".scheduler.lock")
    run_log_path = (
        Path(args.run_log) if args.run_log else (out_dir.parent / "scheduler_runs.jsonl")
    )
    runs = 0
    successes = 0
    consecutive_failures = 0

    try:
        with _single_flight_scheduler_lock(lock_path):
            while True:
                runs += 1
                started_at = datetime.now(timezone.utc)
                snap_id = started_at.strftime("scheduled-%Y%m%dT%H%M%SZ")
                base_dir = (
                    out_dir
                    if (args.incremental and (out_dir / "snapshot_manifest.json").is_file())
                    else None
                )
                try:
                    res = run_pipeline(
                        settings=settings,
                        manifest_path=Path(args.manifest) if args.manifest else None,
                        seeds_file=Path(args.seeds_file) if not args.manifest else None,
                        output_dir=out_dir,
                        history_dir=hist_dir,
                        incremental_base_dir=base_dir,
                        snapshot_id=snap_id,
                        include_html_preview=True,
                    )
                    consecutive_failures = 0
                    successes += 1
                    finished_at = datetime.now(timezone.utc)
                    _append_scheduler_log(
                        run_log_path,
                        {
                            "run": runs,
                            "status": "ok",
                            "snapshot_id": res.integration_manifest.snapshot_id,
                            "inputs_hash": res.integration_manifest.inputs_hash,
                            "started_at": started_at.isoformat(),
                            "finished_at": finished_at.isoformat(),
                            "duration_seconds": round(
                                (finished_at - started_at).total_seconds(), 3
                            ),
                            "nodes": res.criticality.count,
                            "edges": res.cytoscape.edge_count,
                        },
                    )
                    print(
                        f"[run {runs}] snapshot={res.integration_manifest.snapshot_id} "
                        f"nodes={res.criticality.count} edges={res.cytoscape.edge_count}"
                    )
                    sleep_seconds = args.interval_seconds
                except Exception as exc:
                    consecutive_failures += 1
                    finished_at = datetime.now(timezone.utc)
                    _append_scheduler_log(
                        run_log_path,
                        {
                            "run": runs,
                            "status": "error",
                            "snapshot_id": snap_id,
                            "started_at": started_at.isoformat(),
                            "finished_at": finished_at.isoformat(),
                            "duration_seconds": round(
                                (finished_at - started_at).total_seconds(), 3
                            ),
                            "error": str(exc),
                            "consecutive_failures": consecutive_failures,
                        },
                    )
                    print(
                        f"[run {runs}] ERROR: {exc}",
                        file=sys.stderr,
                    )
                    sleep_seconds = min(
                        args.interval_seconds,
                        max(0.1, float(args.backoff_base_seconds)) * (2 ** min(consecutive_failures - 1, 5)),
                    )

                if args.max_runs and runs >= args.max_runs:
                    break
                time.sleep(sleep_seconds)
    except RuntimeError as exc:
        print(f"Scheduler lock contention: {exc}", file=sys.stderr)
        return 3
    return 0 if successes > 0 or runs == 0 else 1


def _cmd_export_bundle(args: argparse.Namespace) -> int:
    bm = export_portable_bundle(
        Path(args.snapshot_dir),
        Path(args.out),
        cache_dir=Path(args.cache_dir) if args.cache_dir else None,
    )
    print(
        f"Exported portable sanitized bundle: {args.out} "
        f"(snapshot={bm.snapshot_id}, files={len(bm.snapshot_files)}, raw_evidence={len(bm.raw_evidence_files)})"
    )
    return 0


def _cmd_import_bundle(args: argparse.Namespace) -> int:
    bm = import_portable_bundle(
        Path(args.bundle),
        Path(args.out_dir),
        target_cache_dir=Path(args.cache_dir) if args.cache_dir else None,
    )
    print(
        f"Imported & verified portable bundle: {args.bundle} -> {args.out_dir} "
        f"(snapshot={bm.snapshot_id}, raw_evidence={len(bm.raw_evidence_files)})"
    )
    return 0


def _cmd_db_upgrade(args: argparse.Namespace) -> int:
    from alembic import command
    from alembic.config import Config

    settings = Settings.from_env()
    db_url = args.database_url or settings.database_url
    cfg = Config(str(Path(args.alembic_ini)))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    print(f"Applied Alembic migrations to head ({db_url.split('@')[-1]}).")
    return 0


def _cmd_db_ingest(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    db_url = args.database_url or settings.database_url
    adapter = DatabaseStorageAdapter(db_url)
    if args.create_schema:
        adapter.create_schema()
    snap_id = adapter.ingest_snapshot(
        Path(args.snapshot_dir),
        cache_dir=Path(args.cache_dir) if args.cache_dir else settings.cache_dir,
        skip_if_exists=args.skip_if_exists,
    )
    print(f"Ingested snapshot {snap_id!r} into database.")
    return 0


def _cmd_db_export(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    db_url = args.database_url or settings.database_url
    adapter = DatabaseStorageAdapter(db_url)
    written = adapter.export_snapshot_json(args.snapshot_id, Path(args.out_dir))
    print(f"Exported snapshot {args.snapshot_id!r} from DB -> {args.out_dir}")
    for k, p in written.items():
        print(f"  {k}: {p}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stratum-risk",
        description="STRATUM Feature 3: Dependency Mapper & Graph Intelligence CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_resolve = sub.add_parser("resolve-seeds", help="Resolve and pin seed package versions.")
    p_resolve.add_argument("--seeds-file", default="seeds/default_seeds.json")
    p_resolve.add_argument("--seed", action="append", help="Inline seed name or name@version.")
    p_resolve.add_argument("--manifest-id", default=None)
    p_resolve.add_argument("--out", default="data/snapshots/root_manifest.json")
    p_resolve.add_argument(
        "--cache-mode", choices=["read_write", "read_only", "refresh"], default=None
    )
    p_resolve.set_defaults(func=_cmd_resolve_seeds)

    p_collect = sub.add_parser("collect", help="Collect dependency graphs and export snapshot.")
    p_collect.add_argument("--manifest", default=None, help="Existing pinned root_manifest.json")
    p_collect.add_argument("--seeds-file", default="seeds/default_seeds.json")
    p_collect.add_argument("--seed", action="append", help="Inline seed name or name@version.")
    p_collect.add_argument("--snapshot-id", default=None)
    p_collect.add_argument("--out-dir", default=None)
    p_collect.add_argument(
        "--dependents-scope", choices=["roots", "all", "none"], default="roots"
    )
    p_collect.add_argument("--no-dependents", action="store_true")
    p_collect.add_argument("--no-transitive-metadata", action="store_true")
    p_collect.add_argument(
        "--cache-mode", choices=["read_write", "read_only", "refresh"], default=None
    )
    p_collect.set_defaults(func=_cmd_collect)

    p_inspect = sub.add_parser("inspect", help="Inspect an exported snapshot summary.")
    p_inspect.add_argument("--snapshot-dir", default="data/snapshots/latest")
    p_inspect.add_argument("--top", type=int, default=15)
    p_inspect.set_defaults(func=_cmd_inspect)

    p_verify = sub.add_parser("verify-cache", help="Verify SHA-256 hashes of cached responses.")
    p_verify.add_argument("--snapshot-dir", default="data/snapshots/latest")
    p_verify.set_defaults(func=_cmd_verify_cache)

    p_migrate = sub.add_parser(
        "migrate-cache",
        help="Populate separated immutable bodies and provenance envelopes from legacy cache files.",
    )
    p_migrate.add_argument("--cache-dir", default=None)
    p_migrate.add_argument("--blobs-dir", default=None)
    p_migrate.set_defaults(func=_cmd_migrate_cache)

    p_analyze = sub.add_parser(
        "analyze",
        help="Compute root-scoped dependent metrics and blast radii from an existing snapshot.",
    )
    p_analyze.add_argument("--snapshot-dir", default="data/snapshots/latest")
    p_analyze.add_argument("--out-dir", default=None)
    p_analyze.set_defaults(func=_cmd_analyze)

    p_pipe = sub.add_parser(
        "run-pipeline",
        help="End-to-end pipeline: validate, collect/replay, compute criticality & blast radius, and export artifacts.",
    )
    p_pipe.add_argument("--manifest", default=None, help="Pinned root_manifest.json input.")
    p_pipe.add_argument("--snapshot-dir", default=None, help="Existing snapshot dir for offline replay.")
    p_pipe.add_argument("--seeds-file", default="seeds/default_seeds.json")
    p_pipe.add_argument("--seed", action="append", help="Inline seed name or name@version.")
    p_pipe.add_argument("--out-dir", default="data/snapshots/latest")
    p_pipe.add_argument("--history-dir", default=None, help="Archive immutable snapshot copy under <history_dir>/<snapshot_id>.")
    p_pipe.add_argument("--incremental-from", default=None, help="Prior snapshot dir to reuse unchanged ok root subgraphs.")
    p_pipe.add_argument("--snapshot-id", default=None)
    p_pipe.add_argument("--supersedes", default=None, help="Prior snapshot ID superseded by this run.")
    p_pipe.add_argument("--max-paths-per-pair", type=int, default=None)
    p_pipe.add_argument("--computed-at", default=None)
    p_pipe.add_argument("--dependents-scope", choices=["roots", "all", "none"], default="roots")
    p_pipe.add_argument("--no-dependents", action="store_true")
    p_pipe.add_argument("--no-transitive-metadata", action="store_true")
    p_pipe.add_argument("--refresh", action="store_true", help="Force on-demand refresh bypassing cache.")
    p_pipe.add_argument(
        "--cache-mode", choices=["read_write", "read_only", "refresh"], default=None
    )
    p_pipe.add_argument(
        "--html-preview", action=argparse.BooleanOptionalAction, default=True
    )
    p_pipe.add_argument("--progress", action="store_true", help="Print stage progress to stderr.")
    p_pipe.add_argument("--log-format", choices=["text", "json"], default=None)
    p_pipe.add_argument("--log-level", default=None)
    p_pipe.add_argument("--json-errors", action="store_true")
    p_pipe.set_defaults(func=_cmd_run_pipeline)

    p_ap = sub.add_parser(
        "analyze-packages",
        help="General-purpose single or multi-package analysis without a seeds file.",
    )
    p_ap.add_argument("--package", action="append", required=True, help="Package name or name@version.")
    p_ap.add_argument("--ecosystem", choices=["npm"], default="npm")
    p_ap.add_argument("--out-dir", default="data/snapshots/custom")
    p_ap.add_argument("--snapshot-id", default=None)
    p_ap.add_argument("--no-dependents", action="store_true")
    p_ap.add_argument("--cache-mode", choices=["read_write", "read_only", "refresh"], default=None)
    p_ap.add_argument("--html-preview", action=argparse.BooleanOptionalAction, default=False)
    p_ap.set_defaults(func=_cmd_analyze_packages)

    p_diff = sub.add_parser("compare-snapshots", help="Compare two snapshots and report diffs.")
    p_diff.add_argument("--before", required=True)
    p_diff.add_argument("--after", required=True)
    p_diff.add_argument("--out", default=None)
    p_diff.set_defaults(func=_cmd_compare_snapshots)

    p_sched = sub.add_parser("schedule-collect", help="Scheduled/periodic collection runner.")
    p_sched.add_argument("--manifest", default=None)
    p_sched.add_argument("--seeds-file", default="seeds/default_seeds.json")
    p_sched.add_argument("--out-dir", default="data/snapshots/latest")
    p_sched.add_argument("--history-dir", default="data/snapshots/history")
    p_sched.add_argument("--incremental", action="store_true")
    p_sched.add_argument("--interval-seconds", type=float, default=3600.0)
    p_sched.add_argument("--backoff-base-seconds", type=float, default=5.0)
    p_sched.add_argument("--lock-file", default=None)
    p_sched.add_argument("--run-log", default=None)
    p_sched.add_argument("--max-runs", type=int, default=1)
    p_sched.set_defaults(func=_cmd_schedule_collect)

    p_eb = sub.add_parser("export-bundle", help="Export portable sanitized snapshot .tar.gz bundle.")
    p_eb.add_argument("--snapshot-dir", default="data/snapshots/latest")
    p_eb.add_argument("--out", required=True)
    p_eb.add_argument("--cache-dir", default=None)
    p_eb.set_defaults(func=_cmd_export_bundle)

    p_ib = sub.add_parser("import-bundle", help="Import and verify portable snapshot .tar.gz bundle.")
    p_ib.add_argument("--bundle", required=True)
    p_ib.add_argument("--out-dir", required=True)
    p_ib.add_argument("--cache-dir", default=None)
    p_ib.set_defaults(func=_cmd_import_bundle)

    p_dbu = sub.add_parser("db-upgrade", help="Run Alembic migrations for risk_* tables.")
    p_dbu.add_argument("--database-url", default=None)
    p_dbu.add_argument("--alembic-ini", default="alembic.ini")
    p_dbu.set_defaults(func=_cmd_db_upgrade)

    p_dbi = sub.add_parser("db-ingest", help="Persist an exported snapshot into PostgreSQL/SQLite.")
    p_dbi.add_argument("--snapshot-dir", default="data/snapshots/latest")
    p_dbi.add_argument("--cache-dir", default=None)
    p_dbi.add_argument("--database-url", default=None)
    p_dbi.add_argument("--create-schema", action="store_true")
    p_dbi.add_argument("--skip-if-exists", action="store_true")
    p_dbi.set_defaults(func=_cmd_db_ingest)

    p_dbe = sub.add_parser("db-export", help="Export snapshot JSONs from database storage.")
    p_dbe.add_argument("--snapshot-id", required=True)
    p_dbe.add_argument("--out-dir", required=True)
    p_dbe.add_argument("--database-url", default=None)
    p_dbe.set_defaults(func=_cmd_db_export)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
