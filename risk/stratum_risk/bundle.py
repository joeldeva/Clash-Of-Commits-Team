"""Portable, sanitized snapshot bundle exporter and importer with SHA-256 verification."""

from __future__ import annotations

import json
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field

from stratum_risk.cache import RawResponseCache, sha256_bytes, sha256_text
from stratum_risk.models import RawCacheRecord, SnapshotManifest


_ARCHIVE_HASH_FILENAME_RE = re.compile(r"[0-9a-f]{64}\.json")


class BundleEntry(BaseModel):
    """Manifest entry for a single file inside a portable snapshot bundle."""

    archive_path: str
    sha256: str
    bytes: int


class PortableBundleManifest(BaseModel):
    """Integrity manifest for a portable, sanitized STRATUM snapshot bundle."""

    schema_version: str = "1.0.0"
    snapshot_id: str
    created_at: datetime
    sanitized: bool = True
    sanitization_note: str = (
        "Bundle contains only public registry/deps.dev/lockfile responses and normalized "
        "artifacts. No API keys, .env files, or personal credentials are included."
    )
    snapshot_files: list[BundleEntry] = Field(default_factory=list)
    raw_evidence_files: list[BundleEntry] = Field(default_factory=list)


def export_portable_bundle(
    snapshot_dir: Path,
    bundle_path: Path,
    *,
    cache_dir: Path | None = None,
) -> PortableBundleManifest:
    """Package a snapshot and its raw evidence blobs into a sanitized .tar.gz bundle."""
    manifest = SnapshotManifest.model_validate_json(
        (snapshot_dir / "snapshot_manifest.json").read_text(encoding="utf-8")
    )
    resolved_cache_dir = cache_dir or (snapshot_dir.parent.parent / "cache" / "raw")
    cache = RawResponseCache(cache_dir=resolved_cache_dir, mode="read_only")

    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    snap_entries: list[BundleEntry] = []
    raw_entries: list[BundleEntry] = []

    snapshot_filenames = [
        "root_manifest.json",
        "nodes.json",
        "edges.json",
        "global_counts.json",
        "scoped_graph.json",
        "snapshot_manifest.json",
        "dependency_intelligence.json",
        "metric_records.json",
        "criticality.json",
        "blast_radius.json",
        "package_repository_mapping.json",
        "cytoscape_elements.json",
        "integration_manifest.json",
        "preview.html",
    ]

    with tarfile.open(bundle_path, mode="w:gz") as tar:
        for fname in snapshot_filenames:
            fpath = snapshot_dir / fname
            if not fpath.is_file():
                continue
            data = fpath.read_bytes()
            arc_name = f"snapshot/{fname}"
            info = tarfile.TarInfo(name=arc_name)
            info.size = len(data)
            info.mtime = 0
            tar.addfile(info, fileobj=_bytes_io(data))
            snap_entries.append(
                BundleEntry(archive_path=arc_name, sha256=sha256_bytes(data), bytes=len(data))
            )

        # Include sanitized raw cache records referenced in snapshot_manifest.evidence_index
        seen_urls: set[str] = set()
        for ev in sorted(manifest.evidence_index, key=lambda e: (e.source_url, e.sha256)):
            if ev.source_url in seen_urls:
                continue
            seen_urls.add(ev.source_url)
            url_hash = sha256_text(ev.source_url)
            rec = cache.read_record(
                source_url=ev.source_url,
                sha256=ev.sha256,
                envelope_id=ev.envelope_id,
            )
            if rec is None or rec.source_url != ev.source_url or rec.sha256 != ev.sha256:
                raise FileNotFoundError(
                    f"Exact raw evidence unavailable for {ev.source_url} at SHA-256 {ev.sha256}"
                )

            # Sanitize explicitly: retain only standard RawCacheRecord public response fields
            sanitized_rec = RawCacheRecord(
                source_url=rec.source_url,
                fetched_at=rec.fetched_at,
                status_code=rec.status_code,
                sha256=rec.sha256,
                content_type=rec.content_type,
                raw_body=rec.raw_body,
                blob_ref=rec.blob_ref,
                envelope_id=rec.envelope_id,
            )
            raw_bytes = sanitized_rec.model_dump_json(indent=2).encode("utf-8")
            arc_name = f"raw_evidence/{url_hash}.json"
            info = tarfile.TarInfo(name=arc_name)
            info.size = len(raw_bytes)
            info.mtime = 0
            tar.addfile(info, fileobj=_bytes_io(raw_bytes))
            raw_entries.append(
                BundleEntry(
                    archive_path=arc_name,
                    sha256=sha256_bytes(raw_bytes),
                    bytes=len(raw_bytes),
                )
            )

        bundle_manifest = PortableBundleManifest(
            snapshot_id=manifest.snapshot_id,
            created_at=datetime.now(timezone.utc),
            snapshot_files=snap_entries,
            raw_evidence_files=raw_entries,
        )
        bm_bytes = (
            json.dumps(
                bundle_manifest.model_dump(mode="json"),
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        info = tarfile.TarInfo(name="bundle_manifest.json")
        info.size = len(bm_bytes)
        info.mtime = 0
        tar.addfile(info, fileobj=_bytes_io(bm_bytes))

    return bundle_manifest


def import_portable_bundle(
    bundle_path: Path,
    target_snapshot_dir: Path,
    *,
    target_cache_dir: Path | None = None,
) -> PortableBundleManifest:
    """Import a portable snapshot bundle, verify all SHA-256 checksums, and hydrate local cache."""
    if not bundle_path.is_file():
        raise FileNotFoundError(f"Bundle not found: {bundle_path}")

    resolved_cache_dir = target_cache_dir or (target_snapshot_dir.parent.parent / "cache" / "raw")
    blobs_dir = resolved_cache_dir.parent / "blobs"

    with tarfile.open(bundle_path, mode="r:gz") as tar:
        file_members = [member for member in tar.getmembers() if member.isfile()]
        member_names = [member.name for member in file_members]
        if len(member_names) != len(set(member_names)):
            raise ValueError("Invalid bundle: duplicate archive member names")
        members = {member.name: member for member in file_members}
        if "bundle_manifest.json" not in members:
            raise ValueError("Invalid bundle: missing bundle_manifest.json")
        bm_bytes = tar.extractfile(members["bundle_manifest.json"]).read()  # type: ignore[union-attr]
        bundle_manifest = PortableBundleManifest.model_validate_json(bm_bytes.decode("utf-8"))

        snapshot_payloads: list[tuple[str, bytes]] = []
        for entry in bundle_manifest.snapshot_files:
            rel_name = _validated_archive_filename(entry.archive_path, "snapshot")
            if entry.archive_path not in members:
                raise ValueError(f"Missing snapshot file in bundle: {entry.archive_path}")
            data = tar.extractfile(members[entry.archive_path]).read()  # type: ignore[union-attr]
            if len(data) != entry.bytes:
                raise ValueError(f"Byte count mismatch for {entry.archive_path}")
            if sha256_bytes(data) != entry.sha256:
                raise ValueError(f"Checksum mismatch for {entry.archive_path}")
            snapshot_payloads.append((rel_name, data))

        raw_payloads: list[tuple[str, bytes, RawCacheRecord]] = []
        for entry in bundle_manifest.raw_evidence_files:
            rel_name = _validated_archive_filename(entry.archive_path, "raw_evidence")
            if _ARCHIVE_HASH_FILENAME_RE.fullmatch(rel_name) is None:
                raise ValueError(f"Invalid raw evidence archive path: {entry.archive_path}")
            if entry.archive_path not in members:
                raise ValueError(f"Missing raw evidence file in bundle: {entry.archive_path}")
            data = tar.extractfile(members[entry.archive_path]).read()  # type: ignore[union-attr]
            if len(data) != entry.bytes:
                raise ValueError(f"Byte count mismatch for {entry.archive_path}")
            if sha256_bytes(data) != entry.sha256:
                raise ValueError(f"Checksum mismatch for {entry.archive_path}")
            rec = RawCacheRecord.model_validate_json(data.decode("utf-8"))
            if sha256_text(rec.raw_body) != rec.sha256:
                raise ValueError(f"Raw body SHA-256 mismatch for {rec.source_url}")
            if rel_name != f"{sha256_text(rec.source_url)}.json":
                raise ValueError(f"Raw evidence URL/path mismatch for {entry.archive_path}")
            raw_payloads.append((rel_name, data, rec))

        # Do not modify the destination until every manifest entry has passed validation.
        target_snapshot_dir.mkdir(parents=True, exist_ok=True)
        for rel_name, data in snapshot_payloads:
            (target_snapshot_dir / rel_name).write_bytes(data)
        restore_cache = RawResponseCache(
            cache_dir=resolved_cache_dir,
            mode="read_write",
            blobs_dir=blobs_dir,
        )
        for _rel_name, _data, rec in raw_payloads:
            restore_cache.put(
                source_url=rec.source_url,
                status_code=rec.status_code,
                raw_body=rec.raw_body,
                content_type=rec.content_type,
                fetched_at=rec.fetched_at,
            )

    return bundle_manifest


def _validated_archive_filename(archive_path: str, expected_directory: str) -> str:
    """Return a flat filename only when an archive path is in its declared directory."""
    prefix = f"{expected_directory}/"
    if not archive_path.startswith(prefix):
        raise ValueError(f"Invalid {expected_directory} archive path: {archive_path}")
    relative = archive_path[len(prefix) :]
    if not relative or relative in {".", ".."} or "/" in relative or "\\" in relative:
        raise ValueError(f"Invalid {expected_directory} archive path: {archive_path}")
    return relative


def _bytes_io(data: bytes):
    import io

    return io.BytesIO(data)
