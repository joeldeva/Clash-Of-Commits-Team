"""Thread-safe raw HTTP response disk cache with separated bodies, provenance envelopes, and quarantine."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Literal

from pydantic import BaseModel, Field, ValidationError

from stratum_risk.models import EvidenceRef, RawCacheRecord

logger = logging.getLogger("stratum_risk.cache")

_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Compute SHA-256 hex digest of UTF-8 text."""
    return sha256_bytes(text.encode("utf-8"))


class ProvenanceEnvelope(BaseModel):
    """Immutable fetch/provenance metadata decoupled from content-addressed body storage."""

    envelope_id: str
    source_url: str
    fetched_at: datetime
    status_code: int
    sha256: str
    content_type: str | None = None
    body_ref: str
    envelope_ref: str


class _UrlShaEnvelopeIndex(BaseModel):
    """Index of provenance envelope IDs observed for a given (source_url, sha256)."""

    source_url: str
    sha256: str
    latest_envelope_id: str
    envelope_ids: list[str] = Field(default_factory=list)


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_envelope_id(
    source_url: str,
    fetched_at: datetime,
    status_code: int,
    sha256: str,
) -> str:
    """Compute deterministic provenance envelope ID for a specific observation."""
    ts = _normalize_utc(fetched_at).isoformat()
    payload = f"{source_url}|{ts}|{status_code}|{sha256}"
    return sha256_text(payload)


def _atomic_write_text(target: Path, text: str) -> None:
    """Atomically write UTF-8 text via temp file in target directory + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


@contextmanager
def _advisory_file_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process advisory file lock around mutating multi-file cache operations."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            if fh.tell() == 0 and lock_path.stat().st_size == 0:
                fh.write(b"\0")
                fh.flush()
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


class RawResponseCache:
    """Stores raw API responses with immutable bodies, provenance envelopes, TTL, and corrupt quarantine."""

    def __init__(
        self,
        cache_dir: Path,
        mode: Literal["read_write", "read_only", "refresh"] = "read_write",
        *,
        blobs_dir: Path | None = None,
        envelopes_dir: Path | None = None,
        quarantine_dir: Path | None = None,
        default_ttl_seconds: float | None = None,
    ) -> None:
        self.cache_dir = cache_dir
        self.blobs_dir = blobs_dir or (cache_dir.parent / "blobs")
        self.envelopes_dir = envelopes_dir or (cache_dir.parent / "envelopes")
        self.quarantine_dir = quarantine_dir or (cache_dir.parent / "corrupt")
        self.mode = mode
        self.default_ttl_seconds = default_ttl_seconds
        self.hits = 0
        self.misses = 0
        self.expired_count = 0
        self.quarantined_files: list[str] = []
        self._lock = threading.Lock()
        self._lock_file = self.cache_dir.parent / ".cache.lock"
        if self.mode != "read_only":
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self.blobs_dir.mkdir(parents=True, exist_ok=True)
            self.envelopes_dir.mkdir(parents=True, exist_ok=True)
            (self.envelopes_dir / "idx").mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _validate_sha256(digest: str) -> str:
        if _SHA256_HEX_RE.fullmatch(digest) is None:
            raise ValueError("SHA-256 digest must be exactly 64 lowercase hexadecimal characters")
        return digest

    def record_miss(self) -> None:
        """Record a cache miss in a thread-safe manner."""
        with self._lock:
            self.misses += 1

    def path_for_url(self, source_url: str) -> Path:
        """Return deterministic cache file path for a source URL."""
        key = sha256_text(source_url)
        return self.cache_dir / f"{key}.json"

    def blob_path_for_sha256(self, digest: str) -> Path:
        """Return legacy combined blob JSON path for a response SHA-256."""
        self._validate_sha256(digest)
        return self.blobs_dir / f"{digest}.json"

    def body_path_for_sha256(self, digest: str) -> Path:
        """Return content-addressed immutable raw body path (URL-independent)."""
        self._validate_sha256(digest)
        return self.blobs_dir / f"{digest}.body"

    def envelope_path_for_id(self, envelope_id: str) -> Path:
        """Return provenance envelope JSON path for an exact observation ID."""
        self._validate_sha256(envelope_id)
        return self.envelopes_dir / f"{envelope_id}.json"

    def url_sha_index_path(self, source_url: str, digest: str) -> Path:
        """Return lookup index path for (source_url, sha256) provenance envelopes."""
        self._validate_sha256(digest)
        pair_key = sha256_text(f"{source_url}|{digest}")
        return self.envelopes_dir / "idx" / f"{pair_key}.json"

    def _quarantine(self, path: Path, reason: str) -> None:
        if self.mode == "read_only" or not path.exists():
            return
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        dest = self.quarantine_dir / f"{path.name}.{stamp}.corrupt"
        try:
            os.replace(path, dest)
            self.quarantined_files.append(str(dest))
            logger.warning("Quarantined corrupt cache file %s -> %s (%s)", path, dest, reason)
        except OSError as exc:
            logger.warning("Failed to quarantine corrupt cache file %s: %s", path, exc)

    def _with_envelope_id(self, record: RawCacheRecord) -> RawCacheRecord:
        if record.envelope_id is not None:
            return record
        env_id = compute_envelope_id(
            record.source_url, record.fetched_at, record.status_code, record.sha256
        )
        return record.model_copy(update={"envelope_id": env_id})

    def get(
        self,
        source_url: str,
        *,
        ttl_seconds: float | None = None,
        now: datetime | None = None,
    ) -> RawCacheRecord | None:
        """Read a cached response if allowed by cache mode, TTL, and SHA-256 integrity."""
        if self.mode == "refresh":
            return None
        path = self.path_for_url(source_url)
        with self._lock:
            if not path.is_file():
                return None
            try:
                record = RawCacheRecord.model_validate_json(path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, ValidationError, UnicodeDecodeError) as exc:
                if self.mode == "read_only":
                    raise ValueError(f"Corrupt cache entry at {path}: {exc}") from exc
                self._quarantine(path, str(exc))
                return None

            expected_hash = sha256_text(record.raw_body)
            if record.sha256 != expected_hash:
                if self.mode == "read_only":
                    raise ValueError(
                        f"Cache integrity check failed for {source_url}: "
                        f"stored={record.sha256}, computed={expected_hash}"
                    )
                self._quarantine(path, f"sha256 mismatch stored={record.sha256} computed={expected_hash}")
                return None
            if record.source_url != source_url:
                return None

            effective_ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
            if self.mode != "read_only" and effective_ttl is not None:
                ref_now = _normalize_utc(now or datetime.now(timezone.utc))
                fetched_at = _normalize_utc(record.fetched_at)
                age_seconds = (ref_now - fetched_at).total_seconds()
                if age_seconds > effective_ttl:
                    self.expired_count += 1
                    return None

            self.hits += 1
            return self._with_envelope_id(record)

    def put(
        self,
        source_url: str,
        status_code: int,
        raw_body: str,
        content_type: str | None = None,
        fetched_at: datetime | None = None,
    ) -> RawCacheRecord:
        """Persist response atomically as separated raw body, provenance envelope, and URL cache entry."""
        ts = _normalize_utc(fetched_at or datetime.now(timezone.utc))
        digest = sha256_text(raw_body)
        envelope_id = compute_envelope_id(source_url, ts, status_code, digest)
        body_rel_ref = f"blobs/{digest}.body"
        record = RawCacheRecord(
            source_url=source_url,
            fetched_at=ts,
            status_code=status_code,
            sha256=digest,
            content_type=content_type,
            raw_body=raw_body,
            blob_ref=body_rel_ref,
            envelope_id=envelope_id,
        )
        envelope = ProvenanceEnvelope(
            envelope_id=envelope_id,
            source_url=source_url,
            fetched_at=ts,
            status_code=status_code,
            sha256=digest,
            content_type=content_type,
            body_ref=body_rel_ref,
            envelope_ref=f"envelopes/{envelope_id}.json",
        )
        if self.mode != "read_only":
            with self._lock:
                with _advisory_file_lock(self._lock_file):
                    self.cache_dir.mkdir(parents=True, exist_ok=True)
                    self.blobs_dir.mkdir(parents=True, exist_ok=True)
                    self.envelopes_dir.mkdir(parents=True, exist_ok=True)
                    (self.envelopes_dir / "idx").mkdir(parents=True, exist_ok=True)

                    body_path = self.body_path_for_sha256(digest)
                    if not body_path.exists():
                        _atomic_write_text(body_path, raw_body)

                    env_path = self.envelope_path_for_id(envelope_id)
                    if not env_path.exists():
                        _atomic_write_text(env_path, envelope.model_dump_json(indent=2))

                    idx_path = self.url_sha_index_path(source_url, digest)
                    existing_ids: list[str] = []
                    if idx_path.is_file():
                        try:
                            idx_obj = _UrlShaEnvelopeIndex.model_validate_json(
                                idx_path.read_text(encoding="utf-8")
                            )
                            existing_ids = list(idx_obj.envelope_ids)
                        except (json.JSONDecodeError, ValidationError):
                            existing_ids = []
                    if envelope_id not in existing_ids:
                        existing_ids.append(envelope_id)
                    idx_payload = _UrlShaEnvelopeIndex(
                        source_url=source_url,
                        sha256=digest,
                        latest_envelope_id=envelope_id,
                        envelope_ids=existing_ids,
                    )
                    _atomic_write_text(idx_path, idx_payload.model_dump_json(indent=2))

                    url_path = self.path_for_url(source_url)
                    _atomic_write_text(url_path, record.model_dump_json(indent=2))
        return record

    def _reconstruct_from_envelope(self, env: ProvenanceEnvelope) -> RawCacheRecord | None:
        body_path = self.body_path_for_sha256(env.sha256)
        raw_body: str | None = None
        if body_path.is_file():
            raw_body = body_path.read_text(encoding="utf-8")
        else:
            legacy_blob = self.blob_path_for_sha256(env.sha256)
            if legacy_blob.is_file():
                try:
                    legacy_rec = RawCacheRecord.model_validate_json(
                        legacy_blob.read_text(encoding="utf-8")
                    )
                    raw_body = legacy_rec.raw_body
                except (json.JSONDecodeError, ValidationError):
                    raw_body = None
        if raw_body is None:
            return None
        if sha256_text(raw_body) != env.sha256:
            return None
        return RawCacheRecord(
            source_url=env.source_url,
            fetched_at=env.fetched_at,
            status_code=env.status_code,
            sha256=env.sha256,
            content_type=env.content_type,
            raw_body=raw_body,
            blob_ref=env.body_ref,
            envelope_id=env.envelope_id,
        )

    def read_envelope(self, envelope_id: str) -> RawCacheRecord | None:
        """Read a specific immutable provenance observation by envelope_id."""
        env_path = self.envelope_path_for_id(envelope_id)
        if not env_path.is_file():
            return None
        try:
            env = ProvenanceEnvelope.model_validate_json(env_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, ValidationError, UnicodeDecodeError) as exc:
            if self.mode == "read_only":
                raise ValueError(f"Corrupt provenance envelope {env_path}: {exc}") from exc
            self._quarantine(env_path, str(exc))
            return None
        return self._reconstruct_from_envelope(env)

    def read_record(
        self,
        *,
        source_url: str | None = None,
        sha256: str | None = None,
        envelope_id: str | None = None,
    ) -> RawCacheRecord | None:
        """Resolve exact raw record without single-URL blob collisions.

        Priority:
        1. Exact envelope_id (if provided)
        2. Separated (source_url, sha256) index + body blob
        3. URL cache record matching exact (source_url, sha256)
        4. Legacy blobs/{sha256}.json ONLY when source_url matches (if source_url provided)
        """
        if envelope_id:
            rec = self.read_envelope(envelope_id)
            if rec is not None:
                if (source_url is None or rec.source_url == source_url) and (
                    sha256 is None or rec.sha256 == sha256
                ):
                    return rec

        if source_url and sha256:
            self._validate_sha256(sha256)
            idx_path = self.url_sha_index_path(source_url, sha256)
            if idx_path.is_file():
                try:
                    idx_obj = _UrlShaEnvelopeIndex.model_validate_json(
                        idx_path.read_text(encoding="utf-8")
                    )
                    rec = self.read_envelope(idx_obj.latest_envelope_id)
                    if rec is not None and rec.source_url == source_url and rec.sha256 == sha256:
                        return rec
                except (json.JSONDecodeError, ValidationError):
                    pass

            url_path = self.path_for_url(source_url)
            if url_path.is_file():
                try:
                    rec = RawCacheRecord.model_validate_json(url_path.read_text(encoding="utf-8"))
                    if (
                        rec.source_url == source_url
                        and rec.sha256 == sha256
                        and sha256_text(rec.raw_body) == sha256
                    ):
                        return self._with_envelope_id(rec)
                except (json.JSONDecodeError, ValidationError, UnicodeDecodeError):
                    pass

            legacy_blob = self.blob_path_for_sha256(sha256)
            if legacy_blob.is_file():
                try:
                    rec = RawCacheRecord.model_validate_json(legacy_blob.read_text(encoding="utf-8"))
                    if (
                        rec.source_url == source_url
                        and rec.sha256 == sha256
                        and sha256_text(rec.raw_body) == sha256
                    ):
                        return self._with_envelope_id(rec)
                except (json.JSONDecodeError, ValidationError, UnicodeDecodeError):
                    pass

            # Legacy collision fallback: legacy URL cache may have been refreshed, while another URL
            # shares the same body bytes under blobs/{sha256}.body or blobs/{sha256}.json — only
            # return if the raw body hashes cleanly AND came from an exact matching envelope/record.
            return None

        if sha256:
            return self.read_blob(sha256)
        return None

    def read_blob(self, digest: str) -> RawCacheRecord | None:
        """Read an immutable historical response blob by SHA-256 (supports separated & legacy layout)."""
        self._validate_sha256(digest)
        blob_path = self.blob_path_for_sha256(digest)
        if blob_path.is_file():
            try:
                rec = RawCacheRecord.model_validate_json(blob_path.read_text(encoding="utf-8"))
                return self._with_envelope_id(rec)
            except (json.JSONDecodeError, ValidationError, UnicodeDecodeError) as exc:
                if self.mode == "read_only":
                    raise ValueError(f"Corrupt blob entry {blob_path}: {exc}") from exc
                self._quarantine(blob_path, str(exc))

        body_path = self.body_path_for_sha256(digest)
        if body_path.is_file() and self.envelopes_dir.is_dir():
            for env_file in sorted(self.envelopes_dir.glob("*.json")):
                try:
                    env = ProvenanceEnvelope.model_validate_json(
                        env_file.read_text(encoding="utf-8")
                    )
                except (json.JSONDecodeError, ValidationError, UnicodeDecodeError):
                    continue
                if env.sha256 == digest:
                    rec = self._reconstruct_from_envelope(env)
                    if rec is not None:
                        return rec
        return None

    def migrate_legacy_cache(self) -> dict[str, Any]:
        """Populate separated body blobs & provenance envelopes from legacy cache/raw and blobs/*.json.

        Legacy files are preserved untouched unless corrupt JSON is detected (quarantined).
        """
        migrated_records = 0
        quarantined = 0
        seen_urls_by_sha: dict[str, set[str]] = {}
        files_to_scan: list[Path] = []
        if self.cache_dir.is_dir():
            files_to_scan.extend(sorted(self.cache_dir.glob("*.json")))
        if self.blobs_dir.is_dir():
            files_to_scan.extend(sorted(self.blobs_dir.glob("*.json")))

        with self._lock:
            with _advisory_file_lock(self._lock_file):
                self.envelopes_dir.mkdir(parents=True, exist_ok=True)
                (self.envelopes_dir / "idx").mkdir(parents=True, exist_ok=True)
                self.blobs_dir.mkdir(parents=True, exist_ok=True)

                for path in files_to_scan:
                    try:
                        rec = RawCacheRecord.model_validate_json(path.read_text(encoding="utf-8"))
                    except (json.JSONDecodeError, ValidationError, UnicodeDecodeError) as exc:
                        self._quarantine(path, str(exc))
                        quarantined += 1
                        continue
                    if sha256_text(rec.raw_body) != rec.sha256:
                        self._quarantine(path, "sha256 mismatch during migration")
                        quarantined += 1
                        continue

                    seen_urls_by_sha.setdefault(rec.sha256, set()).add(rec.source_url)
                    ts = _normalize_utc(rec.fetched_at)
                    env_id = rec.envelope_id or compute_envelope_id(
                        rec.source_url, ts, rec.status_code, rec.sha256
                    )
                    body_path = self.body_path_for_sha256(rec.sha256)
                    if not body_path.exists():
                        _atomic_write_text(body_path, rec.raw_body)

                    env_path = self.envelope_path_for_id(env_id)
                    if not env_path.exists():
                        env = ProvenanceEnvelope(
                            envelope_id=env_id,
                            source_url=rec.source_url,
                            fetched_at=ts,
                            status_code=rec.status_code,
                            sha256=rec.sha256,
                            content_type=rec.content_type,
                            body_ref=f"blobs/{rec.sha256}.body",
                            envelope_ref=f"envelopes/{env_id}.json",
                        )
                        _atomic_write_text(env_path, env.model_dump_json(indent=2))

                    idx_path = self.url_sha_index_path(rec.source_url, rec.sha256)
                    existing_ids: list[str] = []
                    if idx_path.is_file():
                        try:
                            idx_obj = _UrlShaEnvelopeIndex.model_validate_json(
                                idx_path.read_text(encoding="utf-8")
                            )
                            existing_ids = list(idx_obj.envelope_ids)
                        except (json.JSONDecodeError, ValidationError):
                            existing_ids = []
                    if env_id not in existing_ids:
                        existing_ids.append(env_id)
                    idx_payload = _UrlShaEnvelopeIndex(
                        source_url=rec.source_url,
                        sha256=rec.sha256,
                        latest_envelope_id=env_id,
                        envelope_ids=existing_ids,
                    )
                    _atomic_write_text(idx_path, idx_payload.model_dump_json(indent=2))
                    migrated_records += 1

        collisions = {sha: sorted(urls) for sha, urls in seen_urls_by_sha.items() if len(urls) > 1}
        return {
            "scanned_files": len(files_to_scan),
            "migrated_records": migrated_records,
            "quarantined_corrupt": quarantined,
            "shared_body_sha_count": len(collisions),
            "shared_body_urls_count": sum(len(v) for v in collisions.values()),
        }

    @staticmethod
    def to_evidence_ref(record: RawCacheRecord, *, from_cache: bool) -> EvidenceRef:
        """Convert a cache record to a lightweight EvidenceRef with separated envelope ID."""
        env_id = record.envelope_id or compute_envelope_id(
            record.source_url, record.fetched_at, record.status_code, record.sha256
        )
        return EvidenceRef(
            source_url=record.source_url,
            fetched_at=record.fetched_at,
            sha256=record.sha256,
            status_code=record.status_code,
            from_cache=from_cache,
            raw_response_ref=record.blob_ref or f"blobs/{record.sha256}.body",
            envelope_id=env_id,
        )
