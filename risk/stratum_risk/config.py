"""Runtime configuration for STRATUM Dependency Mapper."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


def _load_dotenv(dotenv_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a .env file without overriding existing env vars."""
    if not dotenv_path.is_file():
        return
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_optional_float(name: str, default: float | None) -> float | None:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "" or raw.strip().lower() in {"none", "null"}:
        return default
    return float(raw)


class Settings(BaseModel):
    """Typed configuration for HTTP clients, caching, concurrency, DB, and exports."""

    data_dir: Path = Field(default=Path("data"))
    cache_dir: Path = Field(default=Path("data/cache/raw"))
    blobs_dir: Path = Field(default=Path("data/cache/blobs"))
    output_dir: Path = Field(default=Path("data/snapshots"))

    http_timeout_seconds: float = Field(default=20.0, gt=0)
    http_connect_timeout_seconds: float = Field(default=10.0, gt=0)
    max_retries: int = Field(default=4, ge=1, le=10)
    retry_min_wait_seconds: float = Field(default=1.0, ge=0.0)
    retry_max_wait_seconds: float = Field(default=20.0, ge=0.0)
    max_retry_after_seconds: float = Field(default=60.0, ge=1.0)
    max_concurrency: int = Field(default=4, ge=1, le=16)

    cache_ttl_seconds: float | None = Field(default=86400.0, ge=0.0)
    immutable_cache_ttl_seconds: float | None = Field(default=None, ge=0.0)

    deps_dev_base_url: str = Field(default="https://api.deps.dev")
    npm_registry_base_url: str = Field(default="https://registry.npmjs.org")

    enable_v3alpha_dependents: bool = Field(default=True)
    fetch_transitive_metadata: bool = Field(default=True)
    enable_npm_lockfile_fallback: bool = Field(default=True)
    enable_older_indexed_fallback: bool = Field(default=True)
    npm_lockfile_timeout_seconds: float = Field(default=60.0, gt=0)

    cache_mode: Literal["read_write", "read_only", "refresh"] = Field(default="read_write")
    user_agent: str = Field(
        default="STRATUM-DependencyMapper/0.2.0 (+https://github.com/stratum-ps03)"
    )

    database_url: str = Field(
        default="postgresql+psycopg://stratum:stratum@localhost:5432/stratum_risk"
    )
    allowed_snapshot_root: Path | None = Field(default=None)
    max_paths_per_pair: int | None = Field(default=None, ge=1)
    log_level: str = Field(default="INFO")
    log_format: Literal["text", "json"] = Field(default="text")

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> Settings:
        """Build settings from environment variables and an optional .env file."""
        root = base_dir or Path.cwd()
        _load_dotenv(root / ".env")

        def resolve_path(env_key: str, default_rel: str) -> Path:
            raw = os.environ.get(env_key, default_rel)
            p = Path(raw)
            return p if p.is_absolute() else (root / p)

        cache_mode = os.environ.get("STRATUM_CACHE_MODE", "read_write").strip()
        if cache_mode not in {"read_write", "read_only", "refresh"}:
            raise ValueError(f"Invalid STRATUM_CACHE_MODE: {cache_mode!r}")

        log_format = os.environ.get("STRATUM_LOG_FORMAT", "text").strip().lower()
        if log_format not in {"text", "json"}:
            log_format = "text"

        allowed_raw = os.environ.get("STRATUM_ALLOWED_SNAPSHOT_ROOT", "").strip()
        allowed_root = None
        if allowed_raw:
            ap = Path(allowed_raw)
            allowed_root = ap if ap.is_absolute() else (root / ap)

        max_paths_raw = os.environ.get("STRATUM_MAX_PATHS_PER_PAIR", "").strip()
        max_paths = int(max_paths_raw) if max_paths_raw else None

        return cls(
            data_dir=resolve_path("STRATUM_DATA_DIR", "data"),
            cache_dir=resolve_path("STRATUM_CACHE_DIR", "data/cache/raw"),
            blobs_dir=resolve_path("STRATUM_BLOBS_DIR", "data/cache/blobs"),
            output_dir=resolve_path("STRATUM_OUTPUT_DIR", "data/snapshots"),
            http_timeout_seconds=float(os.environ.get("STRATUM_HTTP_TIMEOUT_SECONDS", "20.0")),
            http_connect_timeout_seconds=float(
                os.environ.get("STRATUM_HTTP_CONNECT_TIMEOUT_SECONDS", "10.0")
            ),
            max_retries=int(os.environ.get("STRATUM_MAX_RETRIES", "4")),
            retry_min_wait_seconds=float(
                os.environ.get("STRATUM_RETRY_MIN_WAIT_SECONDS", "1.0")
            ),
            retry_max_wait_seconds=float(
                os.environ.get("STRATUM_RETRY_MAX_WAIT_SECONDS", "20.0")
            ),
            max_retry_after_seconds=float(
                os.environ.get("STRATUM_MAX_RETRY_AFTER_SECONDS", "60.0")
            ),
            max_concurrency=int(os.environ.get("STRATUM_MAX_CONCURRENCY", "4")),
            cache_ttl_seconds=_env_optional_float("STRATUM_CACHE_TTL_SECONDS", 86400.0),
            immutable_cache_ttl_seconds=_env_optional_float(
                "STRATUM_IMMUTABLE_CACHE_TTL_SECONDS", None
            ),
            deps_dev_base_url=os.environ.get(
                "STRATUM_DEPS_DEV_BASE_URL", "https://api.deps.dev"
            ).rstrip("/"),
            npm_registry_base_url=os.environ.get(
                "STRATUM_NPM_REGISTRY_BASE_URL", "https://registry.npmjs.org"
            ).rstrip("/"),
            enable_v3alpha_dependents=_env_bool("STRATUM_ENABLE_V3ALPHA_DEPENDENTS", True),
            fetch_transitive_metadata=_env_bool("STRATUM_FETCH_TRANSITIVE_METADATA", True),
            enable_npm_lockfile_fallback=_env_bool(
                "STRATUM_ENABLE_NPM_LOCKFILE_FALLBACK", True
            ),
            enable_older_indexed_fallback=_env_bool(
                "STRATUM_ENABLE_OLDER_INDEXED_FALLBACK", True
            ),
            npm_lockfile_timeout_seconds=float(
                os.environ.get("STRATUM_NPM_LOCKFILE_TIMEOUT_SECONDS", "60.0")
            ),
            cache_mode=cache_mode,  # type: ignore[arg-type]
            user_agent=os.environ.get(
                "STRATUM_USER_AGENT",
                "STRATUM-DependencyMapper/0.2.0 (+https://github.com/stratum-ps03)",
            ),
            database_url=os.environ.get(
                "STRATUM_DATABASE_URL",
                "postgresql+psycopg://stratum:stratum@localhost:5432/stratum_risk",
            ),
            allowed_snapshot_root=allowed_root,
            max_paths_per_pair=max_paths,
            log_level=os.environ.get("STRATUM_LOG_LEVEL", "INFO"),
            log_format=log_format,  # type: ignore[arg-type]
        )
