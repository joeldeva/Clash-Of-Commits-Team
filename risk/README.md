# STRATUM Feature 3: Dependency Mapper & Graph Intelligence (`/risk`)

Commercial-grade dependency mapping, evidence caching, PostgreSQL persistence, and root-scoped graph intelligence for **STRATUM: Economic Intelligence for Critical Software Infrastructure** (`PS-BLK-03`).

## Capabilities

1. **4-Tier Dependency Resolution Hierarchy** (never silently substituting versions or treating declared semver ranges as resolved graphs):
   - **Tier 1 (`deps_dev_exact`):** Exact-version `api.deps.dev/v3` `:dependencies` graph.
   - **Tier 2 (`npm_lockfile_exact`):** Official `npm install --package-lock-only` v2/v3 lockfile resolution for the exact pinned version, preserving nested/hoisted dependency edges and caching the raw lockfile with SHA-256.
   - **Tier 3 (`deps_dev_older_indexed`):** Explicitly selected newest older indexed version on `deps.dev` (sorted by `publishedAt`), recording `requested_version` and `analyzed_version` separately with explicit warnings.
   - **Tier 4 (`unknown`):** Explicit `unknown` status when no reliable resolution exists.
2. **General-Purpose Dependency Engine (`stratum_risk.engine`):** Single-package, multi-package (`analyze-packages`), or ecosystem snapshot analysis (`run-pipeline`), forward direct/transitive discovery, reverse traversal, criticality rankings, blast radius, shortest-path inspection, and repository mapping (`DOCUMENTED` vs `INFERRED` vs `UNKNOWN`). Architecture reserves `EcosystemConnector` interfaces for `pypi`, `go`, and `cargo` while implementing `npm`.
3. **Production Data Pipeline:** Bounded concurrency (`STRATUM_MAX_CONCURRENCY`), `tenacity` bounded retries with `Retry-After` handling, cache TTL expiration for mutable endpoints, separated immutable SHA-256 raw bodies (`data/cache/blobs/*.body`) and provenance envelopes (`data/cache/envelopes/*.json`) with corrupt-entry quarantine (`corrupt/`), staged atomic snapshot publishing with pre-promotion checksum validation, immutable historical snapshots (`--history-dir`), incremental collection with original provenance preservation (`--incremental-from`), single-flight locked scheduler (`schedule-collect` with backoff and `scheduler_runs.jsonl`), structured JSON/text logging, and snapshot comparison (`compare-snapshots`).
4. **PostgreSQL + Alembic Persistence (`stratum_risk/db/`, `alembic/`):** SQLAlchemy 2.0 ORM and Alembic migrations (`0001_initial_risk`, `0002_align_orm_indexes`) isolated under `risk_*` tables and `alembic_version_risk` so shared team migrations never conflict, verified live against PostgreSQL 16.
5. **Validated Graph Intelligence (`stratum_risk/intelligence.py`):** Occurrence-aware reverse reachability preventing path collapse across distinct `node_modules` installations while preserving canonical package-version aggregation, $D_p = \sum 0.5^{\text{depth}-1}$ and $C_p = \log(1 + D_p)/\log(1 + D_{\max})$ with root-context isolation, minimum-depth deduplication, configurable `max_paths_per_identity`, explicit `exposure_only=true`, and strictly separate `deps.dev/v3alpha` global counts (`global_counts.json`).
6. **Portable Sanitized Bundles:** `export-bundle` and `import-bundle` package normalized outputs + raw evidence with SHA-256 verification and zero secrets.

## Setup

Tested on **Python 3.11.9** (compatible with Python 3.11+ / 3.12). Requires `node`/`npm` on `PATH` for Tier 2 official lockfile fallback (optional; degrades cleanly to Tier 3/4 when absent).

```powershell
cd risk
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

### Optional Local PostgreSQL Setup

```powershell
docker compose -f docker-compose.postgres.yml up -d
python -m stratum_risk db-upgrade
```

## Core CLI Commands

Run from `/risk`:

```powershell
# End-to-end live collection + analysis + immutable history archival (25 Ethereum/Web3 seeds)
python -m stratum_risk run-pipeline --seeds-file seeds/default_seeds.json --out-dir data/snapshots/latest --history-dir data/snapshots/history --progress

# Deterministic offline replay from pinned manifest + disk cache (no network)
python -m stratum_risk run-pipeline --manifest data/snapshots/latest/root_manifest.json --cache-mode read_only --out-dir data/snapshots/replay --snapshot-id snapshot-20261204T151000Z --computed-at 2026-12-04T15:10:00Z

# General-purpose arbitrary package analysis (single or multiple packages)
python -m stratum_risk analyze-packages --package ethers@6.17.0 --package @noble/hashes@2.4.0 --out-dir data/snapshots/custom

# On-demand refresh & incremental update
python -m stratum_risk run-pipeline --seeds-file seeds/default_seeds.json --refresh --out-dir data/snapshots/latest
python -m stratum_risk run-pipeline --seeds-file seeds/default_seeds.json --incremental-from data/snapshots/latest --out-dir data/snapshots/next --history-dir data/snapshots/history

# Scheduled collection entry point (single run or periodic loop with single-flight lock & backoff)
python -m stratum_risk schedule-collect --seeds-file seeds/default_seeds.json --out-dir data/snapshots/latest --history-dir data/snapshots/history --incremental --max-runs 1

# Snapshot comparison, DB persistence, portable bundles, cache migration & integrity verification
python -m stratum_risk compare-snapshots --before data/snapshots/snap_a --after data/snapshots/snap_b
python -m stratum_risk db-ingest --snapshot-dir data/snapshots/latest --skip-if-exists
python -m stratum_risk db-export --snapshot-id snapshot-20261204T151000Z --out-dir data/snapshots/from_db
python -m stratum_risk export-bundle --snapshot-dir data/snapshots/latest --out data/bundles/snapshot-20261204T151000Z.tar.gz
python -m stratum_risk import-bundle --bundle data/bundles/snapshot-20261204T151000Z.tar.gz --out-dir data/snapshots/imported
python -m stratum_risk migrate-cache
python -m stratum_risk verify-cache --snapshot-dir data/snapshots/latest
```

## Exported Artifacts & Integration

See [HANDOFF.md](HANDOFF.md) for complete schemas, Member 1–4 importable Python APIs, FastAPI request/response examples, warning group classification, and verified 25-seed dataset results.

## Running Offline Tests

```powershell
pytest
```
