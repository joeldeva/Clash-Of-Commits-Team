# STRATUM Feature 3 — Production Remediation Report

**Module:** `/risk` (`stratum_risk`)  
**Target Spec:** `STRATUM_PS03_Project_Plan.md` (Section 14 & Engine 3)  
**Baseline Audited Commit/State:** `AUDIT_REPORT.md` (snapshot `snapshot-20261204T134025Z`)  
**Remediated Validated Snapshot:** `snapshot-20261204T151000Z` (lineage: `supersedes_snapshot_id="snapshot-20261204T134025Z"`)

---

## 1. Executive Summary

All critical, high, medium, and low findings documented in [AUDIT_REPORT.md](AUDIT_REPORT.md) (`C-01`, `C-02`, `H-01`–`H-06`, `M-01`–`M-07`, `L-01`–`L-02`) have been resolved and verified without altering the approved criticality formulas ($D_p = \sum 0.5^{\text{depth}-1}$ and $C_p = \log(1+D_p)/\log(1+D_{\max})$), without breaking Codex's security hardening, and without mutating historical snapshot `data/snapshots/history/snapshot-20261204T134025Z`.

The remediated test suite passed **39 / 39** tests (0 skipped, 0 failed) including live **PostgreSQL 16** migration, index-parity, ingestion, query, FK-constraint, and JSON round-trip verification (`tests/test_postgres_live.py`), `alembic check` (`No new upgrade operations detected`), and `pip check` (`No broken requirements found`).

---

## 2. Finding-by-Finding Remediation Matrix

| ID | Finding | Status | Exact Implementation & Verification |
|----|---------|--------|-------------------------------------|
| **C-01** | Bundle `import_portable_bundle` path traversal / arbitrary file write | **Preserved & Verified** | Retained strict flat-filename validation (`_validated_archive_filename`) and regex digest checks; `test_bundle_import_rejects_path_traversal_before_writing` passes. |
| **C-02** | Lockfile / CLI command/spec injection via semver ranges or `file:` specs | **Preserved & Verified** | Retained `_EXACT_NPM_SEMVER_RE` enforcement across `validate_seed_config` & `validate_root_manifest`; `test_seed_validation_rejects_non_exact_npm_specs` passes. |
| **H-01** | Published `snapshot-20261204T134025Z` checksum mismatches (CRLF vs `read_bytes()`) | **Resolved cleanly** | Preserved `data/snapshots/history/snapshot-20261204T134025Z` untouched; regenerated new snapshot `snapshot-20261204T151000Z` with `integration_manifest.lineage.supersedes_snapshot_id="snapshot-20261204T134025Z"` and 14/14 byte-exact SHA-256 checksums (`validate_published_snapshot`). |
| **H-02** | Omitted peer & optional peer dependencies / aliases in npm lockfiles | **Resolved** | Updated `stratum_risk/clients/npm_lockfile.py` and `stratum_risk/models.py` to parse `dependencies` (`REGULAR`), `optionalDependencies` (`OPTIONAL`), `peerDependencies` (`PEER`), `peerDependenciesMeta` (`OPTIONAL_PEER`), npm package aliases (`declared_alias`), and emit `UNRESOLVED_PEER_DEPENDENCY`, `OMITTED_OPTIONAL_PEER_DEPENDENCY`, `OMITTED_OPTIONAL_DEPENDENCY` warnings. Re-collecting the real 25-seed snapshot recovered `+96` real edges (`1,513` → `1,609`) and `+1` real node (`557` → `558`), including `8` `PEER` and `1` `OPTIONAL_PEER` edges directly. |
| **H-03** | Incremental refresh provenance loss (dropped edge evidence & misclassified tiers) | **Resolved** | Added `IncrementalRootData` in `stratum_risk/mapper.py` + `_build_incremental_reuse` in `stratum_risk/integration.py` preserving original `PinnedRootEntry`, `resolution_tier`, `analyzed_version`, original evidence timestamps/hashes/envelope IDs, and `reused_from_snapshot_id`. Verified in `test_incremental_reuse_preserves_original_evidence_timestamps_and_tiers`. |
| **H-04** | Non-atomic snapshot publication overwriting `latest/` before validation | **Resolved** | `run_pipeline` now builds into a sibling `.staging_*` directory, runs `validate_published_snapshot` (schema parsing, byte checksums, and edge→evidence referential integrity), checks immutable history collision pre-flight, promotes to `history/<snapshot_id>`, then atomically swaps into `output_dir` with rollback backup. Verified in `test_staged_publish_failure_preserves_last_valid_latest_snapshot`. |
| **H-05** | Body-hash cache collisions locking one `source_url` into `blobs/<sha256>.json` | **Resolved** | Refactored `stratum_risk/cache.py` to separate URL-independent raw bodies (`data/cache/blobs/<sha256>.body`) from immutable provenance envelopes (`data/cache/envelopes/<envelope_id>.json` + `idx/<pair>.json`), with atomic `os.replace` writes and cross-process advisory file locks. Migrated all `2,237` legacy cache files via `migrate-cache` (identifying `4` shared body SHAs across `23` distinct URLs cleanly); `bundle.py`, `db/repository.py`, `api.py`, and `cli.py` use collision-safe `cache.read_record(...)`. |
| **H-06** | Occurrence collapse mixing divergent children across separate `node_modules` paths | **Resolved** | Populated per-occurrence `occurrence_path`, `source_occurrence_id`, `target_occurrence_id` (`root_id::idx:<idx>::pkg_id`) on `DependencyEdge` and `occurrence_paths_by_root` / `installation_occurrences_count` on `PackageNode`. `stratum_risk/intelligence.py` now executes occurrence-aware reverse BFS before aggregating to canonical identities. Verified in `test_occurrence_aware_traversal_prevents_false_paths`. |
| **M-01** | Tier 3 fallback missing `publishedAt` could select newer versions | **Preserved & Verified** | Retained strict timestamp validation and ordering in `deps_dev.py`. |
| **M-02** | DB ingest skipped artifact checksums and ignored provenance conflicts on `skip_if_exists` | **Resolved** | `DatabaseStorageAdapter.ingest_snapshot` validates every artifact's `read_bytes()` SHA-256 & byte length before DB writes (`verify_checksums=True`), and rejects matching `snapshot_id` with conflicting `inputs_hash` or method versions even when `skip_if_exists=True`. |
| **M-03** | Alembic migration `0001_initial_risk` omitted ORM indexes | **Resolved** | Added `alembic/versions/0002_align_orm_indexes_and_occurrences.py` creating all 16 missing ORM indexes, renaming the 6 short `snapshot_id` indexes from `0001` to match SQLAlchemy defaults, and adding occurrence/provenance columns. Verified live with `alembic upgrade/downgrade` and `alembic check` against PostgreSQL 16. |
| **M-04** | Unhardened scheduler lacking overlap lock, backoff, or durable run log | **Resolved** | Hardened `schedule-collect` in `stratum_risk/cli.py` with non-blocking cross-process `.scheduler.lock`, per-run exception isolation, exponential error backoff, and structured JSONL run logging (`scheduler_runs.jsonl`). |
| **M-05** | Unconfined snapshot path parameters in `api.py` and unescaped HTML `innerHTML` in `preview.py` | **Resolved** | Added `_resolve_confined_path` enforced via optional `STRATUM_ALLOWED_SNAPSHOT_ROOT` across public `api.py` endpoints, and added `esc()` HTML entity escaping for every dynamic value rendered in `stratum_risk/preview.py`. |
| **M-06** | Unbounded shortest-path list growth per dependent identity | **Resolved** | Added `max_paths_per_identity` (configurable via `STRATUM_MAX_PATHS_PER_PAIR`) to `analyze_snapshot` / `run_pipeline`, recording `total_shortest_paths_count` and `paths_truncated` without altering criticality math. |
| **M-07** | Filtered `get_repository_mappings` kept stale snapshot-wide summary counters | **Resolved** | `get_repository_mappings(..., confidence=...)` recomputes `count`, `mapped_count`, `unmapped_count`, `documented_count`, `inferred_count`, and `unknown_count` over the filtered slice. |
| **L-01** | `requirements.txt` pinned `pytest<9.0.0` while venv runs `pytest 9.2.0` | **Resolved** | Updated `requirements.txt` to `pytest>=8.0.0,<10.0.0`; `pip check` reports zero broken dependencies. |
| **L-02** | Non-atomic cache writes & unhandled corrupt JSON cache entries | **Resolved** | Implemented temp-file + `fsync` + `os.replace` writes and automatic `data/cache/corrupt/` quarantine (`CACHE_CORRUPT_QUARANTINED`) for malformed/tampered JSON in `read_write` / `refresh` modes. |

---

## 3. Dataset Comparison: `snapshot-20261204T134025Z` vs. `snapshot-20261204T151000Z`

| Metric | Prior (`snapshot-20261204T134025Z`) | Remediated (`snapshot-20261204T151000Z`) | Delta / Cause |
|--------|------------------------------------|-----------------------------------------|---------------|
| Pinned Root Seeds (`core` + `provisional`) | `25 / 25` (`10 + 15`) | `25 / 25` (`10 + 15`) | Unchanged (replayed from original `root_manifest.json`) |
| Root Tiers (`deps_dev / lockfile / older / unknown`) | `15 / 8 / 2 / 0` | `15 / 8 / 2 / 0` | Unchanged |
| Unique Package-Version Nodes | `557` | `558` | `+1` real node recovered from Tier 2 peer subgraph |
| Installation Occurrences | N/A | `795` | Newly tracked across per-root `node_modules` paths |
| Root-Context Edges | `1,513` | `1,609` | `+96` real edges recovered (`REGULAR=1,516`, `OPTIONAL=84`, `PEER=8`, `OPTIONAL_PEER=1`) |
| Unique Package Edges | N/A | `1,226` | Scoped `(source_id, target_id)` pairs |
| Evidence Entries (`evidence_index`) | `1,220` | `1,220` | `1,220 / 1,220` verified; `2,237` legacy cache files migrated cleanly |
| GitHub Repo Mapping | `555 / 557` (`555` documented) | `555 / 558` (`555` documented, `3` unknown) | Unmapped `npm:@reown/appkit-utils@1.8.19`, `npm:unstorage@1.17.6`, plus newly recovered peer node |
| Global `v3alpha` Counts | `17 / 25` ok, `8` null | `17 / 25` ok, `8` null | Strictly isolated in `global_counts.json` |
| Artifact Byte Checksums (`integration_manifest`) | Mismatched (CRLF text-mode hashes) | `14 / 14` exact byte match | Verified via `validate_published_snapshot` |
| Top 5 Normalized Criticality ($D_p$ / $C_p$) | Identical (`Dmax = 35.59375`) | `@solana/errors@8.6.0` (`35.59375` / `1.0000`), `@noble/hashes@1.8.0` (`27.75` / `0.9330`), `@solana/codecs-core@8.6.0` (`24.046875` / `0.8947`), `events@3.3.0` (`19.25` / `0.8356`), `chalk@5.6.2` (`18.796875` / `0.8293`) | Confirmed via independent stdlib BFS (`test_independently_recomputed_real_top_five_criticality`) |

---

## 4. Verification Results

All checks below ran after the final code/test edits:

1. **Full Test Suite (`STRATUM_POSTGRES_TEST_URL=postgresql+psycopg://stratum:stratum@localhost:55432/stratum_risk pytest -v`):**
   - **39 passed, 0 failed, 0 skipped** in `64.28s` (`tests/test_postgres_live.py` included and executed live against PostgreSQL 16).
2. **PostgreSQL 16 & Alembic (`alembic check` & lifecycle):**
   - Full lifecycle tested in `test_live_postgres16_migrations_indexes_ingest_query_export_and_constraints`: `downgrade base` → `upgrade 0001_initial_risk` → `upgrade head` (`0002_align_orm_indexes`) → `downgrade 0001_initial_risk` → `upgrade head`.
   - `pg_indexes` verified 100% index parity with `Base.metadata.sorted_tables`.
   - `alembic -c alembic.ini check`: `No new upgrade operations detected.`
   - Live ingestion (`558` nodes, `1,609` edges, `1,220` raw evidence rows), `query_top_criticality`, SQL reverse queries, FK constraint rollback, and `export_snapshot_json` round-trip all passed.
3. **Cache Integrity & Portable Bundle:**
   - `migrate-cache`: `scanned_files=2237`, `migrated_records=2237`, `quarantined_corrupt=0`, `shared_body_sha_count=4`, `shared_body_urls_count=23`.
   - `verify-cache --snapshot-dir data/snapshots/latest`: `verified=1220, missing=0, mismatched=0`.
   - `export-bundle` & `import-bundle`: `data/bundles/snapshot-20261204T151000Z.tar.gz` exported (`14` snapshot files, `1,220` raw evidence files) and cleanly verified upon temp import.
4. **Dependency Health (`pip check`):** `No broken requirements found.`

---

## 5. Remaining Limitations & Operational Notes

- **Host Port 5432 Collision in Local Windows Environment:** The host workstation has an unrelated local PostgreSQL service listening on port `5432`; therefore, live Docker PostgreSQL 16 verification mapped container port `5432` to host `55432` (`STRATUM_POSTGRES_PORT=55432` supported in `docker-compose.postgres.yml`).
- **Provisional 25-Seed Governance:** The `15` expanded Ethereum/Web3 seeds remain tagged `provisional_pending_team_approval` in [seeds/default_seeds.json](seeds/default_seeds.json) until formally ratified across Members 1–4.
- **No Shared `/schemas` or `.git` Directory in Workspace:** Alignment was verified against `STRATUM_PS03_Project_Plan.md` Section 14 schemas and existing team contracts documented in [HANDOFF.md](HANDOFF.md).
