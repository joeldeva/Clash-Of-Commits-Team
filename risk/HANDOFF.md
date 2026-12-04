# STRATUM Feature 3 — Commercial Production Handoff

**Module path:** `/risk` (`stratum_risk` Python package `v0.2.0`)  
**Method versions:** `dep-mapper-v0.2.0` (ingestion, fallback & mapping) · `dep-intelligence-v1.0.0` (criticality & blast radius)  
**Active Ecosystem:** `npm` (extensible `EcosystemConnector` interface reserves `pypi`, `go`, `cargo`)

---

## 1. Installation & Environment Configuration

Tested with **Python 3.11.9** and **npm 11.13.0** (`node.exe`).

```powershell
cd risk
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Key environment variables (see [.env.example](.env.example)):
- `STRATUM_MAX_CONCURRENCY=4` (bounded thread pool for concurrent API calls)
- `STRATUM_CACHE_TTL_SECONDS=86400` (TTL for mutable endpoints in `read_write` mode; ignored in `read_only` replay)
- `STRATUM_ENABLE_NPM_LOCKFILE_FALLBACK=true` & `STRATUM_ENABLE_OLDER_INDEXED_FALLBACK=true`
- `STRATUM_DATABASE_URL=postgresql+psycopg://stratum:stratum@localhost:5432/stratum_risk`
- `STRATUM_POSTGRES_PORT=5432` (override Docker Compose host port if local PostgreSQL occupies `5432`)
- `STRATUM_ALLOWED_SNAPSHOT_ROOT` (optional path confinement root for FastAPI/Python query APIs)
- `STRATUM_MAX_PATHS_PER_PAIR` (optional cap on shortest paths per affected identity, setting `paths_truncated` cleanly)
- `STRATUM_LOG_FORMAT=text|json`, `STRATUM_LOG_LEVEL=INFO`

### PostgreSQL & Alembic Setup

Tables are strictly namespaced under `risk_*` and Alembic tracks revisions (`0001_initial_risk` → `0002_align_orm_indexes`) in `alembic_version_risk` so shared team migrations do not conflict.

```powershell
# Option A: Start local PostgreSQL 16 via Docker Compose (override port if host Postgres uses 5432)
docker compose -f docker-compose.postgres.yml up -d
python -m stratum_risk db-upgrade

# Option B: Verify migrations & round-trip against local SQLite
python -m stratum_risk db-upgrade --database-url "sqlite:///data/stratum_risk.db"
python -m stratum_risk db-ingest --snapshot-dir data/snapshots/latest --database-url "sqlite:///data/stratum_risk.db"
python -m stratum_risk db-export --snapshot-id snapshot-20261204T151000Z --out-dir data/snapshots/from_db --database-url "sqlite:///data/stratum_risk.db"
```

---

## 2. Commands: Collection, Refresh, Replay, Bundles & Diffs

```powershell
# 1. Live 25-seed collection + immutable historical snapshot archive
python -m stratum_risk run-pipeline --seeds-file seeds/default_seeds.json --out-dir data/snapshots/latest --history-dir data/snapshots/history --progress

# 2. Deterministic offline replay (zero network)
python -m stratum_risk run-pipeline --manifest data/snapshots/latest/root_manifest.json --cache-mode read_only --out-dir data/snapshots/replay --snapshot-id snapshot-20261204T151000Z --computed-at 2026-12-04T15:10:00Z

# 3. General-purpose arbitrary package analysis (no seeds file required)
python -m stratum_risk analyze-packages --package ethers@6.17.0 --package viem@2.58.10 --out-dir data/snapshots/custom

# 4. On-demand refresh & incremental collection
python -m stratum_risk run-pipeline --seeds-file seeds/default_seeds.json --refresh --out-dir data/snapshots/latest
python -m stratum_risk run-pipeline --seeds-file seeds/default_seeds.json --incremental-from data/snapshots/latest --out-dir data/snapshots/next --history-dir data/snapshots/history

# 5. Scheduled collection entry point (single-flight lock, backoff & scheduler_runs.jsonl log)
python -m stratum_risk schedule-collect --seeds-file seeds/default_seeds.json --out-dir data/snapshots/latest --history-dir data/snapshots/history --incremental --max-runs 1

# 6. Snapshot comparison
python -m stratum_risk compare-snapshots --before data/snapshots/history/snapshot-20261204T134025Z --after data/snapshots/latest

# 7. Portable sanitized bundle export & teammate import (verifies all SHA-256 checksums)
python -m stratum_risk export-bundle --snapshot-dir data/snapshots/latest --out data/bundles/snapshot-20261204T151000Z.tar.gz
python -m stratum_risk import-bundle --bundle data/bundles/snapshot-20261204T151000Z.tar.gz --out-dir data/snapshots/imported

# 8. Migrate legacy cache layout & verify raw cache SHA-256 integrity
python -m stratum_risk migrate-cache
python -m stratum_risk verify-cache --snapshot-dir data/snapshots/latest
```

---

## 3. Output Schemas (`data/snapshots/<name>/`)

- `integration_manifest.json`: Top-level contract (`snapshot_id`, `inputs_hash`, `mapper_method_version`, `intelligence_method_version`, `lineage` tracking superseded snapshots, byte-verified `artifacts` checksums, `statistics`, `warning_groups` separating expected scope limitations from collection failures, `coverage_warnings`, `structured_errors`, `global_counts_policy`, `no_invented_data_policy`, `team_schema_alignment`).
- `nodes.json`: STRATUM `Entity`-compatible package versions including `requested_version`, `analyzed_version`, `resolution_tier`, `reused_from_snapshot_id`, `installation_occurrences_count`, `occurrence_paths_by_root`, `dependency_resolution_status`, `observed_in_roots`, `depth_by_root`, `scoped_in_degree`, `github_mapping`, and `evidence`.
- `edges.json`: STRATUM `Edge`-compatible edges with `root_id`, `dependency_type` (`REGULAR|PEER|OPTIONAL_PEER|OPTIONAL`), `declared_alias`, `requirement`, `from_node_index`, `to_node_index`, `source_occurrence_id`, `target_occurrence_id`, `source_occurrence_path`, `target_occurrence_path`, `transaction_label="NOT_APPLICABLE"`, `ownership_label="NOT_APPLICABLE"`, `funding_label="NOT_APPLICABLE"`, `overall_label="DOCUMENTED"`, `evidence_url`, `evidence_sha256`, `evidence_envelope_id`, `raw_response_ref`, and `observed_at`.
- `criticality.json` & `metric_records.json`: Occurrence-aware BFS aggregated to canonical identities with preserved Codex criticality ($D_p = \sum 0.5^{\text{depth}-1}$, $C_p = \log(1+D_p)/\log(1+D_{\max})$), `direct_dependent_count`, `indirect_only_dependent_count`, `unique_total_dependent_count`, `depth_breakdown`, `ecosystem_wide_upper_bound=null`, and `evidence_references`.
- `blast_radius.json`: Root-context-isolated reverse reachability with `affected_identities`, shortest `paths`, `exposure_only=true`, `actual_failure_observed=false`, and `scope_warnings`.
- `package_repository_mapping.json`: Normalized GitHub repos with `documented_count`, `inferred_count`, `unknown_count`, `mapping_source`, `confidence`, `candidate_urls`, and `evidence`.
- `global_counts.json`: Strictly isolated `deps.dev/v3alpha` global counts (`scope="GLOBAL_PUBLIC_ECOSYSTEM"`, missing entries kept as `null`).
- `cytoscape_elements.json` & optional `preview.html`: Cytoscape.js graph payload (`elements.nodes`, `elements.edges`) and zero-dependency offline inspection page.

---

## 4. Importable Python Interfaces for Members 1–4

Import directly from `stratum_risk`:

```python
from stratum_risk import (
    BlastRadiusQueryRequest,
    CytoscapeQueryRequest,
    PackageSearchRequest,
    PipelineRunRequest,
    analyze_user_packages,
    compare_snapshots_report,
    export_snapshot_bundle,
    get_blast_radius,
    get_criticality_rankings,
    get_criticality_report,
    get_cytoscape_graph,
    get_dependency_graph,
    get_evidence_record,
    get_global_counts,
    get_integration_manifest,
    get_repository_mappings,
    get_reverse_dependencies,
    import_snapshot_bundle,
    inspect_paths,
    list_evidence_references,
    query_blast_radius,
    query_cytoscape_graph,
    refresh_snapshot,
    run_dependency_pipeline,
    search_packages,
)
```

### Example Requests & Responses

1. **Package Search (`search_packages`):**
   `search_packages(PackageSearchRequest(snapshot_dir="data/snapshots/latest", query="@noble/hashes"))` → returns exact versions (`npm:@noble/hashes@1.4.0`, `1.8.0`, `2.4.0`) with `observed_in_roots`, `github_repo`, and `normalized_criticality`.
2. **Forward Dependency Graph (`get_dependency_graph`):**
   `get_dependency_graph("data/snapshots/latest", "npm:viem@2.58.10")` → returns `direct_dependencies` and `transitive_dependencies` recovered via `npm_lockfile_exact`.
3. **Blast Radius (`query_blast_radius`) & Path Inspection (`inspect_paths`):**
   `inspect_paths("data/snapshots/latest", "npm:ethers@6.17.0", "npm:@adraffy/ens-normalize@1.11.1")` → returns exact `DependencyPath` with `edge_ids` and `evidence_references`.
4. **Evidence Retrieval (`get_evidence_record`):**
   `get_evidence_record("<sha256_or_url>")` → returns immutable `RawCacheRecord` (`source_url`, `fetched_at`, `status_code`, `sha256`, `raw_body`).
5. **Snapshot Comparison (`compare_snapshots_report`):**
   `compare_snapshots_report(before_dir, after_dir)` → returns `added_roots`, `removed_roots`, `version_changed_roots`, `added_nodes`, `added_edges`, and `criticality_changes`.

---

## 5. Limitations & Data Quality Guarantees

- **Provisional 25-Seed Set:** [seeds/default_seeds.json](seeds/default_seeds.json) retains the 10 core seeds (`approval_status="core"`) plus 15 provisional Ethereum/Web3 additions (`approval_status="provisional_pending_team_approval"`) pending formal team alignment.
- **No Invented Funding or Maintainer Claims:** `funding_label`, `transaction_label`, and `ownership_label` are `NOT_APPLICABLE` on dependency edges; missing metadata or `v3alpha` counts remain `null`.
- **Fallback Transparency:** Tier 2 (`npm_lockfile_exact`) resolves exact versions via official `npm` lockfiles; Tier 3 (`deps_dev_older_indexed`) explicitly records `requested_version != analyzed_version` rather than silently substituting versions.
- **Exposure Only:** Blast radius measures graph reachability (`exposure_only=true`, `actual_failure_observed=false`), not runtime failure or exploitability.

---

## 6. Verified Live Dataset Results (`snapshot-20261204T151000Z`, supersedes `snapshot-20261204T134025Z`)

- **Seeds pinned:** `25 / 25` (`10` core + `15` provisional)
- **Root graph resolution (`ok / partial / failed / unknown`):** `25 / 0 / 0 / 0`
  - **Tier 1 (`deps_dev_exact`):** `15`
  - **Tier 2 (`npm_lockfile_exact`):** `8` (`viem@2.58.10`, `hardhat@3.24.0`, `@safe-global/protocol-kit@8.0.13`, `@tanstack/react-query@5.108.4`, `ox@1.9.3`, `solc@0.8.39`, `@ensdomains/ensjs@5.4.0`, `@nomicfoundation/hardhat-ethers@4.2.3`)
  - **Tier 3 (`deps_dev_older_indexed`):** `2` (`wagmi` requested `3.7.12` → analyzed `3.7.11`; `@walletconnect/ethereum-provider` requested `2.26.1` → analyzed `2.26.0`)
- **Unique package-version nodes / installation occurrences / root-context edges:** `558` / `795` / `1,609` (`REGULAR=1,516`, `OPTIONAL=84`, `PEER=8`, `OPTIONAL_PEER=1`)
- **Inputs hash:** `a8cfb8c3a49b1b8b6546f2d37a2f7f066cdd2e94dd7c4a0f32b2270d7b80dc37`
- **Normalization $D_{\max}$:** `35.59375` (`npm:@solana/errors@8.6.0`, `C=1.0000`; `npm:@noble/hashes@1.8.0`, `D=27.7500`, `C=0.9330`)
- **GitHub repository mappings:** `555 / 558` mapped (`documented=555`, `inferred=0`, `unknown=3`)
- **Global `v3alpha` public counts (separate):** `17 / 25` available, `8` `null` (missing on newest versions)
- **Artifact checksums & raw cache verification:** `14/14` artifact byte/SHA-256 checksums verified (`validate_published_snapshot`); `verify-cache` verified `1,220/1,220` raw evidence entries (`2,237` cache files migrated cleanly to separated bodies + provenance envelopes, `4` shared body SHAs across `23` URLs decoupled cleanly)
- **Historical lineage:** `data/snapshots/history/snapshot-20261204T134025Z` (`557` nodes / `1,513` edges pre-peer-fix) remains preserved untouched alongside `data/snapshots/history/snapshot-20261204T151000Z`.
- **Portable sanitized bundle:** `data/bundles/snapshot-20261204T151000Z.tar.gz` (`14` snapshot files + `1,220` raw evidence records, verified via `import-bundle`)
- **Database round-trip:** Verified Alembic `0001_initial_risk` → `0002_align_orm_indexes` → downgrade → upgrade, full ORM/`pg_indexes` parity, `db-ingest` (`558` nodes, `1,609` edges, `1,220` evidence rows), SQL/repository queries, FK constraints, and `db-export` live against **PostgreSQL 16**.
