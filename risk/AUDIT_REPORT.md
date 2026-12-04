# STRATUM Feature 3 — Independent Dependency Mapper Audit

Audit date: 2026-12-04  
Audited snapshot: `snapshot-20261204T134025Z`  
Audited scope: `risk/` only

## 1. Executive assessment

The dependency-intelligence mathematics is correct for the materialized, root-scoped package-version graphs. Edges are interpreted as consumer → dependency, reverse reachability is performed in the correct direction, identities are deduplicated at minimum shortest depth, each root graph is isolated, and the published weighted and normalized values match an independent standard-library BFS recomputation.

The captured 25-root dataset is real rather than synthetic and substantially supports the reported census. Its 1,220 evidence-index entries have recoverable raw records whose body hashes verify. Representative live responses from every resolution tier matched the frozen responses on 2026-12-04.

The feature is nevertheless **not ready for an unattended commercial production launch**. The audit found omitted npm peer-dependency edges, incorrect incremental provenance/tier accounting, non-atomic publishing, ambiguous content-addressed evidence envelopes, installation-occurrence collapse, and no live PostgreSQL proof. The checked-in integration manifest also has invalid checksums for all 13 listed artifacts. The checksum-writing defect is fixed for future runs, but production data was deliberately not rewritten.

Two critical trust-boundary defects were fixed during the audit: bundle/cache path traversal and acceptance of arbitrary npm specs (`file:`, git, URL, aliases, or ranges) where an exact version was required. Exact historical evidence selection and Tier 3 chronological ordering were also tightened. Thirty tests now pass, including regressions for the fixes and two independent checks over the captured real snapshot.

Verdict: **NO-GO for production; GO for continued controlled/offline analysis after acknowledging the snapshot limitations.**

## 2. Verified implementation claims

### Reported baseline

| Claim | Independent result | Status |
|---|---:|---|
| Resolved root graphs | 25; all graph status `ok` | Verified |
| Exact versions | 23 = 15 `deps_dev_exact` + 8 `npm_lockfile_exact` | Verified |
| Older indexed fallbacks | 2: `wagmi` 3.7.12 → 3.7.11; `@walletconnect/ethereum-provider` 2.26.1 → 2.26.0 | Verified |
| Package-version nodes | 557 | Verified |
| Root-context edges | 1,513 | Verified |
| Unique scoped edges | 1,220 | Verified; distinct from root-context edge count |
| Raw evidence | 1,220 snapshot evidence entries | Verified; cache directory has 1,225 active files because it also contains records outside this snapshot |
| Existing tests | 24 originally reported | Historical claim consistent; audit suite now collects 30 |
| SQLite round trip | 1 snapshot, 557 packages, 1,513 edges, 1,220 evidence rows, 4,753 criticality metrics, 25 global-count rows | Verified |
| PostgreSQL execution | Not executed | Correctly reported as unverified |

Additional verified claims:

- The production snapshot has `is_synthetic=false`; no fixture hostnames or synthetic markers were found in product artifacts.
- Exact package-version IDs have the form `npm:<name>@<version>`, including scoped names. Requested, resolved, and analyzed versions are separate fields.
- The latest snapshot and immutable history copy contain the same 14 files byte-for-byte.
- The portable bundle contains 14 snapshot files, 1,220 evidence files, and its bundle manifest. A clean import verified all outer bundle checksums after the import hardening.
- Global deps.dev v3alpha counts are separate from graph intelligence: 17 populated records and 8 unavailable/null records. They are not inputs to paths, weighted counts, or normalization.
- Repository mapping reports 555 `DOCUMENTED` and 2 `UNKNOWN` mappings. The referenced npm/deps.dev metadata supports the provenance label; this audit did not independently prove ownership of all 555 repositories.
- Blast radius is explicitly an exposure model: `exposure_only=true` and `actual_failure_observed=false`. It does not claim a runtime outage, exploit, or actual failure.

Unavailable inputs:

- `STRATUM_PS03_Project_Plan.md` was not present anywhere in the supplied workspace. Therefore compatibility with its Section 14 cannot be verified.
- No shared team schema files were present. Integration was assessed against the local Pydantic contracts, `integration_manifest.json`, README, and handoff only.

## 3. Mathematical validation results

The implementation at `stratum_risk/intelligence.py:151-190` builds one NetworkX `DiGraph` per root and reverses it for dependency-to-consumer traversal. `nx.single_source_shortest_path_length` supplies minimum distances. At `stratum_risk/intelligence.py:295-349`, all root-local shortest paths are retained, repeated consumer identities are merged, minimum observed depth is used, and the target itself is excluded. At `stratum_risk/intelligence.py:505-520`, normalization uses the maximum weighted count in the same snapshot and defines all-zero normalization as zero.

The independently confirmed aggregation rule is:

1. Analyze each valid `root_id` independently; never join paths across roots.
2. For target package-version `p`, traverse the reversed graph and find every consumer package-version identity.
3. Retain shortest distance within each root. Across roots and multiple paths, count an identity once at its minimum observed depth.
4. Direct count is minimum depth 1. Indirect-only count is minimum depth ≥2. Unique total is their disjoint sum.
5. `D_p = Σ 0.5 ** (depth - 1)` over the same deduplicated identity set.
6. `C_p = log1p(D_p) / log1p(D_max)`. If `D_max = 0`, every `C_p` is defined as 0.
7. Exact snapshot metrics have equal low/high bounds. The unknown ecosystem-wide upper bound remains null and has an explanation.

### Independent production recomputation

`tests/test_audit_real_snapshot.py:60-119` reads only `edges.json`, then uses `collections.deque` and `math`; it never calls the intelligence implementation.

| Package-version | Direct | Indirect-only | Unique | Independently computed D | Independently computed C |
|---|---:|---:|---:|---:|---:|
| `npm:@solana/errors@8.6.0` | 33 | 10 | 43 | 35.59375 | 1.0 |
| `npm:@noble/hashes@1.8.0` | 16 | 27 | 43 | 27.75 | 0.9329866929689448 |
| `npm:@solana/codecs-core@8.6.0` | 19 | 16 | 35 | 24.046875 | 0.8946829730520695 |
| `npm:events@3.3.0` | 15 | 10 | 25 | 19.25 | 0.8356269973938851 |
| `npm:chalk@5.6.2` | 1 | 43 | 44 | 18.796875 | 0.8293404788005371 |

All five values match `criticality.json`. `D_max` independently equals 35.59375.

Hand-calculated unit tests cover chain, diamond/multiple paths, cycles, duplicate identities at different depths, multiple versions, scoped names, incompatible root contexts, isolated nodes, an empty all-zero graph, partial graphs, deterministic serialization, and blast-radius paths (`tests/test_intelligence.py:66-213`). The real snapshot itself has no cycle, so cycle support is established by constructed graph tests, not production evidence.

Mathematical limitation: results are exact only for the normalized materialized graph. They are not ecosystem totals, and omitted relationships or identity-collapse errors change the graph before the otherwise-correct formulas run.

## 4. Real dataset validation

### Source legitimacy and cross-checks

All product evidence URLs use public npm registry, deps.dev, or the locally captured `npm-lockfile://` scheme. Evidence status census is 1,201 HTTP 200 records and 19 HTTP 404 records. Timestamps are timezone-aware.

Live primary-source spot checks on 2026-12-04:

- Tier 1: the current [deps.dev ethers 6.17.0 dependency graph](https://api.deps.dev/v3/systems/npm/packages/ethers/versions/6.17.0:dependencies) was structurally identical to the frozen response.
- Tier 2: the current [npm viem 2.58.10 metadata](https://registry.npmjs.org/viem/2.58.10) was structurally identical to the frozen response. Its eight declared direct dependencies matched the captured lockfile root entry.
- Tier 3: the current [deps.dev wagmi 3.7.11 dependency graph](https://api.deps.dev/v3/systems/npm/packages/wagmi/versions/3.7.11:dependencies) was structurally identical to the frozen response.

These checks establish source consistency for representatives, not universal factual correctness.

### Raw-to-normalized checks

- Every normalized deps.dev edge was reconstructed from raw node indices and matched source/target/version/requirement.
- All eight lockfile roots were independently reconstructed from captured `package-lock.json` bodies; nested and hoisted dependency resolution matched the exported edges with no mismatch.
- Optional dependencies present in the lockfiles are included; an unresolved optional dependency is deliberately skipped at `stratum_risk/clients/npm_lockfile.py:137-156`.
- Nine installed/resolvable peer relationships across seven Tier 2 roots are absent from normalized edges. This is an open high-severity finding.
- No alias dependency occurred in the eight real lockfiles, and no alias-specific test exists. Alias correctness is therefore unverified, not verified.
- The same `@noble/curves@1.9.1` installation identity occurs at two lock paths in each of two root graphs. The two occurrences happen to have identical outgoing dependency versions in this snapshot, so no false path was demonstrated here. The normalization design can still splice different occurrences in other inputs.
- Requested-version IDs and older analyzed-version IDs do not share edges in this snapshot. The two older graphs contain only the analyzed identity; the root manifest retains both requested/resolved and analyzed versions.
- Missing global counts remain null. No global count was added to or substituted for a scoped count.

## 5. Severity findings

### Critical — fixed during audit

**C-01 — Bundle import and evidence lookup allowed filesystem traversal.** At audit start, an untrusted `archive_path` was appended directly to the destination and an arbitrary evidence string became a blob filename. A malicious bundle could write outside the target; the API evidence helper could attempt reads outside the blob directory. Fixed by requiring flat, correctly prefixed archive names, rejecting duplicate members, validating byte counts and URL-derived raw filenames, staging all payloads before writes, and requiring a 64-character lowercase SHA-256 (`stratum_risk/bundle.py:159-235`, `stratum_risk/cache.py:56-60`). Regression: `tests/test_pipeline_db_bundle.py:61-89`.

**C-02 — npm fallback accepted arbitrary dependency specs instead of exact versions.** `file:../../...`, git URLs, HTTP tarballs, aliases, and semver ranges passed validation and were handed to npm. `--ignore-scripts` prevented lifecycle execution but did not prevent local-file reads or arbitrary network retrieval. Fixed by accepting only `latest` or exact npm SemVer at `stratum_risk/integration.py:60-64,278-295`. Regression: `tests/test_pipeline_db_bundle.py:91-107`.

### High — open unless marked fixed

**H-01 — Checked-in integration checksums are invalid on Windows.** All 13 entries in `data/snapshots/latest/integration_manifest.json:2-68` disagree with the actual file bytes and byte lengths. The writer previously read text (normalizing CRLF to LF) before hashing. Future output is fixed to hash `Path.read_bytes()` at `stratum_risk/integration.py:764-772`, with regression at `tests/test_pipeline_db_bundle.py:179-182`. The existing production manifest remains invalid because production evidence was not altered.

**H-02 — npm peer dependencies are omitted.** The lockfile parser reads only `dependencies` and `optionalDependencies` (`stratum_risk/clients/npm_lockfile.py:137-142`). Nine resolvable peer edges are absent in the real snapshot, including ENSJS→viem, hardhat-ethers→hardhat, react-query→react, and several packages→zod/ws. Consequently dependent counts and paths for those targets are lower bounds even though roots are marked `ok`.

**H-03 — Incremental reuse corrupts tier statistics and omits evidence from the snapshot index.** Reused nodes/edges are copied at `stratum_risk/mapper.py:566-600`, but their evidence is not appended to `all_evidence`. Every reused root is then counted as `deps_dev_exact`, and a missing tier is replaced with that value (`stratum_risk/mapper.py:601-608`). This can create edges whose evidence hashes are absent from the new manifest and can misreport npm-lockfile or older-fallback roots. Existing incremental tests do not assert these invariants.

**H-04 — Latest snapshot publishing is non-atomic and immutable-history collision is checked too late.** Export writes files directly into the live output directory (`stratum_risk/integration.py:695-807`). Only after export does `_archive_immutable_history` reject an existing history ID (`stratum_risk/integration.py:951-971`). A crash or late error can leave a mixed-generation `latest`, and the existing-history failure already occurs after `latest` was overwritten.

**H-05 — Content-addressed evidence blobs conflate response body identity with provenance envelope identity.** Blob filenames use only the raw-body SHA, but each stored JSON envelope also contains one source URL (`stratum_risk/cache.py:106-132`). In this snapshot, four SHA values are shared by 22 distinct URLs; `read_blob` can therefore return a valid body under the wrong URL. Direct writes are also not atomic and the lock is process-local (`stratum_risk/cache.py:125-132,140-145`). Active URL-keyed records make the current snapshot replayable, but historical replay after refresh can become ambiguous. Bundle export now refuses a mismatched historical record (`stratum_risk/bundle.py:96-110`) instead of silently bundling it.

**H-06 — Lockfile installation occurrences collapse to package-version identity.** The parser preserves lock paths while constructing indices (`stratum_risk/clients/npm_lockfile.py:127-161`), but mapper nodes are keyed only by `canonical_package_id(name, version)` (`stratum_risk/mapper.py:707-719`) and intelligence uses a simple `DiGraph` (`stratum_risk/intelligence.py:151-181`). Two same-version packages installed at different paths can have different peer contexts or children; collapsing them can splice a path that never existed in one npm resolution context. The current duplicate occurrences have identical outgoing children, so this is a proven design risk rather than a demonstrated wrong current result.

### Medium

**M-01 — Tier 3 “older” selection could choose a newer published version. Fixed.** The client formerly excluded only the requested string and sorted all other versions descending. It now requires `publishedAt` strictly before the requested version, or refuses the fallback with an explicit warning (`stratum_risk/clients/deps_dev.py:188-251`). The regression supplies a valid newer graph that must not be selected (`tests/test_fallback_and_engine.py:87-213`).

**M-02 — Database ingest trusts artifact contents without verifying the integration manifest.** `DatabaseStorageAdapter.ingest_snapshot` parses files directly at `stratum_risk/db/repository.py:48-90`; it never validates artifact hashes. `skip_if_exists=True` returns solely on snapshot ID without comparing `inputs_hash` (`stratum_risk/db/repository.py:95-100`). A different payload with the same ID can be silently treated as ingested.

**M-03 — ORM and Alembic index definitions have drifted.** ORM `index=True` declarations at `stratum_risk/db/models.py:54-55,76,110-111,158-173,195-196,218-220,239` create indexes that the initial migration does not fully reproduce. The migration has selected snapshot/composite indexes (`alembic/versions/0001_initial_risk_schema.py:34-233`) under different names. This is mainly a production query-performance and schema-consistency risk, not evidence of lost rows.

**M-04 — “Scheduled ingestion” is an in-process sleep loop, not a production scheduler.** `stratum_risk/cli.py:424-451` has no durable job state, leader election, overlap lock, failure isolation, per-run retry policy, or restart/backoff semantics. One exception terminates scheduling.

**M-05 — Snapshot paths are trusted as local filesystem capabilities, and preview HTML interpolates values into `innerHTML`.** API helpers accept caller-supplied filesystem paths throughout `stratum_risk/api.py:115-343`. The preview embeds entity IDs and paths in HTML templates at `stratum_risk/preview.py:207-263` without escaping. These functions are safe only behind a trusted service layer that constrains directories and sanitizes data.

**M-06 — Graph analysis can grow superlinearly and output explosively.** For every target, every root is traversed and `nx.all_shortest_paths` is materialized (`stratum_risk/intelligence.py:295-324`). The current 557-node snapshot already produces approximately 22 MB of dependency intelligence and 12 MB of blast radius. A diamond-rich graph can have exponentially many shortest paths. No limit, pagination, or summary mode is defined.

**M-07 — Repository mapping filter returns internally inconsistent summary counters.** Filtering updates only `count` and `mappings` (`stratum_risk/api.py:260-271`), leaving `mapped_count`, `unmapped_count`, `documented_count`, `inferred_count`, and `unknown_count` from the unfiltered report.

### Low

**L-01 — Audit environment does not satisfy the declared pytest bound.** `requirements.txt:8` requires pytest `<9.0.0`; the executed environment has 9.2.0. Tests pass, but the environment is not a faithful lock/reproducibility proof.

**L-02 — Cache corruption behavior is inconsistent.** Malformed JSON propagates a parser exception; a body-hash mismatch is a cache miss in read/write mode but an exception in read-only mode (`stratum_risk/cache.py:71-101`). There is no quarantine or recovery path for a partially written active record.

## 6. Exact issue locations

| ID | Primary locations |
|---|---|
| C-01 | `stratum_risk/bundle.py:159-235`; `stratum_risk/cache.py:56-60`; `stratum_risk/api.py:288-306`; `tests/test_pipeline_db_bundle.py:61-89` |
| C-02 | `stratum_risk/integration.py:60-64,278-295`; `stratum_risk/clients/npm_lockfile.py:268-288`; `tests/test_pipeline_db_bundle.py:91-107` |
| H-01 | `data/snapshots/latest/integration_manifest.json:2-68`; `stratum_risk/integration.py:764-772`; `tests/test_pipeline_db_bundle.py:179-182` |
| H-02 | `stratum_risk/clients/npm_lockfile.py:137-156` |
| H-03 | `stratum_risk/mapper.py:566-614`; `stratum_risk/integration.py:891-913` |
| H-04 | `stratum_risk/integration.py:695-807,951-971,1118-1124` |
| H-05 | `stratum_risk/cache.py:106-145`; `stratum_risk/bundle.py:96-110` |
| H-06 | `stratum_risk/clients/npm_lockfile.py:127-161`; `stratum_risk/mapper.py:707-719`; `stratum_risk/intelligence.py:151-181` |
| M-01 | `stratum_risk/clients/deps_dev.py:188-251`; `tests/test_fallback_and_engine.py:87-213` |
| M-02 | `stratum_risk/db/repository.py:48-100` |
| M-03 | `stratum_risk/db/models.py:45-249`; `alembic/versions/0001_initial_risk_schema.py:20-233` |
| M-04 | `stratum_risk/cli.py:424-451` |
| M-05 | `stratum_risk/api.py:115-343`; `stratum_risk/preview.py:207-263` |
| M-06 | `stratum_risk/intelligence.py:284-349,483-532` |
| M-07 | `stratum_risk/api.py:260-271` |
| L-01 | `requirements.txt:8` |
| L-02 | `stratum_risk/cache.py:71-101,125-145` |

## 7. Reproduction steps

Run from `risk/` with the project virtual environment.

Full audit gate:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Independent real-data checks:

```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_audit_real_snapshot.py -q
```

Integration-manifest mismatch:

```powershell
@'
import hashlib, json, pathlib
p = pathlib.Path("data/snapshots/latest")
m = json.loads((p / "integration_manifest.json").read_text())
bad = []
for key, item in m["artifacts"].items():
    data = (p / item["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != item["sha256"] or len(data) != item["bytes"]:
        bad.append(key)
print(len(bad), "of", len(m["artifacts"]), bad)
'@ | .\.venv\Scripts\python.exe -
```

Expected for the checked-in snapshot: `13 of 13` fail.

Evidence-envelope collision:

```powershell
@'
import collections, json, pathlib
m = json.loads(pathlib.Path("data/snapshots/latest/snapshot_manifest.json").read_text())
by_sha = collections.defaultdict(set)
for e in m["evidence_index"]:
    by_sha[e["sha256"]].add(e["source_url"])
collisions = {h: u for h, u in by_sha.items() if len(u) > 1}
print(len(collisions), sum(map(len, collisions.values())))
'@ | .\.venv\Scripts\python.exe -
```

Expected: 4 colliding body hashes and 22 affected URL records.

PostgreSQL availability check used by this audit:

```powershell
docker version --format '{{.Server.Version}}'
```

Observed: Docker Desktop Linux engine pipe absent; no PostgreSQL server execution was possible.

The fixed traversal and arbitrary npm-spec reproductions are preserved as automated tests rather than executable exploit instructions: `tests/test_pipeline_db_bundle.py:61-107`.

## 8. Recommended fixes

Priority 0 — before another production snapshot:

1. Add peer-dependency semantics to the lockfile occurrence graph. Preserve whether a peer is optional (`peerDependenciesMeta`) and emit explicit warnings when a peer cannot be resolved. Recompute the eight Tier 2 roots and quantify metric changes.
2. Repair incremental reuse: carry the original root manifest tier/analyzed version, add every reused node/edge evidence reference to `all_evidence`, and assert that every exported edge evidence tuple appears in the new evidence index. Add exact, lockfile, and older-fallback incremental tests.
3. Publish into a new temporary sibling directory, fsync/close, validate all artifacts and checksums, then atomically replace the `latest` pointer/directory. Check immutable-history collision before collection/export. Never mutate a valid `latest` on failure.
4. Regenerate the 25-root snapshot with the byte-hash fix. Preserve the old snapshot under its immutable ID, document that its inner integration manifest is invalid, and issue a new snapshot ID rather than modifying it.

Priority 1 — evidence and graph model:

5. Separate content blobs from provenance envelopes. Store the immutable body by body SHA and store URL/status/timestamp/content-type in an independently keyed observation record such as `(source_url_hash, body_sha, fetched_at)`. Use atomic temp-file + replace and an interprocess lock or transactional store.
6. Represent npm installation occurrences as internal nodes keyed by root + lock path, perform reachability on that occurrence graph, then aggregate results to package-version identity at the documented boundary. This prevents peer-context splicing while preserving the approved package-version metric identity.
7. Add alias fixtures and real captured alias evidence. Do not claim alias support until those tests pass.
8. Cap or summarize stored shortest paths. Counts and minimum distances do not require enumerating all shortest paths; retain a configurable number of evidence paths and expose truncation metadata.

Priority 2 — database/integration hardening:

9. Verify every integration artifact hash before DB ingestion. For `skip_if_exists`, require matching inputs hash and methodology versions; otherwise raise a conflict.
10. Generate an Alembic migration that intentionally aligns required query indexes with ORM metadata. Test migration upgrade/downgrade and query plans on PostgreSQL 16.
11. Run the actual compose PostgreSQL service, apply Alembic from empty and prior revision states, ingest the real snapshot, query rankings, export, and compare nulls/counts. Record server/client versions in evidence.
12. Put callable APIs behind a service-owned snapshot root; accept snapshot IDs rather than arbitrary paths. Escape preview text or build DOM nodes with `textContent`. Recompute every mapping summary field after filtering.
13. Replace or wrap `schedule-collect` with the team scheduler. Add a single-flight lock, durable run records, overlap policy, structured failure state, retry/backoff, and atomic promotion.

Antigravity should implement these as focused changes with migration/replay tests. It should not change the approved formulas or combine global v3alpha counts with sampled graph metrics.

## 9. Independent test results

Final command: `.\.venv\Scripts\python.exe -m pytest -q`

Result: **30 passed in 27.82 seconds** on Windows, Python 3.11.9. No test was skipped.

Audit additions and strengthened regressions:

- `tests/test_audit_real_snapshot.py:23-58`: production census, every edge evidence reference, all 1,220 recoverable raw records, URL match, and raw-body SHA integrity.
- `tests/test_audit_real_snapshot.py:60-119`: independent BFS/math recomputation of five production criticality results.
- `tests/test_pipeline_db_bundle.py:61-89`: malicious archive path rejected before any destination write; invalid blob digest rejected.
- `tests/test_pipeline_db_bundle.py:91-107`: arbitrary npm specs rejected; exact prerelease/build SemVer accepted.
- `tests/test_pipeline_db_bundle.py:179-182`: integration artifact manifest hashes exact on-disk bytes.
- `tests/test_pipeline_db_bundle.py:210-235`: bundle export selects the exact historical evidence SHA after the active URL cache is refreshed.
- `tests/test_fallback_and_engine.py:87-213`: a valid later-published deps.dev graph cannot be selected as an “older” fallback.

Captured production bundle import was also run into a temporary directory: 14 snapshot files and 1,220 evidence files imported, and every outer bundle checksum matched.

Test limitations:

- No live PostgreSQL test ran.
- No alias case is present.
- Current tests do not yet reproduce process interruption, multiprocess cache contention, incremental lockfile/older-root reuse, or a same-version occurrence with divergent children.
- Passing tests do not cure the current snapshot's already-written integration checksum manifest.

## 10. Remaining production blockers

1. Peer dependencies are absent from Tier 2 graphs and therefore from published metrics.
2. Incremental runs cannot be trusted for complete provenance or tier statistics.
3. Snapshot promotion is non-atomic and can corrupt `latest` after interruption or late history failure.
4. Evidence-body blobs cannot uniquely recover URL provenance for colliding bodies.
5. Installation occurrences are collapsed before traversal, permitting false paths on inputs with divergent contexts.
6. The current production integration manifest fails all 13 byte-integrity checks and must be superseded, not edited.
7. PostgreSQL 16 compatibility, migrations, rollback, and real-snapshot ingest/export have not been executed.
8. Shared schemas and Project Plan Section 14 were unavailable, so team-contract compatibility remains an assumption.
9. Scheduled execution lacks commercial operational controls.
10. Path/HTML trust boundaries require enforcement before exposing the Python helpers through FastAPI to untrusted callers.

## 11. Readiness verdict

**Production readiness: NO-GO.**

**Mathematical methodology: PASS for the supplied normalized snapshot graph.**  
**Captured dataset provenance/integrity: PASS with the stated evidence-envelope and manifest exceptions.**  
**Offline analyst/CLI use: CONDITIONAL GO.** Use full, non-incremental runs; treat npm-lockfile metrics as incomplete because peers are omitted; retain the immutable snapshot and raw cache together.  
**Unattended ingestion, public API, PostgreSQL production deployment, and funding attribution integration: NO-GO until the blockers in Section 10 are closed and independently retested.**

The formulas do not need redesign. The production work is at the boundaries: complete graph construction, occurrence-safe context, reproducible evidence, atomic publication, database proof, and integration hardening.
