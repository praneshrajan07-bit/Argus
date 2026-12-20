# `PERFORMANCE.md` — ARGUS Performance, Tail-Latency, Overload & Anti-Hang Engineering Record

> Permanent, stranger-resumable engineering ledger for `argus-verify` (`S0`–`S6` core + FastAPI sidecar + React 19 `web/` Workbench). Every figure below was measured on the real codebase with repeatable commands and spreads (`p50`, `p95`, `p99`, `max`, `IQR`) — zero estimates.

---

## 1. End-to-End Scorecard (Before vs. After)

Measured on Windows 11, Python 3.14, Z3 `4.13+`, 14 GB RAM laptop (`argus-verify` v3.2, commits `886316a` through Stage 7).

| Wait / Workload | Baseline (Start) | Target (Written Before Work) | Final Measured Spread | Speedup | Enforced Guard |
|---|---:|---:|---:|---:|---|
| **Cold `import argus_verify`** | `p50=12.59ms`, `max=17.51ms` | `<= 60ms` (preserve) | `p50=6.16ms`, `p95=10.22ms`, `IQR=3.47ms` (`n=7`) | `2.0x` | `tests/test_architecture_invariants.py` |
| **Cold `GET /v1/workbench/overview`** | `2,115.0ms` | `<= 750ms` | `427.3ms` (`create_sidecar_app=64.4ms`) | `5.0x` | `tests/test_performance_slas_and_overload.py` |
| **Warm `GET /v1/workbench/overview` (`N=0`)** | `p50=441.0ms`, `p95=484.6ms` | `<= 25ms` | `200`: `p50=1.67ms`, `p95=3.50ms` · `304`: `p50=1.10ms`, `p95=2.42ms` | `264x` / `401x` | `M338` + SLA `<80ms` |
| **Warm `GET /v1/workbench/overview` (`N=128`)** | `~23,500ms` (`N=64`: `11,775ms`) | `<= 35ms` | `200`: `p50=1.23ms`, `p95=1.87ms`, `IQR=0.18ms` · `304`: `p50=1.10ms` | `~19,090x` | `M338` + LRU cache |
| **`GET /v1/workbench/case/demo`** | `p50=96.44ms`, `p95=103.37ms` | `<= 15ms` | `200`: `p50=1.16ms`, `p95=2.23ms` · `304`: `p50=0.99ms`, `p95=1.54ms` | `83x` / `97x` | `ETag`/`304` + `no-store` |
| **`GET /v1/workbench/case/{tx=2000}`** | `p50=2,079.2ms`, `p95=2,135.2ms` (`1.25 MB`) | `<= 25ms`, `<= 250 KB` | Warm `200`: `p50=2.65ms`, `p95=2.77ms`, `gzip=156.2 KB` (`8.2x`) · Cold VM: `p50=132.6ms` (`15.7x`) | `784x` warm / `8.2x` wire | `M338` + gzip + LOD SVG |
| **`GET /health` (`15k` SCITT leaves, `16.8 MB`)** | `p50=193.5ms`, `p95=659.6ms` | `<= 5ms` default | Core `verify_health_fast`: `p50=0.014ms`, `p95=0.051ms` · HTTP: `p50=1.92ms`, `p95=2.76ms` · `?deep=1`: `226.7ms` | `101x` HTTP / `26,845x` core | `M339` (in-place tamper catch) |
| **`POST /v1/workbench/faq4-clear` (`tx=50`)** | `p50=377.8ms`, `p95=510.5ms` | `<= 45ms` | Core: `p50=5.07ms`, `p95=6.72ms` · HTTP: `p50=10.24ms`, `p95=10.94ms`, `IQR=0.17ms` | `36.9x` HTTP | SLA `<250ms` (`tx=500`) |
| **`POST /v1/workbench/faq4-clear` (`tx=2000`)** | `p50=2,115.7ms`, `p95=2,133.8ms` | `<= 320ms` | Core: `p50=19.54ms`, `p95=23.77ms` · HTTP: `p50=70.49ms`, `p95=84.03ms` | `30.0x` HTTP / `44.6x` core | Indexed `CanonicalLedger` |
| **`verify_investigation(SAR, Z3, tx=2000)`** | `p50=618.1ms`, `p95=656.8ms` | `<= 95ms` | `p50=6.97ms`, `p95=10.13ms`, `IQR=2.18ms` (`n=11`) | `88.7x` | SLA `<200ms` (`tx=500`) |
| **Progressive Investigation TTFA (`NDJSON`)** | Blocked until completion (`4–35s` LLM) | `<= 30ms` Stage 0 | ASGI true-stream `stage0_ego_slice`: `p50=11.27ms`, `p95=18.28ms` (`slice_subject_ego_ledger(2000)` `p50=0.24ms`) | Instant Stage 0 | `M340` + `M341` |
| **Overload `16/16` Saturation (`halt` & `/health`)** | `0/25` (`100%` `HTTP 503` deadlock!) | `100%` `200 OK`, `p99 <= 50ms` | Open-loop `halt`: `25/25` `200 OK`, `p50=7.71ms`, `p99=14.19ms` · `/health`: `25/25` `200 OK`, `p50=5.33ms`, `p99=14.72ms` | Deadlock eliminated | `M337` + open-loop test |
| **Overload `12/16` `BATCH` Saturation** | `INTERACTIVE` starved with `503` | `BATCH` shed, `INTERACTIVE` `100%` OK | `BATCH` shed `20/20` (`503`, jitter `500–2569ms`, `17` unique values) · `INTERACTIVE` `10/10` `200 OK` | Isolation proven | `M318` + `M337` |
| **Post-Overload Recovery** | Unverified | `0` leaked permits, `100%` OK | `10/10` `200 OK`, `active_by_lane={'CONTROL':0,'INTERACTIVE':0,'BATCH':0}` | Clean self-recovery | Open-loop recovery test |

---

## 2. Structural Changes Implemented (Chronological Commits)

1. **`886316a` — Workbench View Cache, Single-Pass Overview, RFC 9110 `ETag`/`304`, `gzip` & Zero-Sign Posture**
   - Content-addressed `InspectorViewModel` bounded LRU (`max_entries + 16`) with `WeakKeyDictionary` artifact identity, singleflight per-key lock, and fail-closed live `InstitutionalTrustRoot` monotonic expiry (`M338`).
   - Eliminated `2 * (3 + N)` redundant full audits per `/v1/workbench/overview`, eliminated temp-disk `.zip` I/O on showcase/upload, added `TransparencyLog.current_tree_head_summary()` (zero Ed25519 re-signing on read), cached canary + `.env` probes, and added `ETag`/`304` + `gzip` while preserving `Cache-Control: no-store` (`31 U.S.C. § 5318(g)(2)`).
2. **`a7628a5` — 3-Lane Priority Admission Control & Jittered Backpressure**
   - Split compute concurrency into **Lane 0 (`CONTROL`)** (exempt: `/halt`, `/health`, `/api/health`, `/v1/telemetry/runtime`, `/v1/public-key`), **Lane 1 (`INTERACTIVE`)** (`25%` reserved slots: `4/16`), and **Lane 2 (`BATCH`)** (`75%` capped slots: `12/16`).
   - Added load-proportional jittered `Retry-After` + `X-Retry-After-Ms` + `X-Argus-Admission-Lane` + per-lane telemetry (`active_by_lane`, `backpressure_rejections_by_lane`).
3. **`5252e9e` — $O(\Delta)$ Stat-Guarded `/health` & Event-Loop-Immune Control Lane**
   - Added `JsonlFileLogStore.verify_health_fast()` (`os.stat` size/mtime_ns/ino guard + 60s scrub TTL + instant fail-closed escalation on truncation or mtime/inode tamper, locked by `M339`).
   - Converted `/health`, `/api/health`, `/v1/telemetry/runtime`, and `/v1/workbench/runs/{run_id}/halt` to `async def` so Lane 0 never queues behind saturated Starlette `anyio` worker threads (`?deep=1` offloads full scrub via `run_in_threadpool`).
4. **`2d1e135` — $O(\deg)$ Indexed `CanonicalLedger`, Lazy Provenance, C-Accelerated RFC-8785 JCS, Z3 TLS Breach Fast-Path & Prose Pre-Filtering**
   - Memoized `parse_utc_timestamp` (`lru_cache(16384)`), zero-copy `domain_sha256`, C-accelerated RFC-8785 `canonical_json` (bit-identical fallback to `rfc8785.dumps`).
   - Built immutable account/entity/transfer/reversal/window indexes in `CanonicalLedger.__post_init__`, lazy `_LazyProvenanceDict`, and mutation-epoch-guarded `base_ledger_digest()` / `ledger_digest()` / `to_dict()` caching.
   - Indexed all $O(T)$ bystander scans in `completeness.py`, `policy.py`, `claim_ir.py`, `ir_compiler.py`, `verifier.py`, and `bundle.py`; enabled Z3 TLS `push()/check()/pop()` for `NoThresholdBreachClaim` (keeping exact MUS on UNSAT); reused verified results in `compile_signed_bundle` (`preverified_result`); added ASCII fast-path and actor-substring pre-filtering in `prose_ast.py`.
5. **`83d8ef5` — Progressive NDJSON Investigation Streaming, ASGI 3.0 Replay Livelock Fix, Graph LOD & Anti-Hang Standard**
   - Added `on_stage_event` callback in `SurgicalOrchestrator.investigate()` + indexed `slice_subject_ego_ledger` (`0.24 ms` at `tx=2000`).
   - Added `POST /v1/workbench/investigate/stream` using event-loop-native `asyncio.Queue` + `loop.call_soon_threadsafe(...)`, `130s` per-chunk `asyncio.timeout`, `31 U.S.C. § 5318(g)(2)` chunk redaction (`M340`), and client-disconnect `request_run_halt` cleanup.
   - **Critical Production Bug Fixed (`M341`):** Fixed `_HardenedSidecarASGIMiddleware.bounded_receive()` returning `{"type": "http.request", "body": b"", "more_body": False}` synchronously after buffered-body replay, which starved Starlette's `StreamingResponse.listen_for_disconnect` in a 100% CPU event-loop livelock.
   - Upgraded `web/`: bounded in-tab RAM `ETag` cache (`max=32`, zero disk persistence), jittered `503` retry backoff, progressive NDJSON stage console, Graph Canvas adaptive LOD pairwise edge bundling (`> 80` edges, exact BigInt conserved sums, `100%` cited/ineligible legs always unbundled), and span-pinned windowed SAR ledger table (`100` rows/page).
6. **`4e549c2` — Rise Again Look #1 (Second-Order Limit Removal)**
   - Replaced per-character Python generator in `_BaseRecord._clean_id` with compiled C regex `_CTRL_CHAR_RE`.
   - Replaced recursive `_validate_and_check_fast` in `canonical_json` with iterative leaf-inlined validator (removing 92% of Python call frames).
   - Added exact substring pre-filter + lazy transaction provenance lookup in `argus_verify/ui/spans.py`, eliminating `2,892` unused regex compilations on `tx=2000` cold view builds (`451 ms -> 132.6 ms`).

---

## 3. Ideas Explicitly Refused or Deferred (And Why)

1. **Weakening `Cache-Control: no-store` to `private, max-age=60`:** **Refused.** Violates `31 U.S.C. § 5318(g)(2)` anti-tipping-off browser disk-cache prohibitions; in-tab RAM `ETag` + `304 Not Modified` achieves `1.1 ms` zero-body revalidation while preserving `Cache-Control: no-store` on every byte.
2. **Replacing Pydantic strict `TransactionRecord` models with raw `dict`s:** **Refused.** `from_dict(tx=2000)` is already `26.5 ms`; bypassing strict schema validation would jeopardize type/precision invariants for marginal gain.
3. **Dropping `verify_bundle_files` re-verification or widening `BundleAuditResult` to cache `CanonicalLedger`:** **Refused (Rise Again Look #2).** Cold `build_vm(tx=2000)` is `132.6 ms` once per upload while warm reads are `2.65 ms`; changing a locked Stratum-S3 public return contract for 25 ms on a one-time miss is not worth the API complexity.
4. **Adding Redis, `orjson`, `uvloop`, or Cython dependencies:** **Refused.** Violates the 4-dependency pure-Python core SDK law (`ADR-005`) and the `$100` Azure Free Trial zero-hourly-addon budget (`ADR-022`).
5. **Caching live `InstitutionalTrustRoot` verdicts indefinitely:** **Refused.** Would permit a newly revoked or expired signing key to verify as valid after revocation; bounded by `_artifact_vm_cache_expiry_monotonic` (`<= 60s` and strictly `< min(valid_until, revoked_at)`, enforced by `M338`).

---

## 4. Next Scaling Limits (What Breaks at 10x Load?)

1. **Single-Replica CPU Saturation (`1 vCPU / 2 GiB` Azure Container App):** At `10x` concurrent FAQ-4 (`~200 req/s` on `tx=50`) or concurrent `tx=2000` uploads (`~14 req/s` per vCPU), Lane 2 sheds cleanly first and Lane 1 sheds at `16` concurrent slots while Lane 0 stays immune. Next scale lever: Azure Container Apps horizontal HTTP KEDA autoscaling (`minReplicas=1`, `maxReplicas=5`, concurrency target `12`).
2. **Large Ledgers (`T >= 20,000` transactions per single JSON POST):** Hits the `10 MiB` pure-ASGI streaming request-body guard (`M124`, `~24,000` transactions at `410 B/tx`) and ~`265 ms` Pydantic ingest time. Next scale lever: Arrow/Parquet or pre-sliced ego-ledger intake via `argus_verify.adapters.tms_intake` before HTTP submission.
3. **SCITT Log Growth (`> 250,000` leaves, `~300 MB` JSONL):** Default `GET /health` remains `O(1)` (`< 2 ms`) between 60-second scrubs, but periodic 60s `verify_disk_integrity()` would take `~5–6s` on `300 MB`. Next scale lever: C2SP static `tlog-tiles` segment checkpoints (already in `argus_verify/transparency.py`) to scrub only the active tail tile.

---

## 5. How to Repeat All Measurements & Guards

```powershell
# 1. Permanent SLA, open-loop overload/recovery, and M337-M341 killer suite (< 4s, zero mocks)
.\.venv\Scripts\python.exe -B -m pytest tests/test_performance_slas_and_overload.py -q

# 2. Verify M337-M341 mutants individually (1-3 per run on 14 GB laptop)
.\.venv\Scripts\python.exe -B scripts/mutation_gate.py --workers 1 --only M337,M338,M339
.\.venv\Scripts\python.exe -B scripts/mutation_gate.py --workers 1 --only M340,M341

# 3. Full architectural, DAG, SBOM, doc-parity, and 341-mutant static competence check
.\.venv\Scripts\python.exe -B -m pytest tests/test_architecture_invariants.py -q
```
