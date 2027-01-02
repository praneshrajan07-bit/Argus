# AGENTS.md — `argus-verify` Frontier Charter & Local Hardware / CI Offload Rule

## 1. Frontier Engineering Principles (Permanent — See `FRONTIER_CHARTER.md`)
- **Zero Artificial Lines-of-Code Limits:** There is **no limit** to total repository, file, function, or documentation LOC across this project (`ADR-021`). Optimize for real-world architectural clarity, modularity, strict typing (`mypy --strict`, `tsc --noEmit`), and zero-cycle `S0..S6` DAG purity—never artificial line compression.
- **`$300` Google Cloud Free Trial Frontier Budget (`ADR-029`):** Maximize enterprise cloud frontier capabilities inside the `$300` Google Cloud Free Trial (`<= $275` automated budget guard in `infra/gcp/main.tf`: Cloud Run v2 `1 vCPU / 2 GiB` progressive canary, native Cloud KMS `EC_SIGN_ED25519` + NIST FIPS 204 `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`, keyless Vertex AI Gemini 2.5 Flash/Pro, Cloud Storage 5-year BSA WORM + C2SP tiles, Firestore Native Free Tier, Secret Manager `ARGUS_VAULT_KEK_HEX` escrow, Artifact Registry `0.5 GB` free + 5-version cleanup, Firebase Hosting Free Tier, and `50 GiB/mo` free Cloud Logging). Never provision runaway hourly resources (GKE, Filestore, Cloud SQL/Spanner/AlloyDB, Redis, Cloud NAT, Cloud KMS HSM, Vertex GPUs). Legacy `$100` Azure Bicep (`ADR-022`) stays tested in `infra/azure/`.
- **Enterprise Real-World UI Craft (`ADR-023`, `DESIGN.md`):** The frontend product (`web/` — React 19 + TypeScript + Vite) must deliver real-world tier-1 AML Graph Forensics & Tri-Pane SAR Workbench craft alongside air-gapped archival workpaper exports (`argus_verify/ui/`).

## 2. Local Machine Policy (14 GB RAM / NVIDIA RTX 3050 Laptop)
This repository is developed on a **14 GB RAM / NVIDIA RTX 3050** gaming laptop. **Do NOT run heavy CI/CD or resource-intensive workloads locally.** All heavy verification and release jobs MUST run in **GitHub Actions** (`.github/workflows/test.yml`, `.github/workflows/release-and-deploy.yml`).

### Prohibited Locally (Run in GitHub Actions Only)
- Full `pytest tests/` runs and full-repo `--cov=argus_verify` coverage runs.
- Full `scripts/mutation_gate.py` sweeps (or `--workers > 2`).
- Local Docker / OCI builds, Harbor container runs, headless Playwright suites, or full `FinBench` / `AMLworld` benchmark sweeps.
- Full release wheel/provenance/deployment CI/CD pipelines.

### Allowed Locally (Fast Targeted Checks Only)
- Targeted lint & strict typing on modified files: `ruff check <changed_files>`, `mypy --strict <changed_files>`, and `npx tsc --noEmit` in `web/`.
- Targeted unit tests for edited behavior only (no `--cov`): `pytest tests/<file>.py::<test> -q`.
- Fast static guards: `python -B scripts/pre_commit_guard.py --files <changed> --skip-tools`, `python -B scripts/generate_sbom.py --check`, `python -B scripts/verify_deployment.py --audit-iac`.
- Optional 1–3 targeted mutant checks (`python -B scripts/mutation_gate.py --workers 1 --only MXX`) only when editing a specific mutant invariant.

## 3. Anti-Hang, ASGI Streaming & Async Watchdog Law (Permanent — See `.agents/rules/anti-hang-and-async-watchdog.md`)
- **Mandatory `NotificationTimeoutSeconds`:** Every non-daemon `run_command` MUST specify `NotificationTimeoutSeconds` (`15`–`30`s for diagnostics/probes, `45`–`90`s for targeted pytest/builds/commits).
- **OS-Level Watchdog + Unbuffered I/O:** Run ad-hoc Python async/streaming probes with `python -B -u` and `faulthandler.dump_traceback_later(30, exit=True)`, and wrap async HTTP/stream awaits in `asyncio.timeout(...)`.
- **ASGI 3.0 Body-Replay Law (`M341`):** Pure-ASGI middleware replaying a buffered request body MUST deliver `http.request` once and then suspend on `await raw_receive()` / `response_finished.wait()` — NEVER synchronously loop `{"type": "http.request", "body": b"", "more_body": False}` (which livelocks Starlette `StreamingResponse.listen_for_disconnect`).
- **Event-Loop-Native Streaming:** Stream worker threads via `asyncio.Queue` + `loop.call_soon_threadsafe(...)` with explicit per-chunk `asyncio.timeout(...)` and `finally:` disconnect cancellation — never uninterruptible `asyncio.to_thread(queue.Queue.get)` and never swallow `asyncio.CancelledError`.

See `CLAUDE.md` and `FRONTIER_CHARTER.md` for full architectural invariants (4-dep core verifier SDK purity, zero-LLM deterministic verification, strict `LF`).
