# `FRONTIER_CHARTER.md` — ARGUS Permanent Frontier Engineering Principles & $300 Google Cloud Budget Constitution

> **Status:** Permanent Governing Charter (`ADR-021`, `ADR-022`, `ADR-023`, `ADR-029`) · **Applies To:** Entire repository (`argus_verify/`, `web/`, `infra/gcp/`, `infra/azure/`, `scripts/`, `tests/`, `benchmarks/`, `.github/workflows/`, and all agent rules)

---

## 1. Zero Artificial Lines-of-Code (LOC) or Feature-Richness Ceilings

ARGUS (`argus-verify` + Enterprise Web Workbench + Google Cloud Frontier Stack) is engineered to reach the **highest real-world frontier in autonomous AML graph forensics and proof-carrying financial compliance**. Artificial code-size austerity is permanently abolished:

1. **No Repository, File, Function, or Documentation LOC Caps:**
   - There is **no limit** to total project lines of code, module count, frontend component depth, or documentation completeness.
   - Former artificial caps (`CLAUDE_MD_MAX_LINES = 79`, `MAX_FUNCTION_LOC = 600`, `kernel.py < 500`, `_cmd_verify < 200`) are **permanently retired** (`ADR-021`).
2. **Real Engineering Quality Replaces Arbitrary Line Counters:**
   - Codebase health is enforced by **structural correctness**, not line counting:
     - Strictly acyclic Stratum `S0`–`S6` dependency DAG (`0` Tarjan SCCs > 1, `0` upward imports across `argus_verify/`).
     - Strict static typing (`mypy --strict = 0` in Python; `tsc --noEmit` strict mode in TypeScript).
     - Zero mocks in `tests/`, `>= 90%` diff & per-module coverage in CI, `100%` compliance mutation kill rate, and strict `LF` (`\n`) line endings.
     - Single-responsibility domain cohesion: split code when it improves clarity, testability, or ownership—never to game a line counter.

---

## 2. The $300 Google Cloud Free Trial Frontier-to-Transcendence Envelope (`ADR-029`)

Following retirement of the expired `$100` Azure Free Trial (`ADR-022`, whose Bicep IaC and multi-cloud adapters remain tested for portability), ARGUS runs primarily on a **$300.00 Google Cloud Free Trial** (`infra/gcp/main.tf`, `gcp-frontier-300usd` default with `gcp-always-free` fallback), hard-guarded beneath **`$275.00 USD`** (INR-equivalent billing guard leaving a mandatory `$25.00` safety buffer):

| Google Cloud Resource | `gcp-frontier-300usd` Configuration | Monthly Cost Estimate | Hard FinOps Safety Guardrail |
| :--- | :--- | :---: | :--- |
| **Firebase Hosting** | Hosts offline Pyodide Browser Report Checker (`P6`) + Glass Proof Inspector & `/llms.txt` (single-source `firebase.json` CSP3 + SHA-384 SRI) | `$0.00` | `10 GB` storage + `10 GB/mo` transfer FREE tier |
| **Cloud Run v2** (`us-central1`) | `1.0 vCPU / 2.0 GiB`, `min_instance_count = 0` (`1` opt-in), `max_instance_count = 5`, `cpu_idle = true`, progressive `0%` Dark Shadow -> `10%` Canary -> `100%` + `< 2s` warm rollback | `$0.00 – $12.00` | First `2M` req + `180k vCPU-s` + `360k GiB-s` FREE/mo; `max_instance_count <= 5` |
| **Artifact Registry** (`us-central1`) | Regional Docker mirror of exact loopback-verified GHCR `@sha256` digests | `$0.00 – $0.10` | `0.5 GB` Always Free + mandatory `5`-digest `cleanup_policies` |
| **Google Cloud KMS (`SOFTWARE`)** | Native Split-Custody Post-Quantum Hybrid **`EC_SIGN_ED25519` + NIST FIPS 204 `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`** (`gcpkms://`, zero private keys in RAM) | `~$0.15 – $0.50` | `$0.06/key/mo` + `$0.03/10k` ops; **Cloud HSM (`protection_level = "HSM"`) forbidden** |
| **Google Secret Manager** | Out-of-band escrowed 256-bit `ARGUS_VAULT_KEK_HEX` (`EXTERNAL_ENV_KEK_ZERO_DISK_KEY`) + optional role tokens | `$0.00 – $0.12` | First `6` active secret versions FREE/mo |
| **Cloud Storage (`STANDARD`, Regional)** | Private 5-Year BSA WORM Vault (`argus-worm-bundles`, `1825`-day retention, atomic `ifGenerationMatch=0`) + C2SP `tlog-tiles` | `~$0.05 – $0.50` | `uniform_bucket_level_access = true`, `public_access_prevention = "enforced"` |
| **Firestore Native Mode** (`us-central1`) | Durable Alert Queues & Case Lineage (zero fragile GCS FUSE POSIX locks) | `$0.00` | `1 GiB` + `50k` reads/day + `20k` writes/day Always Free |
| **Vertex AI Gemini** | Keyless Service Account serverless pay-per-token `gemini-2.5-flash` (`$0.30/1M` in, `$2.50/1M` out) / `gemini-2.5-pro` inside `SurgicalOrchestrator` CaMeL | `~$2.00 – $25.00` *(usage-driven)* | Pay-per-token + `ARGUS_MAX_DAILY_LLM_SPEND_USD=5.00` (`SG-07`); **GPUs / Dedicated Endpoints forbidden** |
| **Cloud Logging, Monitoring & Billing Budget** | Zero-PII 30-day logs (`50 GiB/mo` free), `3` symptom alerts (`5xx`, P95 latency, scaling saturation), `google_billing_budget` guard | **`<= $275.00` cap** | Thresholds at `25%`, `50%`, `75%`, `90%` (forecasted), `100%` (`<= $300` hard cap) |

### Permanently Forbidden Runaway Hourly GCP & Azure Services (`--audit-iac` + `M145` + `M500`)
- **GCP:** GKE (`google_container_cluster`), Cloud Filestore (`google_filestore_instance`), Cloud SQL/Spanner/AlloyDB, Memorystore Redis/Memcached, Cloud NAT, VPC Access Connectors, Cloud KMS Hardware HSM (`HSM`/`EXTERNAL`), and Vertex AI Dedicated GPU Endpoints.
- **Azure (Legacy Multi-Cloud Archive `ADR-022`):** AKS, NAT Gateway, Redis, Azure SQL, ACR, Managed HSM, AI PTUs, and uncapped Log Analytics.

*(Historical `$100` Azure Free Trial `infra/azure/main.bicep` FinOps specification preserved in `ADR-022`.)*

---

## 3. Enterprise Real-World Product & UI Craft Mandate (`ADR-023`)

ARGUS must **never** look or feel like a toy HTML demo page. Its visual craft and interactive ergonomics must stand alongside tier-1 real-world financial forensics and engineering platforms (**Palantir Foundry, Chainalysis Reactor, Sardine, Unit21, and Linear**):

1. **Dual-Tier Architecture — Interactive Enterprise Workbench + Air-Gapped Regulatory Workpaper:**
   - **Primary Product Surface (`web/` — React 19 + TypeScript + Vite):** Multi-workspace tri-pane enterprise application featuring:
     - Collapsible Navigation Rail + `Cmd+K` Global Forensic Command Palette.
     - **Alert Queue & 30-Day BSA Triage Command Center (`pi_QUEUE` + FinCEN FAQ-4 Zero-Token Clearance).**
     - **Interactive Multi-Hop Graph Forensics Canvas:** Pan/zoom entity-account-wallet flow graph with conserved `Decimal` volume-weighted edges, structuring/layering cycle spotlighting, node risk inspector, and a bottom **Chronological Timeline Scrubber**.
     - **Live Autonomous AI Investigator & Z3 Verification Studio:** Streams the Untrusted Proposer -> `pi_TRACE` -> Z3 `QF_LIA` MUS -> Self-Healing Repair (`Pass@1 -> Pass@2`) pipeline live against Azure AI Foundry or deterministic local engines.
     - **Tri-Pane Defractor SAR Workbench & MLRO Sign-Off Studio:** Synchronized `5W+H` bound spans <-> Interactive Graph/Ledger rows <-> Lean-style Proof-Goal & Cyrus Omar `TypedHole` sign-off with Separation-of-Duties guard, Rev-to-Rev diff, FinCEN XML 2.0 / UNODC goAML 5.0 / MRM Dossier export, and native **9-Domain Browser `SubtleCrypto`** signature verification.
     - **Canary Precision, Below-the-Line Policy Simulator & `SR 26-2` Drift Observatory.**
   - **Archival Air-Gapped Surface (`argus_verify/ui/` — `--export-workpaper` & `/inspector/{id}/md`):** Preserves 100% offline No-JS printable workpapers and OWASP LLM01 CSPRNG 128-bit Spotlighting Markdown for regulated OCC/FinCEN/MRM examiners, upgraded with refined modular typography and crisp executive visual hierarchy.
2. **Design System Freedom Paired With Forensic Honesty:**
   - Former artificial CSS handcuffs (`<= 3` font sizes, banned `600`/`700` bold weights, banned subtle `box-shadow` depth, banned `border-radius > 2px`, banned purposeful transitions/animations, banned React/TypeScript build pipelines) are **permanently retired**.
   - **Forensic Honesty Laws remain non-negotiable:** Zero unverified green badges, 4-State Anti-Gaslighting Verdict Lattice (`TAMPERED_OR_FAILED`, `MLRO_HOLE_OPEN`, `VERIFIED_PENDING_REVIEW`, `VERIFIED_MLRO_APPROVED`), `tabular-nums` alignment on all monetary/timestamp/hex values, WCAG 2.2 AA/AAA contrast, non-color iconography + border geometry, zero external CDN requests (self-hosted fonts & bundled assets under strict W3C CSP3), zero fake keyless browser "Approve" buttons, and zero `31 U.S.C. § 5318(g)(2)` salt leaks.

---

## 4. Non-Negotiable Scientific, Cryptographic & Hardware Invariants (Never Compromised)

Removing artificial LOC, UI, and `$0.00` cloud caps NEVER relaxes mathematical or hardware safety:

1. **Zero-LLM Deterministic Verification Core (`argus_verify/`):** All untrusted LLM/AI proposers remain strictly isolated behind `argus_verify/llm_adapter.py` (socket-pinned anti-SSRF, zero redirects, duplicate-key/float rejection, `(case_id, subject_id)` binding). The 7-Morphism kernel (`pi_QUEUE`, `pi_INTAKE`, `pi_SETTLE`, `pi_SQL`, `pi_TRACE`, `pi_Z3`, `pi_IR`, `pi_COSE`) executes deterministically with exact `Decimal` arithmetic (`0` binary floats), RFC 8785 JCS, and fail-closed verification.
2. **4-Dep Core SDK Purity (`pip install argus-verify`):** `[project].dependencies` in `pyproject.toml` remains strictly `["cryptography>=43.0.0", "pydantic>=2.9.0", "rfc8785>=0.1.4", "tzdata>=2024.1"]` so air-gapped bank VPCs and examiners can install the bare verifier kernel anywhere; optional extras (`[smt]`, `[sidecar]`) and the standalone `web/` frontend workspace carry zero restrictions on UI/cloud ecosystem richness.
3. **Permanent Local Hardware Protection (14 GB RAM / NVIDIA RTX 3050 Laptop):** Heavy workloads (full `pytest tests/` + `--cov`, full `scripts/mutation_gate.py` sweep, Docker/OCI builds, full Vite/Playwright CI verification, and Azure CD) ALWAYS execute in **GitHub Actions** (`.github/workflows/`). Locally, run ONLY fast targeted lint, type checks, static guards, and single-file targeted unit tests.
