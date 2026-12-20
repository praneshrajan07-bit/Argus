# `FRONTIER_CHARTER.md` — ARGUS Permanent Frontier Engineering Principles & $100 Azure Budget Constitution

> **Status:** Permanent Governing Charter (`ADR-021`, `ADR-022`, `ADR-023`) · **Applies To:** Entire repository (`argus_verify/`, `web/`, `infra/azure/`, `scripts/`, `tests/`, `benchmarks/`, `.github/workflows/`, and all agent rules)

---

## 1. Zero Artificial Lines-of-Code (LOC) or Feature-Richness Ceilings

ARGUS (`argus-verify` + Enterprise Web Workbench + Azure Cloud Stack) is engineered to reach the **highest real-world frontier in autonomous AML graph forensics and proof-carrying financial compliance**. Artificial code-size austerity is permanently abolished:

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

## 2. The $100 Azure Free Trial Frontier FinOps Envelope

Within a **$100.00 Azure Free Trial / Azure Credit** account, ARGUS deploys **every real-world enterprise frontier service that fits safely under $95.00** (leaving a mandatory `$5.00` safety buffer below `$100.00`). Artificial `$0.00/mo` ("Zero-Burn") austerity that disables observability, persistence, hardware/vault key custody, or live AI investigation is replaced by a **two-profile Bicep architecture** (`frontier-100usd` default, `always-free` fallback, `ADR-022`):

| Azure Resource | `frontier-100usd` Configuration | Monthly Cost Estimate | Hard FinOps Safety Guardrail |
| :--- | :--- | :---: | :--- |
| **Azure Static Web Apps** | Hosts compiled `web/` React 19 + TS Interactive Graph Forensics Workbench + archival `/inspector/*` & `/llms.txt` (`Free` SKU, 100 GB bandwidth, global TLS) | `$0.00` | Upgradeable to `Standard` (`$9/mo`) only via explicit parameter |
| **Azure Cosmos DB** | `enableFreeTier: true` (`1,000 RU/s`, `25 GB` SSD) for persistent Alert Queues, Graph Snapshots & Case Lineage | `$0.00` | Hard-capped `totalThroughputLimit: 1000` (zero autoscale surprises) |
| **Azure Monitor Log Analytics + Application Insights** | Full container telemetry, latency histograms & error diagnostics (BSA `31 U.S.C. § 5318(g)(2)` zero-PII redacted) | `$0.00` | Hard-capped `dailyQuotaGb: 0.15` (`4.5 GB/mo <= 5 GB/mo` free grant) |
| **Azure Container Apps (Consumption)** | `1.0 vCPU / 2.0 GiB RAM`, `activeRevisionsMode: 'Multiple'` (blue/green traffic splitting), `maxReplicas: 5`, persistent `/var/lib/argus` Azure Files mount | `$0.00 – $10.00` | First `180k vCPU-s` + `360k GiB-s` + `2M` requests free every month; `minReplicas` configurable (`0` or `1`) |
| **Azure Storage (`Standard_LRS`)** | Blob WORM Immutability Vault (`argus-worm-bundles`, `argus-c2sp-tiles`) + Azure Files (`argus-state`) for crash-consistent WAL & bundles | `~$0.50 – $1.50` | `Standard_LRS` only; `allowBlobPublicAccess: false`, `TLS1_2` minimum |
| **Azure Key Vault (`Standard`, RBAC)** | User-Assigned Managed Identity cryptographic signing (`azkv://`) & secret custody (zero raw private key PEMs in env vars) | `~$0.10 – $1.00` | Pay-per-operation (`$0.03 / 10k` ops); **Managed HSM (`$3.20/hr`) forbidden** |
| **Azure AI Foundry / Azure OpenAI** | `GlobalStandard` serverless pay-per-token `gpt-4.1-mini` (`$0.40/1M` in, `$1.60/1M` out) / `gpt-4.1` powering live Untrusted Proposer -> Z3 Verification loop | `~$5.00 – $25.00` *(usage-driven)* | Pay-per-token `GlobalStandard` only; **Provisioned Throughput (PTUs) & idle fine-tune hosting forbidden** |
| **Azure Cost Management Budget** | `Microsoft.Consumption/budgets` hard ceiling | **`<= $95.00` cap** | Alerts at `50%`, `80%`, `90%` (forecasted), and `100%` of `budgetAmountUsd <= 100` |

### Permanently Forbidden Runaway Hourly Services (Never Allowed Under $100 Budget)
Machine-enforced by `scripts/verify_deployment.py --audit-iac`:
- Azure Kubernetes Service (`Microsoft.ContainerService/managedClusters`)
- Azure NAT Gateway (`Microsoft.Network/natGateways`)
- Azure Cache for Redis (`Microsoft.Cache/redis`)
- Azure SQL Server provisioned tiers (`Microsoft.Sql/servers`)
- Azure Container Registry (`Microsoft.ContainerRegistry/registries` — use free `ghcr.io` with SLSA v1.0 attestations)
- Azure Managed HSM (`Microsoft.KeyVault/managedHSMs` — ~$3.20/hr)
- Azure OpenAI Provisioned Throughput Units (`ProvisionedThroughput` / `GlobalProvisionedManaged`)
- Uncapped Log Analytics Workspaces lacking `dailyQuotaGb` (`<= 0.16`)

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
