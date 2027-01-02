# `OPERATIONS.md` — 3 a.m. Operator Runbook & Recovery Manual (`argus-verify` 3.0.0)

> **Audience:** An exhausted operator woken at 3 a.m. who has never touched this subsystem before, or an independent examiner rebuilding everything from scratch on a clean machine.
> **Core Rule:** Never guess, never print secrets or customer PII (`31 U.S.C. § 5318(g)(2)`), and never weaken a gate to pass an incident.

---

## 0. Emergency Memory Items — Quick Reference Handbook (QRH: Read First at 3 a.m.)

**STOP HARM BEFORE YOU DIAGNOSE.** Anyone with any authenticated role (`proposer`, `examiner`, `mlro`, `vault_admin`) may declare an incident and freeze mutations in `< 2s` with zero blame and without knowing the root cause.

1. **STOP THE BLEEDING (`< 2s` — automatically latches `_EMERGENCY_HALT_LATCH.json` + Evidence Preservation Freeze and captures live SCITT tree head):**
   - **Mounted/local enclave CLI** *(use pseudonymous `entity_id` in `--harmed`, NEVER raw customer legal names/PII)*:
     ```bash
     python -B scripts/ops_control.py incident-declare --state-dir <STATE_DIR> --actor <YOUR_ID> \
       --severity SEV-1 --symptom "<OBSERVED_HARM>" --harmed "<PSEUDONYMOUS_ENTITY_OR_COHORT>" \
       --first-harm-utc <FIRST_HARM_UTC>
     ```
   - **Live Sidecar HTTP (`POST /v1/incidents/declare` or Topbar `Declare Incident` / `Ctrl+K -> Mayday`):** freezes mutating/LLM/MCP/disclosure/vault-shredding routes with `HTTP 503` while keeping `/health` & read-only `/v1/verify` alive.
2. **CONTAIN & ACCOUNT FOR EVERY AFFECTED PERSON (`PAR` + Quarantine — auto-scans `<STATE_DIR>/bundles/*.zip`):**
   ```bash
   python -B scripts/ops_control.py incident-par --state-dir <STATE_DIR> --incident-id <INC-ID> \
     --start-utc <WINDOW_START_UTC> --stop-utc <WINDOW_STOP_UTC> --quarantine --actor <YOUR_ID>
   ```
   Confirm `"total_bundles_in_dir" > 0` in the JSON output! *(If a live cloud deployment caused HTTP 5xx or restarts, flip traffic back to warm LKG immediately via `python -B scripts/ops_control.py rollback --cloud gcp --project argus-verify-prod --allow-halted`.)*
3. **NEVER CLOSE UNTIL ALL 5 COLD-EMBER GATES PASS:** (1) Every PAR person remediated (`RESTRICTION_LIFTED_AND_NOTIFIED`, `SUPERSEDED_UNFILED` with `--replacement-bundle-id`, `CORRECTED_FINCEN_ITEM_1B` with `--item-1b-sha256`, or `REVERIFIED_SOUND_NO_HARM`), (2) `31 U.S.C. § 5318(g)(2)`-safe plain-truth `AFFECTED_CUSTOMER_NOTICE` issued, (3) `9/9` IEEE 603 safeguards + SCITT log healthy, (4) fresh restart + same-trigger re-test passed + Emergency Halt resumed via `--confirm-halt-id`, (5) preventive check ref & next drill date recorded via `incident-resume-and-close`.

---

## 1. Live System Map (Zero-Mystery Quick Reference)

| Surface | Live Resource / URL | Source of Truth |
| :--- | :--- | :--- |
| **Primary Cloud Project & Region** | Google Cloud `argus-verify-prod` (`895019285103`, `us-central1`) — `$300` GCP Frontier (`<= $275` budget guard) | `infra/gcp/main.tf` (`ADR-029`, `gcp-frontier-300usd`) |
| **Production Sidecar + Same-Origin Workbench** | Cloud Run v2 `argus-verify-api`: `https://argus-verify-api-wlzsfttmrq-uc.a.run.app` (alias `https://argus-verify-api-895019285103.us-central1.run.app`; `/health`, `/workbench`, `/inspector`, `/v1/telemetry/safeguards`) | `Dockerfile`, `infra/gcp/main.tf`, `.github/workflows/release-and-deploy.yml` |
| **Container Registry (Single-Build `@sha256`)** | `us-central1-docker.pkg.dev/argus-verify-prod/argus-verify-oci` (`0.5 GB` free + 5-digest cleanup policy) | `.github/workflows/release-and-deploy.yml` |
| **Compiler Signing Identity (Post-Quantum Hybrid)** | Google Cloud KMS `argus-verify-sovereign-ring` (`EC_SIGN_ED25519` + NIST FIPS 204 `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` -> `hybrid-ed25519-mldsa65:698a7b07d887c4fb`) | `argus_verify/kms.py`, `infra/gcp/main.tf` (zero private keys in RAM) |
| **Durable WORM & Secret Escrow** | 5-Year BSA WORM GCS `gs://argus-verify-worm-bundles-e5d503` (1825d retention, `ifGenerationMatch=0`), C2SP tiles `gs://argus-verify-c2sp-tiles-e5d503`, Firestore Native `(default)`, Secret Manager `argus-vault-kek-hex` | `argus_verify/server.py`, `argus_verify/backup.py`, `infra/gcp/main.tf` |
| **Untrusted Proposer (Keyless OAuth2)** | Vertex AI Gemini (`global/gemini-3-flash-preview`, `thinkingLevel=LOW`, `responseJsonSchema`) via `argus-sidecar-runtime` SA + `$5.00/day` fuse (`SG-07`) | `argus_verify/llm_adapter.py` |
| **Static Edge (Optional Firebase Hosting)** | `https://argus-verify-prod.web.app` (enable via `enable_firebase_hosting = true` + `GCP_FIREBASE_ENABLED=true` after one-time Firebase Console ToS) | `argus_verify/ui/showcase.py` (`firebase.json`) |
| **Operator CLI (Zero External Deps)** | `python -B scripts/ops_control.py {status,rollback,audit-oidc,cost-forecast,incident-*} --cloud {gcp,azure}` (default `--cloud gcp`) | `scripts/ops_control.py` |

---

## 2. One-Screen Triage (Run First at 3 a.m.)

```bash
python -B scripts/ops_control.py status --cloud gcp --project argus-verify-prod
```

Check four lines in the JSON output:
1. `live_health.status`: `"ok"` (healthy), `"halted"` (Vital Emergency Halt latched), or `"unreachable"`.
2. `live_health.compiler_key_id`: must remain `hybrid-ed25519-mldsa65:698a7b07d887c4fb` (Cloud KMS Split-Custody PQC) across all rollouts and rollbacks.
3. `zero_ghcr_rollback_ready`: `true` means `warm_rollback_standby_revision` is ready for instant zero-GHCR `< 2s` Cloud Run traffic-flip rollback without GitHub Actions or GHCR.
4. `live_health.safeguards_healthy`: must be `true` (`9/9` IEEE 603 interlocks passing).

---

## 3. Zero-GHCR Warm Traffic-Flip Rollback (Works Even If GitHub / GHCR Are Down)

### Option A — Direct From Any Machine With `gcloud auth login` (`< 2s` Cloud Run Traffic Shift)

```bash
# Auto-selects the warm verified LKG standby revision, shifts 100% Cloud Run traffic, and runs full verification:
python -B scripts/ops_control.py rollback --cloud gcp --project argus-verify-prod

# If Vital Emergency Halt is active, add --allow-halted so the halt stays safely latched:
python -B scripts/ops_control.py rollback --cloud gcp --project argus-verify-prod --allow-halted

# Target a specific revision explicitly:
python -B scripts/ops_control.py rollback --cloud gcp --project argus-verify-prod --to-revision argus-verify-api-<rev-suffix>
```

### Option B — Via GitHub Actions (No Local `gcloud` Needed; Skips Rebuild)

Run workflow **`argus-verify Release, SLSA Attestation & Multi-Cloud Frontier CD`** (`workflow_dispatch`) with:
- `rollback_to_revision`: `<warm-lkg-revision-name>` (skips wheel/Docker rebuilds completely)
- `allow_halted`: `true` if Emergency Halt is latched.

---

## 4. Alarm Playbooks (Exactly Three `$0.00` Cloud Monitoring Symptom Alerts)

| Alarm Name | Condition | What Users Feel | Single Immediate 3 a.m. Action |
| :--- | :--- | :--- | :--- |
| **Alarm #1 (`HTTP 5xx Surge`)** | Cloud Run `request_count (5xx) > 3` in `5m` | Verifications fail or Vital Emergency Halt (`503`) latched | Run `python -B scripts/ops_control.py status --cloud gcp --project argus-verify-prod`. If a recent rollout broke `5xx`, run `python -B scripts/ops_control.py rollback --cloud gcp --project argus-verify-prod`. If `status == "halted"`, inspect `GET /v1/telemetry/safeguards` before resuming. |
| **Alarm #2 (`Container Instance Saturation`)** | Cloud Run `instance_count >= 4` for `5m` | Saturation / traffic surge approaching `max_instance_count: 5` or `$275` budget | Run `python -B scripts/ops_control.py cost-forecast --cloud gcp` and inspect Cloud Billing. If abuse/DoS, trip Emergency Halt (Section 5) or enable Bearer auth tokens. |
| **Alarm #3 (`Startup / High Latency P95`)** | Cloud Run `request_latencies (p95) > 10s` over `5m` | Slow verifications, KMS latency, or container cold-start failure | Run `python -B scripts/ops_control.py rollback --cloud gcp --project argus-verify-prod`, then inspect Cloud Logging (`gcloud logging read 'resource.type=cloud_run_revision AND resource.labels.service_name=argus-verify-api' --project=argus-verify-prod --limit=50 --quiet`). |

---

## 5. Vital Emergency Halt & Two-Factor Resume (`SG-09`)

Stopping is always fast and frictionless; resuming requires exact `halt_id` readback + substantive rationale (`>= 16` chars, `>= 3` distinct words):

```bash
# Trip system-wide halt (freezes mutating/signing routes with 503; keeps /health & /v1/verify alive).
# Universal Blame-Free Mayday (ADR-028): ANY authenticated role (PROPOSER, EXAMINER, MLRO, VAULT_ADMIN) may trip halt!
curl -X POST https://argus-verify-api-wlzsfttmrq-uc.a.run.app/v1/admin/emergency-halt \
  -H "Authorization: Bearer ${ARGUS_ANY_ROLE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"operator_id":"oncall-responder","reason":"Investigating anomalous 5xx burst or suspected harm"}'

# Resume ONLY after root cause is resolved — MLRO or VAULT_ADMIN only (copy exact halt_id from /health):
curl -X POST https://argus-verify-api-wlzsfttmrq-uc.a.run.app/v1/admin/emergency-resume \
  -H "Authorization: Bearer ${ARGUS_MLRO_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"operator_id":"mlro-oncall","confirm_halt_id":"halt-...","reason":"Rolled back to verified LKG revision and confirmed safeguards 9/9 green"}'
```

---

## 5A. Incident Command Discipline: Settled Roles, Aloud Handover & Anti-Fixation (`ADR-028`)

- **Command Roles:** `incident_commander` (decides containment & priorities), `operations_lead` (executes one reversible change at a time), `mlro_authority` (sole authority for FinCEN Item 1b amendments, person remediation, Emergency Resume, and Cold-Ember closeout), `communications_lead` (issues `31 U.S.C. § 5318(g)(2)`-guarded notices).
- **Aloud Challenge-Readback Handover (`incident-handover` CLI or `POST /v1/incidents/{id}/handover`):** The incoming commander MUST read back the exact `confirm_incident_id` and exact current incident `status` (`DECLARED_OPEN` / `CONTAINED_INVESTIGATING` / `REMEDIATING_PAR` — note that `incident-par --quarantine` advances status from `CONTAINED_INVESTIGATING` to `REMEDIATING_PAR`, and `mlro_authority` initializes to `unassigned_pending_handover` when declared by a non-MLRO role) plus a substantive briefing (`>= 16` chars). Mismatches fail closed (`HTTP 409` / `IncidentHandoverError`):
  ```bash
  python -B scripts/ops_control.py incident-handover --state-dir <STATE_DIR> --incident-id <INC-ID> \
    --role mlro_authority --outgoing <OUTGOING_ID> --incoming <INCOMING_MLRO_ID> \
    --confirm-incident-id <INC-ID> --confirm-status <CURRENT_STATUS> \
    --briefing "Emergency halt latched, tainted bundles quarantined, transferring MLRO authority."
  ```
- **Anti-Fixation & One-Change-At-A-Time Law:**
  - Before any `REPAIR_MUTATION` action, record **at least 2 competing hypotheses**, each with an explicit **falsifying test**:
    ```bash
    python -B scripts/ops_control.py incident-hypothesis --state-dir <STATE_DIR> --incident-id <INC-ID> \
      --actor <YOUR_ID> --statement "<HYPOTHESIS_1>" --falsifying-test "<FALSIFYING_TEST_1>"
    ```
  - Execute **one action at a time** (`POST /v1/incidents/{id}/actions` or `IncidentCommanderController.propose_action`): every action requires `evidence_basis`, a `worse_than_doing_nothing_check`, and a `rollback_plan`. A second concurrent `REPAIR_MUTATION` is rejected (`CONCURRENT_REPAIR_MUTATION_FORBIDDEN`) until `complete_action` records the first action's outcome.
- **Compounding Failure Mid-Recovery (e.g., Torn SCITT JSONL Tail During Active Incident):**
  - **Do NOT release Emergency Halt or clear quarantine.** First run the strictly read-only integrity & freeze check (`incident-check-freeze`), then recover the torn SCITT tail in ONE fail-closed command (auto-discovers the highest verified `SignedTreeHead` from `<STATE_DIR>/bundles/*.zip` if `--expected-sth` is omitted):
    ```bash
    python -B scripts/ops_control.py incident-check-freeze --state-dir <STATE_DIR>
    python -B scripts/ops_control.py incident-recover-scitt --state-dir <STATE_DIR> --log-pub <STATE_DIR>/keys/log_pub.pem
    ```
  - Confirm `"recovered": true` and `"post_recovery_scitt.healthy": true` before resuming normal recovery.

---

## 5B. Blast-Radius PAR, Quarantine, FinCEN Item 1b Amendment & `31 U.S.C. § 5318(g)(2)` Notices

1. **Inspect active enclave incidents, SCITT log health, halt latch, evidence freeze, and quarantine:**
   ```bash
   python -B scripts/ops_control.py incident-status --state-dir <STATE_DIR>
   ```
2. **Sweep Blast-Radius PAR and quarantine every tainted bundle (auto-scans `<STATE_DIR>/bundles/*.zip`; blocks FinCEN/goAML XML extraction, `/v1/approve`, `/v1/disclose`, and MCP tools):**
   ```bash
   python -B scripts/ops_control.py incident-par --state-dir <STATE_DIR> --incident-id <INC-ID> \
     --start-utc <START_UTC> --stop-utc <STOP_UTC> --quarantine --actor <YOUR_ID> \
     --reason "Quarantining bundles in affected harm window pending MLRO review"
   ```
   Verify extraction is blocked fail-closed (`rc == 1`, cross-platform output path outside enclave):
   ```bash
   python -B -m argus_verify.cli verify <STATE_DIR>/bundles/<TAINTED_BUNDLE_ID>.zip \
     --extract-fincen-xml <TEMP_OUT_DIR>/should_block.xml \
     --compiler-pub <STATE_DIR>/keys/compiler_pub.pem --reviewer-pub <STATE_DIR>/keys/reviewer_pub.pem \
     --log-pub <STATE_DIR>/keys/log_pub.pem --quarantine-dir <STATE_DIR> --format json
   ```
3. **Verify Evidence Preservation Freeze (`SG-11` / `M368`) WITHOUT touching vault keys:**
   - Run `python -B scripts/ops_control.py incident-check-freeze --state-dir <STATE_DIR>` and verify `"vault_shredding_blocked": true`. *(NEVER instantiate `CustodianVaultManager(vault_dir)` directly without `vault_kek` on a live enclave — use `incident-check-freeze` so `.enclave_vault_kek` is never created inadvertently.)*
4. **Mend Every Affected Person (`mlro_authority`):**
   - **Erroneous unfiled draft withdrawn / innocent customer restriction lifted (no replacement SAR needed):**
     ```bash
     python -B scripts/ops_control.py incident-remediate --state-dir <STATE_DIR> --incident-id <INC-ID> \
       --bundle-id <TAINTED_BUNDLE_ID> --disposition RESTRICTION_LIFTED_AND_NOTIFIED --actor <MLRO_ID> \
       --rationale "Unfiled erroneous draft withdrawn and customer account restriction lifted and verified."
     ```
   - **Superseded by a clean replacement bundle:** pass `--disposition SUPERSEDED_UNFILED --replacement-bundle-id <NEW_BUNDLE_ID>`.
   - **Already filed SAR (has a FinCEN BSA ID):** compile XSD-verified FinCEN Item 1b Corrected/Amended SAR (`argus_verify.incident_response.compile_fincen_item_1b_amendment(...)` -> `<CorrectsAmendsPriorReportIndicator>Y</CorrectsAmendsPriorReportIndicator>` + `<EFilingPriorDocumentNumber>`), then pass `--disposition CORRECTED_FINCEN_ITEM_1B --item-1b-sha256 <XML_SHA256>`.
5. **Communicate Plain Truth Without Tipping Off (`31 U.S.C. § 5318(g)(2)` / `SG-12` / `M369`):**
   - **NEVER mention SAR, Suspicious Activity Report, FinCEN, BSA, AML, STR, FIU, or Section 314(b)** in any customer notice (`TippingOffViolationError` / `HTTP 403` fail-closed):
     ```bash
     python -B scripts/ops_control.py incident-notice --state-dir <STATE_DIR> --incident-id <INC-ID> \
       --audience AFFECTED_CUSTOMER_NOTICE --actor <COMMS_ID> \
       --known "A technical processing error placed a temporary restriction on your account today." \
       --unknown "A final review of any fee adjustments remains in progress." \
       --remediation "We removed the restriction and restored full account access immediately." \
       --next-update-utc <NEXT_UPDATE_UTC> --contact "support@institution.example"
     ```
6. **Prove Post-Restart & Same-Trigger Survival, Resume Emergency Halt, & Execute 5-Gate Cold-Ember Closeout (`SG-12` / `M370`):**
   - Run the single fail-closed closeout command (automatically runs live `9/9` IEEE 603 safeguard self-test, verifies `scitt_log.jsonl` disk integrity via `JsonlFileLogStore.verify_disk_integrity()`, records restart/re-trigger proof, performs two-factor `--confirm-halt-id` Emergency Resume, and executes `close_incident_cold_ember` — refusing fail-closed if ANY of the 5 gates is unsatisfied):
     ```bash
     python -B scripts/ops_control.py incident-resume-and-close --state-dir <STATE_DIR> --incident-id <INC-ID> \
       --actor <MLRO_ID> --confirm-halt-id <HALT_ID> \
       --resume-reason "All affected customers restored, tainted bundles remediated, SCITT and 9/9 safeguards verified." \
       --retrigger-scenario "Fresh process reload verified halt, quarantine, SCITT recovery, and 9/9 IEEE 603 probes" \
       --retrigger-detail "Post-restart verification confirmed zero recurrence and full integrity." \
       --preventive-check "SG-01, SG-11, SG-12, M365-M370" --next-drill-utc "2027-03-21T00:00:00Z" \
       --closeout-summary "All 5 Cold-Ember gates satisfied and evidence freeze cleanly released."
     ```

---

## 6. Proof-Carrying Enclave State Backup & Clean-Machine Restore

Never copy raw files blindly; always use `argus verify --backup-state` / `--restore-state` (refuses cleartext non-AEAD salts, excludes `.enclave_vault_kek`, seals signed RFC 9162 SCITT `SignedTreeHead`, and proves SCITT Merkle parity + AEAD decryption + active Emergency Halt preservation on restore):

```bash
# 1. Create signed, crash-consistent enclave snapshot:
argus verify --backup-state /var/lib/argus --out ./enclave_backup.zip \
  --key ./compiler_priv.pem --log-key ./log_priv.pem --format json

# 2. Prove restore onto a clean directory (requires ARGUS_VAULT_KEK_HEX in env to verify AEAD decryption):
argus verify --restore-state ./enclave_backup.zip --out /var/lib/argus_restored \
  --compiler-pub ./compiler_pub.pem --log-pub ./log_pub.pem --format json
```

### 6A. Vault KEK Out-of-Band Escrow Procedure (Closes `LOCAL_KEYFILE_DEV_ONLY` DR Risk)

If `python -B scripts/ops_control.py status --cloud gcp --project argus-verify-prod` reports `"vault_kek_portability.portable_for_dr": false` (`NON_PORTABLE_CO_LOCATED_VAULT_KEK`), durable state is mounted with a local dev keyfile that is intentionally excluded from backup `.zip` archives. Escrow a 32-byte KEK out-of-band (never paste the secret into chat, git, or shell history logs):

```bash
# 1. Generate a 256-bit hex KEK locally into an ephemeral shell variable (never commit):
export ARGUS_VAULT_KEK_HEX="$(python -c 'import secrets; print(secrets.token_hex(32))')"
# 2. Store in your offline password manager / hardware HSM vault AND add a version to Google Secret Manager:
printf '%s' "$ARGUS_VAULT_KEK_HEX" | gcloud secrets versions add argus-vault-kek-hex --project=argus-verify-prod --data-file=- --quiet
# 3. Verify `ops_control.py status` now shows `"portable_for_dr": true` (`EXTERNAL_ENV_KEK_ZERO_DISK_KEY`).
```

---

## 7. Stolen Key / Credential Rotation Playbook

| Compromised Key | Blast Radius | Containment & Rotation |
| :--- | :--- | :--- |
| **GitHub Actions WIF OIDC (`GCP_WIF_PROVIDER`)** | Scoped strictly to `assertion.repository == 'praneshrajan07-bit/Argus' && assertion.environment == 'production' && assertion.job_workflow_ref.startsWith('.../release-and-deploy.yml@')` (`argus-cd-deployer`: `roles/run.developer` + `roles/artifactregistry.writer`; cannot touch KMS, Secret Manager, or IAM). | Audit via `python -B scripts/ops_control.py audit-oidc --cloud gcp --project argus-verify-prod`. Disable or update WIF provider immediately. |
| **Role Bearer Token (`ARGUS_PROPOSER_TOKEN` / `ARGUS_MLRO_TOKEN`)** | Strictly isolated per capability (`capabilities.py`); Proposer cannot approve or shred. | Rotate secret in Google Secret Manager / GitHub Environment `production`; new Cloud Run revision supersedes old token cleanly. |
| **Cloud KMS Hybrid Key (`argus-compiler-ed25519` / `argus-compiler-mldsa65`)** | Private keys never leave Google Cloud KMS; cannot alter past SCITT-anchored Merkle roots or forge MLRO approvals. | Revoke compromised `key_id` in `InstitutionalTrustRoot` with exact UTC timestamp, create new Cloud KMS key version, update `ARGUS_SIGNING_KMS_URI`, and destroy old key version after grace period. |
| **Vault KEK (`argus-vault-kek-hex`)** | Required to decrypt ChaCha20-Poly1305 `.salts.json` envelopes; never stored in backup archives. | Add new Secret Manager version, re-seal active vault envelopes, and disable old secret version; historical 5-year WORM bundles remain zero-salt. |

---

## 8. Clean-Machine Rebuild From Nothing (Zero Tribal Knowledge)

On any clean Linux/macOS/Windows machine with Python 3.11–3.14, Node 24, Terraform 1.9+, and Git:

```bash
git clone https://github.com/praneshrajan07-bit/Argus.git && cd Argus
python -m venv .venv
# Activate .venv, then install:
pip install -e ".[dev,sidecar,smt]"
git config core.hooksPath .githooks

# Prove reproducible wheel bit-identity, enclave DR wipe+restore, halted rollback & IaC policy:
python -B -u scripts/verify_clean_rebuild.py

# Build & verify React 19 Enterprise Workbench (zero CDNs, SHA-384 SRI, WebCrypto parity):
cd web && npm ci --no-fund && npm audit --audit-level=high && npm run typecheck && npm run verify:webcrypto && npm run build && cd ..

# Provision complete $300 Google Cloud Frontier stack from scratch (plan preview first):
pwsh -File infra/gcp/deploy.ps1 -ProjectId argus-verify-clean -BillingAccountId <BILLING_ID> -AlertEmails "ops@example.com" -DryRun
```

---

## 9. Release Road & FinOps Guardrails

- **Automatic Trunk CD:** Every green push to `main` (all 4 CI suites passing in `.github/workflows/test.yml`) triggers `.github/workflows/release-and-deploy.yml` (`workflow_run`), checking out the exact green `head_sha`, verifying reproducible dual-build wheel SHA-256 + `web/dist` SHA-384 SRI, building ONE hardened OCI image, testing it under `--read-only --cap-drop=ALL` on loopback, mirroring the exact `@sha256` digest to regional Artifact Registry (`us-central1-docker.pkg.dev/argus-verify-prod/argus-verify-oci`), and executing **`0%` Tagged Dark Shadow -> `10%` Canary -> `100%` Promotion** on Cloud Run v2 (preserving `LKG_REV` warm for `< 2s` zero-GHCR rollback).
- **FinOps Ceiling:** Hard-capped inside `$300` Google Cloud Free Trial (`<= $275 USD` / `23,375 INR` Cloud Billing Budget with `EXCLUDE_ALL_CREDITS` at `50/80/90/100%`, Cloud Logging 30d inside `50 GiB/mo` free grant, Artifact Registry `0.5 GB` free + 5-digest cleanup, Cloud KMS `SOFTWARE` `~$0.06/key/mo`, Cloud Run `1 vCPU / 2 GiB`, `min=0, max=5`, `cpu_idle=true`, `ARGUS_MAX_DAILY_LLM_SPEND_USD=5.00`). Check live forecast anytime:
  ```bash
  python -B scripts/ops_control.py cost-forecast --cloud gcp
  ```

---

## 10. Dated Quarterly Incident Drill Calendar (Mandatory Recurrence)

An untested procedure is a hope. Run the automated full-suite drill (`python -B -u scripts/incident_drill.py --run-all-drills`) plus one unannounced blind-responder drill (`--inject-blind-scenario` + `--inject-second-fault`) on or before every due date below:

| Quarter | Exercise Due Date (UTC) | Mandatory Drill Scope | Command |
| :--- | :---: | :--- | :--- |
| **Q1 2027** | `2027-03-21T00:00:00Z` | Blind-responder I-1 (`Party 33` false accusation -> PAR -> Quarantine -> Item 1b -> `5318(g)(2)` notice) + compounding torn SCITT tail | `python -B -u scripts/incident_drill.py --run-all-drills` |
| **Q2 2027** | `2027-06-21T00:00:00Z` | Zero-GHCR Failed/Degraded warm Cloud Run rollback (`--allow-halted`) + `ops_control.py audit-oidc --cloud gcp` | `python -B scripts/ops_control.py rollback --cloud gcp --project argus-verify-prod --dry-run` |
| **Q3 2027** | `2027-09-21T00:00:00Z` | Clean-machine enclave DR wipe + restore (`argus-vault-kek-hex` portability + quarantine survival) | `python -B -u scripts/verify_clean_rebuild.py` |
| **Q4 2027** | `2027-12-21T00:00:00Z` | Full 6-class incident crucible + `9/9` IEEE 603 safeguard surveillance + mutation gate verification | `python -B -u scripts/incident_drill.py --run-all-drills` |
