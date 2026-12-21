# `OPERATIONS.md` — 3 a.m. Operator Runbook & Recovery Manual (`argus-verify` v2.9 / Frontier)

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
   Confirm `"total_bundles_in_dir" > 0` in the JSON output! *(If a live cloud deployment caused HTTP 5xx or restarts, flip traffic back to warm LKG immediately via `python -B scripts/ops_control.py rollback --allow-halted`.)*
3. **NEVER CLOSE UNTIL ALL 5 COLD-EMBER GATES PASS:** (1) Every PAR person remediated (`RESTRICTION_LIFTED_AND_NOTIFIED`, `SUPERSEDED_UNFILED` with `--replacement-bundle-id`, `CORRECTED_FINCEN_ITEM_1B` with `--item-1b-sha256`, or `REVERIFIED_SOUND_NO_HARM`), (2) `31 U.S.C. § 5318(g)(2)`-safe plain-truth `AFFECTED_CUSTOMER_NOTICE` issued, (3) `9/9` IEEE 603 safeguards + SCITT log healthy, (4) fresh restart + same-trigger re-test passed + Emergency Halt resumed via `--confirm-halt-id`, (5) preventive check ref & next drill date recorded via `incident-resume-and-close`.

---

## 1. Live System Map (Zero-Mystery Quick Reference)

| Surface | Live Resource / URL | Source of Truth |
| :--- | :--- | :--- |
| **Production Sidecar + Same-Origin Workbench** | `https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io` (`/health`, `/workbench`, `/inspector`, `/v1/telemetry/safeguards`) | `Dockerfile`, `infra/azure/main.bicep`, `.github/workflows/release-and-deploy.yml` |
| **Static Archival & Workbench Edge (SWA)** | `https://happy-bush-0a59ea60f.5.azurestaticapps.net` | `argus demo --export-ui` + `web/dist` (SHA-384 SRI pinned) |
| **Azure Resource Group & Region** | `rg-argus-verify-free` (`eastus2`) | `infra/azure/main.bicep` (`frontier-100usd`, `<= $95` ceiling) |
| **Durable State Volume** | Azure Files share `argus-state` mounted at `/var/lib/argus` (`scitt_log.jsonl`, `bundles/`, `vault/`) + 5-year WORM Blob `argus-worm-bundles` | `argus_verify/backup.py` |
| **Compiler Signing Identity (Preserved)** | `argus-signing-key-pem` (`ed25519:ddac0a05da9f084d`) | Azure Container App secret (never overwritten by CD) |
| **Operator CLI (Zero External Deps)** | `python -B scripts/ops_control.py {status,rollback,audit-oidc,cost-forecast,incident-status,incident-check-freeze,incident-declare,incident-par,incident-handover,incident-hypothesis,incident-remediate,incident-notice,incident-recover-scitt,incident-resume-and-close}` | `scripts/ops_control.py` |

---

## 2. One-Screen Triage (Run First at 3 a.m.)

```bash
python -B scripts/ops_control.py status
```

Check four lines in the JSON output:
1. `live_health.status`: `"ok"` (healthy), `"halted"` (Vital Emergency Halt latched), or `"unreachable"`.
2. `live_health.durable_state_mounted`: must be `true` in `frontier-100usd`.
3. `zero_ghcr_rollback_ready`: `true` means `warm_rollback_standby_revision` is ready for instant zero-GHCR traffic-flip rollback (`~21s` ARM/Envoy flip, `~54s` verified from scale-to-zero) without GitHub Actions or GHCR.
4. `live_health.compiler_key_id`: must remain `ed25519:ddac0a05da9f084d` across all rollouts and rollbacks.

---

## 3. Zero-GHCR Warm Traffic-Flip Rollback (Works Even If GitHub / GHCR Are Down)

### Option A — Direct From Any Machine With `az login` (Measured: `~21s` traffic flip / `~54s` verified from scale-to-zero)

```bash
# Auto-selects the warm verified LKG standby revision, flips 100% Envoy ingress, and runs full verification:
python -B scripts/ops_control.py rollback

# If Vital Emergency Halt is active, add --allow-halted so the halt stays safely latched:
python -B scripts/ops_control.py rollback --allow-halted

# Target a specific revision explicitly:
python -B scripts/ops_control.py rollback --to-revision argus-verify-api-62xhee--<rev-suffix>
```

### Option B — Via GitHub Actions (No Local Azure CLI Needed; Skips Rebuild)

Run workflow **`argus-verify Release, SLSA Attestation & $100 Azure Frontier CD`** (`workflow_dispatch`) with:
- `rollback_to_revision`: `<warm-lkg-revision-name>` (skips wheel/Docker rebuilds completely)
- `allow_halted`: `true` if Emergency Halt is latched.

---

## 4. Alarm Playbooks (Exactly Three `$0.00` Symptom Alerts)

| Alarm Name | Condition | What Users Feel | Single Immediate 3 a.m. Action |
| :--- | :--- | :--- | :--- |
| **Alarm #1 (`*-alert-http5xx-*`)** | `Requests (statusCodeCategory=5xx) > 3` in `5m` | Verifications fail or Vital Emergency Halt (`503`) latched | Run `python -B scripts/ops_control.py status`. If a recent rollout broke `5xx`, run `python -B scripts/ops_control.py rollback`. If `status == "halted"`, inspect `GET /v1/telemetry/safeguards` before resuming. |
| **Alarm #2 (`*-alert-restarts-*`)** | `RestartCount > 2` in `15m` | Cold-start spikes / container OOM or startup config failure | Run `python -B scripts/ops_control.py rollback` immediately, then inspect Container App system logs (`az containerapp logs show -n argus-verify-api-62xhee -g rg-argus-verify-free --tail 50`). |
| **Alarm #3 (`*-alert-replicas-*`)** | `Replicas >= 4` avg over `15m` | Saturation / traffic surge approaching `maxReplicas: 5` or `$95` budget | Run `python -B scripts/ops_control.py cost-forecast` and inspect Azure Cost Management. If abuse/DoS, trip Emergency Halt (Section 5) or enable Bearer auth tokens. |

---

## 5. Vital Emergency Halt & Two-Factor Resume (`SG-09`)

Stopping is always fast and frictionless; resuming requires exact `halt_id` readback + substantive rationale (`>= 16` chars, `>= 3` distinct words):

```bash
# Trip system-wide halt (freezes mutating/signing routes with 503; keeps /health & /v1/verify alive).
# Universal Blame-Free Mayday (ADR-028): ANY authenticated role (PROPOSER, EXAMINER, MLRO, VAULT_ADMIN) may trip halt!
curl -X POST https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io/v1/admin/emergency-halt \
  -H "Authorization: Bearer ${ARGUS_ANY_ROLE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"operator_id":"oncall-responder","reason":"Investigating anomalous 5xx burst or suspected harm"}'

# Resume ONLY after root cause is resolved — MLRO or VAULT_ADMIN only (copy exact halt_id from /health):
curl -X POST https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io/v1/admin/emergency-resume \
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

If `python -B scripts/ops_control.py status` reports `"vault_kek_portability.portable_for_dr": false` (`NON_PORTABLE_CO_LOCATED_VAULT_KEK`), durable state is mounted with a local dev keyfile that is intentionally excluded from backup `.zip` archives. Escrow a 32-byte KEK out-of-band (never paste the secret into chat, git, or shell history logs):

```bash
# 1. Generate a 256-bit hex KEK locally into an ephemeral shell variable (never commit):
export ARGUS_VAULT_KEK_HEX="$(python -c 'import secrets; print(secrets.token_hex(32))')"
# 2. Store in your offline password manager / hardware HSM vault AND set in GitHub Environment `production` + Azure Key Vault:
#    gh secret set ARGUS_VAULT_KEK_HEX --env production --repo praneshrajan07-bit/Argus
#    az keyvault secret set --vault-name <KV_NAME> --name argus-vault-kek-hex --value "$ARGUS_VAULT_KEK_HEX"
# 3. Verify `ops_control.py status` now shows `"portable_for_dr": true` (`EXTERNAL_ENV_KEK_ZERO_DISK_KEY`).
```

---

## 7. Stolen Key / Credential Rotation Playbook

| Compromised Key | Blast Radius | Containment & Rotation |
| :--- | :--- | :--- |
| **GitHub Actions OIDC (`AZURE_CLIENT_ID`)** | Scoped strictly to `repo:praneshrajan07-bit@325982653/Argus@1496404136:environment:production` (`Contributor` on `rg-argus-verify-free`; cannot alter RBAC). | Audit via `python -B scripts/ops_control.py audit-oidc`. Delete or replace federated credential in Entra ID immediately. |
| **Role Bearer Token (`ARGUS_PROPOSER_TOKEN` / `ARGUS_MLRO_TOKEN`)** | Strictly isolated per capability (`capabilities.py`); Proposer cannot approve or shred. | Rotate secret in GitHub Environment `production` + Azure Container App secret; new revision supersedes old token cleanly. |
| **Compiler Signing Key (`ARGUS_SIGNING_KEY_PEM`)** | Cannot alter past SCITT-anchored Merkle roots or forge MLRO approvals. | Revoke compromised `key_id` in `InstitutionalTrustRoot` with exact UTC timestamp, issue new Ed25519/FIPS-204 Hybrid key, and update Container App secret. |
| **Vault KEK (`ARGUS_VAULT_KEK_HEX`)** | Required to decrypt ChaCha20-Poly1305 `.salts.json` envelopes; never stored in backup archives. | Rotate KEK and re-seal active vault envelopes; historical WORM backups remain protected unless both ciphertext and KEK leaked. |

---

## 8. Clean-Machine Rebuild From Nothing (Zero Tribal Knowledge)

On any clean Linux/macOS/Windows machine with Python 3.11–3.14, Node 24, and Git:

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

# Provision complete Azure Frontier stack from scratch (dry-run preview first):
pwsh -File infra/azure/deploy.ps1 -ResourceGroup rg-argus-clean -BudgetAlertEmails "ops@example.com" -DryRun
```

---

## 9. Release Road & FinOps Guardrails

- **Automatic Trunk CD:** Every green push to `main` (all 4 CI suites passing in `.github/workflows/test.yml`) triggers `.github/workflows/release-and-deploy.yml` (`workflow_run`), checking out the exact green `head_sha`, verifying reproducible dual-build wheel SHA-256 + `web/dist` SHA-384 SRI, building ONE hardened OCI image, testing it under `--read-only --cap-drop=ALL` on loopback, pushing to GHCR (`$0.00`, zero ACR), reconciling `main.bicep` foundation IaC, and executing **`0%` Dark Shadow -> `10%` Canary -> `100%` Promotion** (preserving `LKG_REV` warm for zero-GHCR rollback).
- **FinOps Ceiling:** Hard-capped inside `$100` Azure Free Trial (`<= $95 USD` budget alert at `50/80/90/100%`, `0.15 GB/day` Log Analytics <= `5 GB/mo` free grant, `3/10` free metric alert series, `Consumption` scale-to-zero Container Apps, `maxReplicas: 5`, `ARGUS_MAX_DAILY_LLM_SPEND_USD=5.00`). Check live forecast anytime:
  ```bash
  python -B scripts/ops_control.py cost-forecast
  ```

---

## 10. Dated Quarterly Incident Drill Calendar (Mandatory Recurrence)

An untested procedure is a hope. Run the automated full-suite drill (`python -B -u scripts/incident_drill.py --run-all-drills`) plus one unannounced blind-responder drill (`--inject-blind-scenario` + `--inject-second-fault`) on or before every due date below:

| Quarter | Exercise Due Date (UTC) | Mandatory Drill Scope | Command |
| :--- | :---: | :--- | :--- |
| **Q1 2027** | `2027-03-21T00:00:00Z` | Blind-responder I-1 (`Party 33` false accusation -> PAR -> Quarantine -> Item 1b -> `5318(g)(2)` notice) + compounding torn SCITT tail | `python -B -u scripts/incident_drill.py --run-all-drills` |
| **Q2 2027** | `2027-06-21T00:00:00Z` | Zero-GHCR Failed/Degraded warm rollback (`--allow-halted`) + `ops_control.py audit-oidc` | `python -B scripts/ops_control.py rollback --dry-run` |
| **Q3 2027** | `2027-09-21T00:00:00Z` | Clean-machine enclave DR wipe + restore (`ARGUS_VAULT_KEK_HEX` portability + quarantine survival) | `python -B -u scripts/verify_clean_rebuild.py` |
| **Q4 2027** | `2027-12-21T00:00:00Z` | Full 6-class incident crucible + `9/9` IEEE 603 safeguard surveillance + `370/370` mutation gate verification | `python -B -u scripts/incident_drill.py --run-all-drills` |
