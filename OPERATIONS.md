# `OPERATIONS.md` — 3 a.m. Operator Runbook & Recovery Manual (`argus-verify` v2.9 / Frontier)

> **Audience:** An exhausted operator woken at 3 a.m. who has never touched this subsystem before, or an independent examiner rebuilding everything from scratch on a clean machine.
> **Core Rule:** Never guess, never print secrets or customer PII (`31 U.S.C. § 5318(g)(2)`), and never weaken a gate to pass an incident.

---

## 1. Live System Map (Zero-Mystery Quick Reference)

| Surface | Live Resource / URL | Source of Truth |
| :--- | :--- | :--- |
| **Production Sidecar + Same-Origin Workbench** | `https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io` (`/health`, `/workbench`, `/inspector`, `/v1/telemetry/safeguards`) | `Dockerfile`, `infra/azure/main.bicep`, `.github/workflows/release-and-deploy.yml` |
| **Static Archival & Workbench Edge (SWA)** | `https://happy-bush-0a59ea60f.5.azurestaticapps.net` | `argus demo --export-ui` + `web/dist` (SHA-384 SRI pinned) |
| **Azure Resource Group & Region** | `rg-argus-verify-free` (`eastus2`) | `infra/azure/main.bicep` (`frontier-100usd`, `<= $95` ceiling) |
| **Durable State Volume** | Azure Files share `argus-state` mounted at `/var/lib/argus` (`scitt_log.jsonl`, `bundles/`, `vault/`) + 5-year WORM Blob `argus-worm-bundles` | `argus_verify/backup.py` |
| **Compiler Signing Identity (Preserved)** | `argus-signing-key-pem` (`ed25519:ddac0a05da9f084d`) | Azure Container App secret (never overwritten by CD) |
| **Operator CLI (Zero External Deps)** | `python -B scripts/ops_control.py {status,rollback,audit-oidc,cost-forecast}` | `scripts/ops_control.py` |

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
# Trip system-wide halt (freezes mutating/signing routes with 503; keeps /health & /v1/verify alive):
curl -X POST https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io/v1/admin/emergency-halt \
  -H "Authorization: Bearer ${ARGUS_MLRO_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"operator_id":"mlro-oncall","reason":"Investigating anomalous 5xx burst"}'

# Resume only after root cause is resolved (copy exact halt_id from /health):
curl -X POST https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io/v1/admin/emergency-resume \
  -H "Authorization: Bearer ${ARGUS_MLRO_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"operator_id":"mlro-oncall","confirm_halt_id":"halt-...","reason":"Rolled back to verified LKG revision and confirmed safeguards 10/10 green"}'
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
