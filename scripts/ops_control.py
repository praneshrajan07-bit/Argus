"""Pure-Stdlib 3 a.m. Operator Control Plane, Zero-GHCR Traffic-Flip Rollback & FinOps CLI (`scripts/ops_control.py`).

Designed for an exhausted 3 a.m. operator who has never touched this subsystem before:
  1. `status`: Single-screen live posture of Azure Container Apps revisions, traffic weights,
     warm verified `LKG_REV` rollback readiness, `/health`, safeguards, Emergency Halt & daily LLM spend.
  2. `rollback`: Instant `< 3s` Envoy ingress traffic pointer-flip (`az containerapp ingress traffic set`)
     back to the warm verified prior revision with ZERO `ghcr.io` dependency and ZERO GitHub Actions build,
     verified immediately via `scripts/verify_deployment.py` (supports `--allow-halted`).
  3. `backup` / `restore`: Invokes proof-carrying `argus_verify.backup` to seal AEAD-encrypted enclave
     snapshots and prove disaster recovery on a clean target directory.
  4. `audit-oidc`: Audits Microsoft Entra ID OIDC Federated Identity Credentials against the strict
     single-environment allowlist, failing closed on stale retired repos or branch-bypass subjects.
  5. `cost-forecast`: Deterministic exact-`Decimal` unit-cost and monthly burn projection against
     Azure free grants (`180k vCPU-s`, `360k GiB-s`, `2M req`, `5 GB/mo` logs, `10` metric alert series)
     and the `$95` / `$100` Azure Free Trial budget ceiling.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import faulthandler
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_CANONICAL_SIDECAR_URL: str = "https://argus-verify-api-62xhee.kindsand-04870c41.eastus2.azurecontainerapps.io"
DEFAULT_AZURE_SUBSCRIPTION_ID: str = "2e059c40-7d46-4efc-9365-d52e5a174237"

# Authoritative production OIDC allowlist (single repository, single protected environment)
DEFAULT_ALLOWED_OIDC_SUBJECTS: frozenset[str] = frozenset({
    "repo:praneshrajan07-bit@325982653/Argus@1496404136:environment:production",
})

# Published 2025-2026 Azure Consumption & Frontier unit prices (verified against Azure pricing docs)
ACA_FREE_VCPU_SECONDS_PER_MONTH = Decimal("180000")
ACA_FREE_GIB_SECONDS_PER_MONTH = Decimal("360000")
ACA_FREE_REQUESTS_PER_MONTH = Decimal("2000000")
ACA_ACTIVE_VCPU_USD_PER_SEC = Decimal("0.000024")
ACA_ACTIVE_GIB_USD_PER_SEC = Decimal("0.000003")
ACA_REQUESTS_USD_PER_MILLION = Decimal("0.40")
STORAGE_FILES_USD_PER_GIB_MONTH = Decimal("0.06")
STORAGE_BLOB_WORM_USD_PER_GIB_MONTH = Decimal("0.0208")
KEYVAULT_USD_PER_10K_OPS = Decimal("0.03")
LOG_ANALYTICS_FREE_GB_PER_MONTH = Decimal("5.0")
LOG_ANALYTICS_USD_PER_GB = Decimal("2.30")
METRIC_ALERT_FREE_SERIES = 10
METRIC_ALERT_USD_PER_SERIES_MONTH = Decimal("0.10")
OPENAI_GPT41_MINI_INPUT_USD_PER_1M = Decimal("0.40")
OPENAI_GPT41_MINI_OUTPUT_USD_PER_1M = Decimal("1.60")

# Published 2026-2027 Google Cloud Run, GCS, Cloud KMS, Secret Manager, Artifact Registry & Vertex AI pricing
GCP_RUN_FREE_VCPU_SECONDS_PER_MONTH = Decimal("180000")
GCP_RUN_FREE_GIB_SECONDS_PER_MONTH = Decimal("360000")
GCP_RUN_FREE_REQUESTS_PER_MONTH = Decimal("2000000")
GCP_RUN_ACTIVE_VCPU_USD_PER_SEC = Decimal("0.000024")
GCP_RUN_ACTIVE_GIB_USD_PER_SEC = Decimal("0.0000025")
GCP_RUN_REQUESTS_USD_PER_MILLION = Decimal("0.40")
GCP_GCS_STANDARD_USD_PER_GIB_MONTH = Decimal("0.020")
GCP_KMS_SW_KEY_VERSION_USD_PER_MONTH = Decimal("0.06")
GCP_KMS_OPS_USD_PER_10K = Decimal("0.03")
GCP_SECRET_MANAGER_FREE_VERSIONS = 6
GCP_SECRET_MANAGER_USD_PER_VERSION_MONTH = Decimal("0.06")
GCP_AR_FREE_GIB = Decimal("0.5")
GCP_AR_USD_PER_GIB_MONTH = Decimal("0.10")
GCP_LOGGING_FREE_GIB_PER_MONTH = Decimal("50.0")
GCP_LOGGING_USD_PER_GIB = Decimal("0.50")
GCP_VERTEX_GEMINI25_FLASH_INPUT_USD_PER_1M = Decimal("0.30")
GCP_VERTEX_GEMINI25_FLASH_OUTPUT_USD_PER_1M = Decimal("2.50")
DEFAULT_GCP_WIF_REPO = "praneshrajan07-bit/Argus"
DEFAULT_GCP_WIF_ENV = "production"
DEFAULT_GCP_WIF_WORKFLOW_PREFIX = "praneshrajan07-bit/Argus/.github/workflows/release-and-deploy.yml@"


@dataclass(frozen=True)
class RevisionInfo:
    """Normalized Azure Container App revision snapshot."""

    name: str
    active: bool
    traffic_weight: int
    health_state: str
    running_state: str
    created_time: str
    image: str
    fqdn: str


def select_current_serving_revision(revisions: Sequence[RevisionInfo]) -> RevisionInfo | None:
    """Identify the currently serving revision EVEN IF Failed, Degraded, Unhealthy, or Activating (M365 target).

    During an actual 3 a.m. outage, the broken 100%-traffic revision has `running_state` in
    `('Failed', 'Degraded', 'Activating')` or `health_state == 'Unhealthy'`. Separating current-serving
    detection from healthy-standby selection guarantees `rollback` NEVER mistakes the healthy LKG
    standby for `current` and accidentally excludes LKG from rollback candidates.
    """
    if not revisions:
        return None
    serving = [r for r in revisions if r.traffic_weight > 0]
    if serving:
        serving.sort(key=lambda r: (r.traffic_weight, r.active, r.created_time), reverse=True)
        return serving[0]
    active_revs = [r for r in revisions if r.active]
    if active_revs:
        active_revs.sort(key=lambda r: r.created_time, reverse=True)
        return active_revs[0]
    return None


def select_verified_lkg_revision(
    revisions: Sequence[RevisionInfo],
    *,
    exclude_revision: str | None = None,
) -> RevisionInfo | None:
    """Select the safest immutable healthy LKG rollback target (never a failed/degraded candidate)."""
    candidates = [
        r
        for r in revisions
        if r.active
        and r.name != exclude_revision
        and r.health_state.lower() in ("healthy", "none", "")
        and r.running_state.lower() not in ("failed", "degraded", "activating", "stopped")
    ]
    if not candidates:
        return None
    # Prefer the newest healthy standby/serving candidate (highest traffic weight, then newest created_time)
    candidates.sort(key=lambda r: (r.traffic_weight > 0, r.traffic_weight, r.created_time), reverse=True)
    return candidates[0]


def audit_oidc_federated_credentials(
    credentials: Sequence[Mapping[str, Any]],
    *,
    allowed_subjects: frozenset[str] = DEFAULT_ALLOWED_OIDC_SUBJECTS,
) -> dict[str, Any]:
    """Audit Entra ID federated credentials fail-closed against the single-environment OIDC allowlist."""
    allowed_found: list[dict[str, str]] = []
    violations: list[dict[str, str]] = []

    for cred in credentials:
        cname = str(cred.get("name") or "")
        cid = str(cred.get("id") or "")
        subj = str(cred.get("subject") or "")
        issuer = str(cred.get("issuer") or "")
        entry = {"id": cid, "name": cname, "subject": subj, "issuer": issuer}
        if issuer != "https://token.actions.githubusercontent.com":
            violations.append({**entry, "reason": f"UNTRUSTED_ISSUER ({issuer})"})
        elif subj not in allowed_subjects:
            if ":ref:refs/heads/" in subj:
                reason = "ENVIRONMENT_GATE_BYPASS_BRANCH_CREDENTIAL"
            elif "praneshrajan07-bit" not in subj.lower():
                reason = "STALE_RETIRED_REPOSITORY_CREDENTIAL"
            else:
                reason = "UNAPPROVED_OR_MUTABLE_OIDC_SUBJECT"
            violations.append({**entry, "reason": reason})
        else:
            allowed_found.append(entry)

    missing_required = sorted(allowed_subjects - {x["subject"] for x in allowed_found})
    passed = len(violations) == 0 and len(missing_required) == 0
    return {
        "passed": passed,
        "allowed_active": allowed_found,
        "violations": violations,
        "missing_required_subjects": missing_required,
    }


def estimate_monthly_azure_cost_usd(
    *,
    monthly_requests: int = 50_000,
    avg_request_duration_ms: float = 40.0,
    vcpu: Decimal = Decimal("1.0"),
    memory_gib: Decimal = Decimal("2.0"),
    storage_files_gib: Decimal = Decimal("5.0"),
    storage_worm_gib: Decimal = Decimal("2.0"),
    keyvault_ops_per_month: int = 10_000,
    log_daily_quota_gb: Decimal = Decimal("0.15"),
    metric_alert_series_count: int = 3,
    llm_investigations_per_month: int = 500,
    avg_llm_input_tokens: int = 2500,
    avg_llm_output_tokens: int = 600,
    daily_llm_spend_cap_usd: Decimal = Decimal("5.00"),
    budget_ceiling_usd: Decimal = Decimal("95.00"),
) -> dict[str, Any]:
    """Compute transparent unit-cost and worst-case monthly burn projections inside the $100 Azure Trial."""
    req_count = max(0, int(monthly_requests))
    active_seconds = Decimal(str(req_count)) * (Decimal(str(max(0.0, avg_request_duration_ms))) / Decimal("1000"))
    vcpu_seconds = active_seconds * vcpu
    gib_seconds = active_seconds * memory_gib

    billable_vcpu_s = max(Decimal("0"), vcpu_seconds - ACA_FREE_VCPU_SECONDS_PER_MONTH)
    billable_gib_s = max(Decimal("0"), gib_seconds - ACA_FREE_GIB_SECONDS_PER_MONTH)
    billable_reqs = max(Decimal("0"), Decimal(req_count) - ACA_FREE_REQUESTS_PER_MONTH)

    aca_cost = (
        billable_vcpu_s * ACA_ACTIVE_VCPU_USD_PER_SEC
        + billable_gib_s * ACA_ACTIVE_GIB_USD_PER_SEC
        + (billable_reqs / Decimal("1000000")) * ACA_REQUESTS_USD_PER_MILLION
    )
    storage_cost = (
        max(Decimal("0"), storage_files_gib) * STORAGE_FILES_USD_PER_GIB_MONTH
        + max(Decimal("0"), storage_worm_gib) * STORAGE_BLOB_WORM_USD_PER_GIB_MONTH
    )
    kv_cost = (Decimal(max(0, keyvault_ops_per_month)) / Decimal("10000")) * KEYVAULT_USD_PER_10K_OPS
    monthly_log_gb = max(Decimal("0"), log_daily_quota_gb) * Decimal("30")
    billable_log_gb = max(Decimal("0"), monthly_log_gb - LOG_ANALYTICS_FREE_GB_PER_MONTH)
    logs_cost = billable_log_gb * LOG_ANALYTICS_USD_PER_GB

    billable_alert_series = max(0, int(metric_alert_series_count) - METRIC_ALERT_FREE_SERIES)
    alerts_cost = Decimal(billable_alert_series) * METRIC_ALERT_USD_PER_SERIES_MONTH

    cost_per_llm_inv = (
        (Decimal(avg_llm_input_tokens) / Decimal("1000000")) * OPENAI_GPT41_MINI_INPUT_USD_PER_1M
        + (Decimal(avg_llm_output_tokens) / Decimal("1000000")) * OPENAI_GPT41_MINI_OUTPUT_USD_PER_1M
    )
    llm_monthly_est = min(
        Decimal(max(0, llm_investigations_per_month)) * cost_per_llm_inv,
        daily_llm_spend_cap_usd * Decimal("30"),
    )

    total_est = aca_cost + storage_cost + kv_cost + logs_cost + alerts_cost + llm_monthly_est
    # Worst-case ceiling bounded by hard daily log cap, 5 max replicas, and daily LLM spend fuse
    worst_case_llm = daily_llm_spend_cap_usd * Decimal("30")
    within_budget = total_est <= budget_ceiling_usd

    def _q(val: Decimal) -> str:
        return f"{val.quantize(Decimal('0.0001'))}"

    return {
        "within_budget_ceiling": within_budget,
        "budget_ceiling_usd": str(budget_ceiling_usd),
        "estimated_monthly_total_usd": _q(total_est),
        "headroom_usd": _q(max(Decimal("0"), budget_ceiling_usd - total_est)),
        "unit_costs": {
            "deterministic_verification_inside_free_grant_usd": "0.0000",
            "gpt41_mini_caml_investigation_usd": _q(cost_per_llm_inv),
            "faq4_zero_token_clearance_usd": "0.0000",
        },
        "breakdown_usd": {
            "azure_container_apps": _q(aca_cost),
            "azure_storage_files_and_worm": _q(storage_cost),
            "azure_key_vault_standard": _q(kv_cost),
            "azure_monitor_log_analytics": _q(logs_cost),
            "azure_monitor_metric_alerts": _q(alerts_cost),
            "azure_openai_gpt41_mini_est": _q(llm_monthly_est),
            "azure_cosmos_free_tier": "0.0000",
            "azure_static_web_apps_free": "0.0000",
        },
        "hard_caps": {
            "log_analytics_monthly_cap_gb": str(monthly_log_gb),
            "metric_alert_series_free_allowance": METRIC_ALERT_FREE_SERIES,
            "daily_llm_spend_fuse_usd": str(daily_llm_spend_cap_usd),
            "monthly_llm_fuse_ceiling_usd": _q(worst_case_llm),
            "recommended_daily_llm_fuse_for_95usd_trial_usd": "2.50",
        },
    }


def audit_gcp_wif_provider(
    provider_obj: Mapping[str, Any],
    *,
    expected_repo: str = DEFAULT_GCP_WIF_REPO,
    expected_environment: str = DEFAULT_GCP_WIF_ENV,
    expected_workflow_prefix: str = DEFAULT_GCP_WIF_WORKFLOW_PREFIX,
) -> dict[str, Any]:
    """Audit a GCP Workload Identity Federation OIDC provider fail-closed against repo+workflow+env pins."""
    violations: list[str] = []
    state = str(provider_obj.get("state") or "")
    if state and state != "ACTIVE":
        violations.append(f"WIF_PROVIDER_NOT_ACTIVE ({state})")
    raw_oidc = provider_obj.get("oidc")
    oidc: Mapping[str, Any] = raw_oidc if isinstance(raw_oidc, Mapping) else {}
    issuer = str(oidc.get("issuerUri") or "")
    if issuer != "https://token.actions.githubusercontent.com":
        violations.append(f"UNTRUSTED_OIDC_ISSUER ({issuer!r})")
    cond = str(provider_obj.get("attributeCondition") or "").strip()
    if not cond:
        violations.append("MISSING_ATTRIBUTE_CONDITION: any GitHub repository could impersonate deployer SA")
    else:
        if expected_repo not in cond or "assertion.repository" not in cond:
            violations.append(f"MISSING_REPO_PIN: attributeCondition must pin assertion.repository == '{expected_repo}'")
        if expected_environment not in cond or "assertion.environment" not in cond:
            violations.append(
                f"MISSING_ENVIRONMENT_PIN: attributeCondition must pin assertion.environment == '{expected_environment}'"
            )
        if expected_workflow_prefix not in cond or "job_workflow_ref" not in cond:
            violations.append(
                f"MISSING_WORKFLOW_PIN: attributeCondition must pin job_workflow_ref prefix '{expected_workflow_prefix}'"
            )
    return {
        "passed": len(violations) == 0,
        "provider_name": str(provider_obj.get("name") or ""),
        "issuer_uri": issuer,
        "attribute_condition": cond,
        "violations": violations,
    }


def estimate_monthly_gcp_cost_usd(
    *,
    monthly_requests: int = 50_000,
    avg_request_duration_ms: float = 40.0,
    vcpu: Decimal = Decimal("1.0"),
    memory_gib: Decimal = Decimal("2.0"),
    gcs_worm_gib: Decimal = Decimal("2.0"),
    artifact_registry_gib: Decimal = Decimal("0.45"),
    kms_active_key_versions: int = 2,
    kms_ops_per_month: int = 10_000,
    secret_versions: int = 2,
    monthly_log_gib: Decimal = Decimal("2.0"),
    llm_investigations_per_month: int = 500,
    avg_llm_input_tokens: int = 2500,
    avg_llm_output_tokens: int = 600,
    daily_llm_spend_cap_usd: Decimal = Decimal("5.00"),
    budget_ceiling_usd: Decimal = Decimal("275.00"),
) -> dict[str, Any]:
    """Compute exact-Decimal monthly burn projection inside the $300 Google Cloud Free Trial."""
    req_count = max(0, int(monthly_requests))
    active_seconds = Decimal(str(req_count)) * (Decimal(str(max(0.0, avg_request_duration_ms))) / Decimal("1000"))
    vcpu_seconds = active_seconds * vcpu
    gib_seconds = active_seconds * memory_gib

    billable_vcpu_s = max(Decimal("0"), vcpu_seconds - GCP_RUN_FREE_VCPU_SECONDS_PER_MONTH)
    billable_gib_s = max(Decimal("0"), gib_seconds - GCP_RUN_FREE_GIB_SECONDS_PER_MONTH)
    billable_reqs = max(Decimal("0"), Decimal(req_count) - GCP_RUN_FREE_REQUESTS_PER_MONTH)

    run_cost = (
        billable_vcpu_s * GCP_RUN_ACTIVE_VCPU_USD_PER_SEC
        + billable_gib_s * GCP_RUN_ACTIVE_GIB_USD_PER_SEC
        + (billable_reqs / Decimal("1000000")) * GCP_RUN_REQUESTS_USD_PER_MILLION
    )
    gcs_cost = max(Decimal("0"), gcs_worm_gib) * GCP_GCS_STANDARD_USD_PER_GIB_MONTH
    ar_cost = max(Decimal("0"), artifact_registry_gib - GCP_AR_FREE_GIB) * GCP_AR_USD_PER_GIB_MONTH
    kms_cost = (
        Decimal(max(0, kms_active_key_versions)) * GCP_KMS_SW_KEY_VERSION_USD_PER_MONTH
        + (Decimal(max(0, kms_ops_per_month)) / Decimal("10000")) * GCP_KMS_OPS_USD_PER_10K
    )
    sm_cost = Decimal(max(0, int(secret_versions) - GCP_SECRET_MANAGER_FREE_VERSIONS)) * GCP_SECRET_MANAGER_USD_PER_VERSION_MONTH
    logs_cost = max(Decimal("0"), monthly_log_gib - GCP_LOGGING_FREE_GIB_PER_MONTH) * GCP_LOGGING_USD_PER_GIB

    cost_per_llm_inv = (
        (Decimal(avg_llm_input_tokens) / Decimal("1000000")) * GCP_VERTEX_GEMINI25_FLASH_INPUT_USD_PER_1M
        + (Decimal(avg_llm_output_tokens) / Decimal("1000000")) * GCP_VERTEX_GEMINI25_FLASH_OUTPUT_USD_PER_1M
    )
    llm_monthly_est = min(
        Decimal(max(0, llm_investigations_per_month)) * cost_per_llm_inv,
        daily_llm_spend_cap_usd * Decimal("30"),
    )

    total_est = run_cost + gcs_cost + ar_cost + kms_cost + sm_cost + logs_cost + llm_monthly_est
    worst_case_llm = daily_llm_spend_cap_usd * Decimal("30")
    within_budget = total_est <= budget_ceiling_usd

    def _q(val: Decimal) -> str:
        return f"{val.quantize(Decimal('0.0001'))}"

    return {
        "cloud": "gcp",
        "within_budget_ceiling": within_budget,
        "budget_ceiling_usd": str(budget_ceiling_usd),
        "estimated_monthly_total_usd": _q(total_est),
        "headroom_usd": _q(max(Decimal("0"), budget_ceiling_usd - total_est)),
        "unit_costs": {
            "deterministic_verification_inside_free_grant_usd": "0.0000",
            "vertex_gemini25_flash_caml_investigation_usd": _q(cost_per_llm_inv),
            "faq4_zero_token_clearance_usd": "0.0000",
        },
        "breakdown_usd": {
            "google_cloud_run_v2": _q(run_cost),
            "google_cloud_storage_worm_and_tiles": _q(gcs_cost),
            "google_artifact_registry": _q(ar_cost),
            "google_cloud_kms_ed25519_mldsa65": _q(kms_cost),
            "google_secret_manager": _q(sm_cost),
            "google_cloud_logging": _q(logs_cost),
            "google_vertex_ai_gemini25_flash_est": _q(llm_monthly_est),
            "google_firestore_native_free_tier": "0.0000",
            "firebase_hosting_free_tier": "0.0000",
        },
        "hard_caps": {
            "cloud_logging_free_grant_gib_month": str(GCP_LOGGING_FREE_GIB_PER_MONTH),
            "artifact_registry_free_gib": str(GCP_AR_FREE_GIB),
            "secret_manager_free_versions": GCP_SECRET_MANAGER_FREE_VERSIONS,
            "daily_llm_spend_fuse_usd": str(daily_llm_spend_cap_usd),
            "monthly_llm_fuse_ceiling_usd": _q(worst_case_llm),
            "recommended_daily_llm_fuse_for_275usd_trial_usd": "5.00",
        },
    }


def _gcloud_exe() -> str:
    gc = shutil.which("gcloud")
    if not gc:
        raise RuntimeError("Google Cloud CLI (`gcloud`) not found on PATH")
    return gc


def _run_gcloud_json(args: Sequence[str], *, timeout_s: float = 30.0) -> Any:
    proc = subprocess.run(
        [_gcloud_exe(), *args, "--quiet", "--format=json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gcloud {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def _normalize_cloud_run_revisions(
    service_obj: Mapping[str, Any],
    raw_revisions: Sequence[Mapping[str, Any]],
) -> list[RevisionInfo]:
    """Normalize Cloud Run v2/Knative service traffic & revisions into canonical `RevisionInfo` entries."""
    raw_status = service_obj.get("status")
    status: Mapping[str, Any] = raw_status if isinstance(raw_status, Mapping) else {}
    raw_traffic = status.get("traffic")
    traffic_entries: list[Any] = raw_traffic if isinstance(raw_traffic, list) else []
    weight_by_rev: dict[str, int] = {}
    url_by_rev: dict[str, str] = {}
    for t in traffic_entries:
        if not isinstance(t, Mapping):
            continue
        rname = str(t.get("revisionName") or "")
        if rname:
            weight_by_rev[rname] = weight_by_rev.get(rname, 0) + int(t.get("percent") or 0)
            if t.get("url"):
                url_by_rev[rname] = str(t["url"])

    service_url = str(status.get("url") or "")
    out: list[RevisionInfo] = []
    for item in raw_revisions:
        raw_meta = item.get("metadata")
        meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else {}
        raw_spec = item.get("spec")
        spec: Mapping[str, Any] = raw_spec if isinstance(raw_spec, Mapping) else {}
        raw_rstat = item.get("status")
        rstat: Mapping[str, Any] = raw_rstat if isinstance(raw_rstat, Mapping) else {}
        name = str(meta.get("name") or "")
        created = str(meta.get("creationTimestamp") or "")
        raw_containers = spec.get("containers")
        containers: list[Any] = raw_containers if isinstance(raw_containers, list) else []
        image = str(containers[0].get("image") or "") if containers and isinstance(containers[0], Mapping) else ""
        raw_conds = rstat.get("conditions")
        conds: list[Any] = raw_conds if isinstance(raw_conds, list) else []
        ready_status = ""
        ready_reason = ""
        for c in conds:
            if isinstance(c, Mapping) and c.get("type") == "Ready":
                ready_status = str(c.get("status") or "")
                ready_reason = str(c.get("reason") or "")
                break
        is_ready = ready_status.lower() == "true"
        health_state = "Healthy" if is_ready else ("Unhealthy" if ready_status.lower() == "false" else "")
        running_state = "Running" if is_ready else (ready_reason or "Failed" if ready_status.lower() == "false" else "Activating")
        out.append(
            RevisionInfo(
                name=name,
                active=is_ready or weight_by_rev.get(name, 0) > 0,
                traffic_weight=weight_by_rev.get(name, 0),
                health_state=health_state,
                running_state=running_state,
                created_time=created,
                image=image,
                fqdn=(url_by_rev.get(name) or service_url).replace("https://", "").rstrip("/"),
            )
        )
    return out


def _fetch_cloud_run_service_and_revisions(
    service_name: str,
    *,
    project_id: str,
    region: str,
    timeout_s: float = 25.0,
) -> tuple[dict[str, Any], list[RevisionInfo]]:
    svc = _run_gcloud_json(
        ["run", "services", "describe", service_name, f"--region={region}", f"--project={project_id}"],
        timeout_s=timeout_s,
    )
    revs_raw = _run_gcloud_json(
        [
            "run",
            "revisions",
            "list",
            f"--service={service_name}",
            f"--region={region}",
            f"--project={project_id}",
            "--limit=20",
        ],
        timeout_s=timeout_s,
    )
    svc_map = dict(svc) if isinstance(svc, Mapping) else {}
    return svc_map, _normalize_cloud_run_revisions(svc_map, revs_raw or [])


def _cmd_status_gcp(args: argparse.Namespace) -> int:
    project_id = str(getattr(args, "project", "") or os.environ.get("GCP_PROJECT_ID") or "").strip()
    region = str(getattr(args, "region", "") or os.environ.get("GCP_REGION") or "us-central1").strip()
    service_name = str(getattr(args, "service", "") or os.environ.get("GCP_CLOUD_RUN_SERVICE") or "argus-verify-api").strip()
    known_url = str(getattr(args, "url", "") or os.environ.get("GCP_CLOUD_RUN_URL") or "").strip()
    cp_error: str | None = None
    svc: dict[str, Any] = {}
    revs: list[RevisionInfo] = []
    health: dict[str, Any] = {"status": "no_ingress"}

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        health_fut = (
            pool.submit(_fetch_health_json, known_url, timeout_s=float(args.health_timeout))
            if known_url
            else None
        )
        cp_fut = (
            pool.submit(
                _fetch_cloud_run_service_and_revisions,
                service_name,
                project_id=project_id,
                region=region,
                timeout_s=float(args.arm_timeout),
            )
            if project_id
            else None
        )
        if cp_fut is not None:
            try:
                svc, revs = cp_fut.result()
            except Exception as exc:
                cp_error = f"{type(exc).__name__}: {exc}"
        if health_fut is not None:
            health = health_fut.result()

    raw_svc_status = svc.get("status")
    svc_status: Mapping[str, Any] = raw_svc_status if isinstance(raw_svc_status, Mapping) else {}
    url = str(svc_status.get("url") or "") or known_url
    if not known_url and url:
        health = _fetch_health_json(url, timeout_s=float(args.health_timeout))

    active_serving = select_current_serving_revision(revs)
    warm_standby = select_verified_lkg_revision(revs, exclude_revision=active_serving.name if active_serving else None)
    raw_sec_posture = health.get("security_posture")
    sec_posture: Mapping[str, Any] = raw_sec_posture if isinstance(raw_sec_posture, Mapping) else {}
    kek_mode = str(sec_posture.get("vault_kek_custody_mode") or "UNCONFIGURED")
    durable_mounted = bool(health.get("durable_state_mounted", False))
    try:
        from argus_verify.capabilities import assess_vault_kek_portability

        kek_portability = assess_vault_kek_portability(
            durable_state_mounted=durable_mounted,
            kek_custody_mode=kek_mode,
        )
    except Exception:
        is_portable = (not durable_mounted) or (
            kek_mode in ("EXTERNAL_ENV_KEK_ZERO_DISK_KEY", "EXTERNAL_MEMORY_KEK_ZERO_DISK_KEY")
        )
        kek_portability = {
            "durable_state_mounted": durable_mounted,
            "kek_custody_mode": kek_mode,
            "portable_for_clean_machine_dr": is_portable,
            "portable_for_dr": is_portable,
            "risk_code": "OK" if is_portable else "NON_PORTABLE_CO_LOCATED_VAULT_KEK",
            "remediation_hint": None,
        }
    report = {
        "cloud": "gcp",
        "project": project_id,
        "region": region,
        "service": service_name,
        "url": url,
        "control_plane_degraded": cp_error is not None,
        "control_plane_error": cp_error,
        "traffic": svc_status.get("traffic"),
        "active_serving_revision": active_serving.name if active_serving else None,
        "active_serving_health": active_serving.health_state if active_serving else None,
        "active_serving_running_state": active_serving.running_state if active_serving else None,
        "warm_rollback_standby_revision": warm_standby.name if warm_standby else None,
        "zero_ghcr_rollback_ready": warm_standby is not None,
        "vault_kek_portability": kek_portability,
        "revisions": [
            {
                "name": r.name,
                "active": r.active,
                "traffic_weight": r.traffic_weight,
                "health_state": r.health_state,
                "running_state": r.running_state,
                "created_time": r.created_time,
                "image": r.image,
            }
            for r in revs
        ],
        "live_health": health,
    }
    print(json.dumps(report, indent=2))
    return 0 if health.get("status") in ("ok", "halted") else 1


def _cmd_rollback_gcp(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    project_id = str(getattr(args, "project", "") or os.environ.get("GCP_PROJECT_ID") or "").strip()
    region = str(getattr(args, "region", "") or os.environ.get("GCP_REGION") or "us-central1").strip()
    service_name = str(getattr(args, "service", "") or os.environ.get("GCP_CLOUD_RUN_SERVICE") or "argus-verify-api").strip()
    if not project_id:
        print(json.dumps({"rolled_back": False, "error": "MISSING_GCP_PROJECT_ID"}, indent=2), file=sys.stderr)
        return 1
    target_rev = args.to_revision
    current_name: str | None = None
    svc_url = str(getattr(args, "url", "") or os.environ.get("GCP_CLOUD_RUN_URL") or "").strip()
    if not target_rev:
        svc, revs = _fetch_cloud_run_service_and_revisions(service_name, project_id=project_id, region=region)
        raw_rb_status = svc.get("status")
        svc_status = raw_rb_status if isinstance(raw_rb_status, Mapping) else {}
        svc_url = svc_url or str(svc_status.get("url") or "")
        current = select_current_serving_revision(revs)
        current_name = current.name if current else None
        standby = select_verified_lkg_revision(revs, exclude_revision=current_name)
        if standby is None:
            print(
                json.dumps(
                    {
                        "rolled_back": False,
                        "error": "NO_WARM_STANDBY_REVISION_AVAILABLE",
                        "current_serving_revision": current_name,
                        "hint": "Pass --to-revision <rev> or run release-and-deploy.yml rollback_to_image",
                    },
                    indent=2,
                ),
                file=sys.stderr,
            )
            return 1
        target_rev = standby.name

    flip_cmd = [
        _gcloud_exe(),
        "run",
        "services",
        "update-traffic",
        service_name,
        f"--region={region}",
        f"--project={project_id}",
        f"--to-revisions={target_rev}=100",
        "--quiet",
        "--format=json",
    ]
    if args.dry_run:
        print(json.dumps({"cloud": "gcp", "dry_run": True, "target_revision": target_rev, "command": flip_cmd}, indent=2))
        return 0

    t_flip = time.perf_counter()
    proc = subprocess.run(flip_cmd, capture_output=True, text=True, encoding="utf-8", timeout=45, check=False)
    if proc.returncode != 0:
        print(json.dumps({"rolled_back": False, "error": proc.stderr.strip()}, indent=2), file=sys.stderr)
        return 1
    flip_s = round(time.perf_counter() - t_flip, 3)

    if not svc_url:
        svc = _run_gcloud_json(["run", "services", "describe", service_name, f"--region={region}", f"--project={project_id}"])
        raw_st = svc.get("status") if isinstance(svc, Mapping) else None
        svc_url = str(raw_st.get("url") or "") if isinstance(raw_st, Mapping) else ""
    from scripts.verify_deployment import verify_live_or_local_target

    api_tok = os.environ.get(args.api_token_env, "").strip() or None if args.api_token_env else None
    rep = verify_live_or_local_target(
        svc_url,
        mode="sidecar",
        api_token=api_tok,
        cold_start_wait_s=float(args.wait_seconds),
        expected_revision=target_rev,
        allow_halted=bool(args.allow_halted),
    )
    total_s = round(time.perf_counter() - t0, 3)
    out = {
        "cloud": "gcp",
        "rolled_back": rep.passed,
        "target_revision": target_rev,
        "previous_revision": current_name,
        "traffic_flip_seconds": flip_s,
        "total_verified_seconds": total_s,
        "zero_ghcr_dependency": True,
        "verification": rep.to_dict(),
    }
    print(json.dumps(out, indent=2))
    return 0 if rep.passed else 1


def _cmd_audit_oidc_gcp(args: argparse.Namespace) -> int:
    project_id = str(getattr(args, "project", "") or os.environ.get("GCP_PROJECT_ID") or "").strip()
    pool_id = str(getattr(args, "wif_pool", "") or "github-actions-pool").strip()
    provider_id = str(getattr(args, "wif_provider", "") or "github-oidc").strip()
    if not project_id:
        print(json.dumps({"passed": False, "error": "MISSING_GCP_PROJECT_ID"}, indent=2), file=sys.stderr)
        return 1
    prov = _run_gcloud_json([
        "iam",
        "workload-identity-pools",
        "providers",
        "describe",
        provider_id,
        f"--workload-identity-pool={pool_id}",
        "--location=global",
        f"--project={project_id}",
    ])
    report = audit_gcp_wif_provider(prov if isinstance(prov, Mapping) else {})
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


def _az_exe() -> str:
    az = shutil.which("az")
    if not az:
        raise RuntimeError("Azure CLI (`az`) not found on PATH")
    return az


def _run_az_json(args: Sequence[str], *, timeout_s: float = 30.0) -> Any:
    proc = subprocess.run(
        [_az_exe(), *args, "-o", "json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"az {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def _fetch_health_json(
    url: str,
    *,
    timeout_s: float = 60.0,
    per_attempt_timeout_s: float = 25.0,
) -> dict[str, Any]:
    """Scale-to-zero aware HTTPS `/health` probe with cold-wake retry budget and latency timing."""
    req = urllib.request.Request(f"{url.rstrip('/')}/health", headers={"Accept": "application/json"})
    deadline = time.monotonic() + max(2.0, float(timeout_s))
    last_err = "unknown error"
    attempt = 0
    while True:
        attempt += 1
        t0 = time.perf_counter()
        remaining = max(1.0, deadline - time.monotonic())
        step_timeout = min(per_attempt_timeout_s, remaining)
        try:
            with urllib.request.urlopen(req, timeout=step_timeout) as resp:
                parsed = dict(json.loads(resp.read().decode("utf-8")))
                parsed["_probe_latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
                parsed["_probe_attempts"] = attempt
                return parsed
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if time.monotonic() >= deadline - 0.5:
                return {"status": "unreachable", "error": last_err, "_probe_attempts": attempt}
            time.sleep(min(1.5, max(0.2, deadline - time.monotonic())))


def _normalize_aca_revisions(raw_items: Sequence[Mapping[str, Any]]) -> list[RevisionInfo]:
    out: list[RevisionInfo] = []
    for item in raw_items:
        props = item.get("properties") or {}
        tpl = props.get("template") or {}
        c0 = (tpl.get("containers") or [{}])[0]
        out.append(
            RevisionInfo(
                name=str(item.get("name") or ""),
                active=bool(props.get("active", False)),
                traffic_weight=int(props.get("trafficWeight") or 0),
                health_state=str(props.get("healthState") or ""),
                running_state=str(props.get("runningState") or ""),
                created_time=str(props.get("createdTime") or ""),
                image=str(c0.get("image") or ""),
                fqdn=str(props.get("fqdn") or ""),
            )
        )
    return out


def _resolve_subscription_id(explicit: str | None = None) -> str:
    if explicit and explicit.strip():
        return explicit.strip()
    env_sub = os.environ.get("AZURE_SUBSCRIPTION_ID", "").strip()
    if env_sub:
        return env_sub
    return DEFAULT_AZURE_SUBSCRIPTION_ID


def _fetch_aca_app_and_revisions_fast(
    app_name: str,
    resource_group: str,
    *,
    subscription_id: str | None = None,
    timeout_s: float = 25.0,
) -> tuple[dict[str, Any], list[RevisionInfo]]:
    """Query ACA app + revisions via fast direct `az rest` ARM API (bypasses slow `containerapp` extension load)."""
    sub_id = _resolve_subscription_id(subscription_id)
    base_url = (
        f"https://management.azure.com/subscriptions/{sub_id}/resourceGroups/{resource_group}"
        f"/providers/Microsoft.App/containerApps/{app_name}"
    )
    app_obj = _run_az_json(
        ["rest", "--method", "get", "--url", f"{base_url}?api-version=2024-03-01"],
        timeout_s=timeout_s,
    )
    revs_payload = _run_az_json(
        ["rest", "--method", "get", "--url", f"{base_url}/revisions?api-version=2024-03-01"],
        timeout_s=timeout_s,
    )
    raw_revs = revs_payload.get("value") if isinstance(revs_payload, Mapping) else (revs_payload or [])
    return (dict(app_obj) if isinstance(app_obj, Mapping) else {}), _normalize_aca_revisions(raw_revs or [])


def _list_aca_revisions(app_name: str, resource_group: str, *, subscription_id: str | None = None) -> list[RevisionInfo]:
    try:
        _, revs = _fetch_aca_app_and_revisions_fast(app_name, resource_group, subscription_id=subscription_id)
        return revs
    except Exception:
        raw = _run_az_json(
            ["containerapp", "revision", "list", "--name", app_name, "--resource-group", resource_group],
            timeout_s=45.0,
        )
        return _normalize_aca_revisions(raw or [])


def _cmd_status(args: argparse.Namespace) -> int:
    if getattr(args, "cloud", "azure") == "gcp":
        return _cmd_status_gcp(args)
    known_url = str(getattr(args, "url", "") or "").strip() or (
        DEFAULT_CANONICAL_SIDECAR_URL if args.app == "argus-verify-api-62xhee" else ""
    )
    arm_error: str | None = None
    app: dict[str, Any] = {}
    revs: list[RevisionInfo] = []
    health: dict[str, Any] = {"status": "no_ingress"}

    # Probe live HTTPS data-plane CONCURRENTLY with Azure ARM control-plane so a slow/degraded ARM
    # never blinds the 3 a.m. responder from immediately seeing `/health`!
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        health_fut = (
            pool.submit(_fetch_health_json, known_url, timeout_s=float(args.health_timeout))
            if known_url
            else None
        )
        arm_fut = pool.submit(
            _fetch_aca_app_and_revisions_fast,
            args.app,
            args.resource_group,
            subscription_id=getattr(args, "subscription_id", None),
            timeout_s=float(args.arm_timeout),
        )
        try:
            app, revs = arm_fut.result()
        except Exception as exc:
            arm_error = f"{type(exc).__name__}: {exc}"
        if health_fut is not None:
            health = health_fut.result()

    cfg = (app.get("properties") or {}).get("configuration") or {}
    ingress = cfg.get("ingress") or {}
    fqdn = str(ingress.get("fqdn") or "")
    url = f"https://{fqdn}" if fqdn else known_url
    if not known_url and url:
        health = _fetch_health_json(url, timeout_s=float(args.health_timeout))

    active_serving = select_current_serving_revision(revs)
    warm_standby = select_verified_lkg_revision(revs, exclude_revision=active_serving.name if active_serving else None)
    if (
        health.get("status") == "unreachable"
        and active_serving is not None
        and active_serving.running_state == "Activating"
    ):
        health = {
            **health,
            "status": "activating_cold_start",
            "note": (
                f"Revision '{active_serving.name}' is actively waking from ScaledToZero; "
                "re-run with `--health-timeout 90` or wait 15s."
            ),
        }
    raw_sec_posture = health.get("security_posture")
    sec_posture: Mapping[str, Any] = raw_sec_posture if isinstance(raw_sec_posture, Mapping) else {}
    kek_mode = str(sec_posture.get("vault_kek_custody_mode") or "UNCONFIGURED")
    durable_mounted = bool(health.get("durable_state_mounted", False))
    try:
        from argus_verify.capabilities import assess_vault_kek_portability

        kek_portability = assess_vault_kek_portability(
            durable_state_mounted=durable_mounted,
            kek_custody_mode=kek_mode,
        )
    except Exception:
        is_portable = (not durable_mounted) or (
            kek_mode in ("EXTERNAL_ENV_KEK_ZERO_DISK_KEY", "EXTERNAL_MEMORY_KEK_ZERO_DISK_KEY")
        )
        kek_portability = {
            "durable_state_mounted": durable_mounted,
            "kek_custody_mode": kek_mode,
            "portable_for_clean_machine_dr": is_portable,
            "portable_for_dr": is_portable,
            "risk_code": "OK" if is_portable else "NON_PORTABLE_CO_LOCATED_VAULT_KEK",
            "remediation_hint": (
                None
                if is_portable
                else "Escrow 32-byte ARGUS_VAULT_KEK_HEX into Azure Key Vault and out-of-band offline custody."
            ),
        }
    report = {
        "app": args.app,
        "resource_group": args.resource_group,
        "url": url,
        "arm_control_plane_degraded": arm_error is not None,
        "arm_error": arm_error,
        "active_revisions_mode": cfg.get("activeRevisionsMode"),
        "traffic": ingress.get("traffic"),
        "active_serving_revision": active_serving.name if active_serving else None,
        "active_serving_health": active_serving.health_state if active_serving else None,
        "active_serving_running_state": active_serving.running_state if active_serving else None,
        "warm_rollback_standby_revision": warm_standby.name if warm_standby else None,
        "zero_ghcr_rollback_ready": warm_standby is not None and cfg.get("activeRevisionsMode") == "Multiple",
        "vault_kek_portability": kek_portability,
        "revisions": [
            {
                "name": r.name,
                "active": r.active,
                "traffic_weight": r.traffic_weight,
                "health_state": r.health_state,
                "running_state": r.running_state,
                "created_time": r.created_time,
                "image": r.image,
            }
            for r in revs
        ],
        "live_health": health,
    }
    print(json.dumps(report, indent=2))
    return 0 if health.get("status") in ("ok", "halted") else 1


def _cmd_rollback(args: argparse.Namespace) -> int:
    if getattr(args, "cloud", "azure") == "gcp":
        return _cmd_rollback_gcp(args)
    t0 = time.perf_counter()
    target_rev = args.to_revision
    current_name: str | None = None
    fqdn = ""
    if not target_rev:
        revs = _list_aca_revisions(args.app, args.resource_group)
        current = select_current_serving_revision(revs)
        current_name = current.name if current else None
        standby = select_verified_lkg_revision(revs, exclude_revision=current_name)
        if standby is None:
            print(
                json.dumps(
                    {
                        "rolled_back": False,
                        "error": "NO_WARM_STANDBY_REVISION_AVAILABLE",
                        "current_serving_revision": current_name,
                        "hint": "Pass --to-revision <rev> or run release-and-deploy.yml rollback_to_image",
                    },
                    indent=2,
                ),
                file=sys.stderr,
            )
            return 1
        target_rev = standby.name
        if standby.fqdn and "--" in standby.fqdn:
            # Revision FQDN `<app>--<suffix>.<env-domain>` -> canonical app FQDN `<app>.<env-domain>`
            head, dot, tail = standby.fqdn.partition(".")
            if dot and "--" in head:
                fqdn = f"{head.split('--', 1)[0]}.{tail}"

    # Pure Envoy traffic-weight flip: zero GHCR pull, zero GitHub Actions build!
    flip_cmd = [
        _az_exe(),
        "containerapp",
        "ingress",
        "traffic",
        "set",
        "--name",
        args.app,
        "--resource-group",
        args.resource_group,
        "--revision-weight",
        f"{target_rev}=100",
        "-o",
        "json",
    ]
    if args.dry_run:
        print(json.dumps({"dry_run": True, "target_revision": target_rev, "command": flip_cmd}, indent=2))
        return 0

    t_flip = time.perf_counter()
    proc = subprocess.run(flip_cmd, capture_output=True, text=True, encoding="utf-8", timeout=45, check=False)
    if proc.returncode != 0:
        print(json.dumps({"rolled_back": False, "error": proc.stderr.strip()}, indent=2), file=sys.stderr)
        return 1
    flip_s = round(time.perf_counter() - t_flip, 3)

    if not fqdn:
        app = _run_az_json(["containerapp", "show", "--name", args.app, "--resource-group", args.resource_group])
        fqdn = str(((app.get("properties") or {}).get("configuration") or {}).get("ingress", {}).get("fqdn") or "")
    url = f"https://{fqdn}"
    from scripts.verify_deployment import verify_live_or_local_target

    api_tok = os.environ.get(args.api_token_env, "").strip() or None if args.api_token_env else None
    rep = verify_live_or_local_target(
        url,
        mode="sidecar",
        api_token=api_tok,
        cold_start_wait_s=float(args.wait_seconds),
        expected_revision=target_rev,
        allow_halted=bool(args.allow_halted),
    )
    total_s = round(time.perf_counter() - t0, 3)
    out = {
        "rolled_back": rep.passed,
        "target_revision": target_rev,
        "previous_revision": current_name,
        "traffic_flip_seconds": flip_s,
        "total_verified_seconds": total_s,
        "zero_ghcr_dependency": True,
        "verification": rep.to_dict(),
    }
    print(json.dumps(out, indent=2))
    return 0 if rep.passed else 1


def _cmd_audit_oidc(args: argparse.Namespace) -> int:
    if getattr(args, "cloud", "azure") == "gcp":
        return _cmd_audit_oidc_gcp(args)
    creds = _run_az_json(["ad", "app", "federated-credential", "list", "--id", args.client_id])
    allowed = (
        frozenset(s.strip() for s in args.allow_subject if s.strip())
        if args.allow_subject
        else DEFAULT_ALLOWED_OIDC_SUBJECTS
    )
    report = audit_oidc_federated_credentials(creds or [], allowed_subjects=allowed)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


def _cmd_cost_forecast(args: argparse.Namespace) -> int:
    if getattr(args, "cloud", "azure") == "gcp":
        gcp_ceiling = Decimal(args.budget_ceiling if args.budget_ceiling != "95.00" else "275.00")
        report = estimate_monthly_gcp_cost_usd(
            monthly_requests=args.monthly_requests,
            llm_investigations_per_month=args.llm_investigations,
            daily_llm_spend_cap_usd=Decimal(args.daily_llm_cap),
            budget_ceiling_usd=gcp_ceiling,
        )
        print(json.dumps(report, indent=2))
        return 0 if report["within_budget_ceiling"] else 1
    report = estimate_monthly_azure_cost_usd(
        monthly_requests=args.monthly_requests,
        llm_investigations_per_month=args.llm_investigations,
        daily_llm_spend_cap_usd=Decimal(args.daily_llm_cap),
        budget_ceiling_usd=Decimal(args.budget_ceiling),
    )
    print(json.dumps(report, indent=2))
    return 0 if report["within_budget_ceiling"] else 1


def _inspect_enclave_scitt_summary(state_root: Path) -> dict[str, Any]:
    """Read-only inspection of `<state_dir>/scitt_log.jsonl` (never modifies vault or log files)."""
    log_path = state_root / "scitt_log.jsonl"
    if not log_path.is_file():
        return {"present": False, "healthy": True, "tree_size": 0, "root_hash": "", "error": None}
    from argus_verify.transparency import JsonlFileLogStore, compute_merkle_root, merkle_leaf_hash

    store = JsonlFileLogStore(log_path, fsync=True)
    ok_disk, disk_err = store.verify_disk_integrity()
    if not ok_disk:
        return {"present": True, "healthy": False, "tree_size": 0, "root_hash": "", "error": disk_err}
    entries = store.load_entries()
    root_hash = compute_merkle_root([merkle_leaf_hash(e) for e in entries]).hex() if entries else ""
    return {
        "present": True,
        "healthy": True,
        "tree_size": len(entries),
        "root_hash": root_hash,
        "error": None,
    }


def _cmd_incident_status(args: argparse.Namespace) -> int:
    from argus_verify.emergency_halt import check_enclave_evidence_freeze_or_halt
    from argus_verify.incident_response import IncidentCommanderController

    state_root = Path(args.state_dir)
    ctrl = IncidentCommanderController(state_dir=state_root)
    scitt_summary = _inspect_enclave_scitt_summary(state_root)
    freeze_reason = check_enclave_evidence_freeze_or_halt(state_root / "vault" if (state_root / "vault").is_dir() else state_root)
    payload = {
        "state_dir": str(state_root.resolve()),
        "emergency_halt": ctrl.emergency_halt.get_state().to_dict(),
        "evidence_freeze_active": freeze_reason is not None,
        "evidence_freeze_reason": freeze_reason,
        "scitt_log": scitt_summary,
        "quarantine": ctrl.quarantine_registry.snapshot(),
        "incidents": ctrl.list_incidents(active_only=bool(args.active_only)),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_incident_check_freeze(args: argparse.Namespace) -> int:
    """Strictly read-only Evidence Preservation Freeze & SCITT disk integrity check (never creates .enclave_vault_kek)."""
    from argus_verify.emergency_halt import check_enclave_evidence_freeze_or_halt

    state_root = Path(args.state_dir)
    vault_dir = state_root / "vault"
    target = vault_dir if vault_dir.is_dir() else state_root
    freeze_reason = check_enclave_evidence_freeze_or_halt(target)
    scitt_summary = _inspect_enclave_scitt_summary(state_root)
    out = {
        "state_dir": str(state_root.resolve()),
        "checked_dir": str(target.resolve()),
        "evidence_freeze_active": freeze_reason is not None,
        "freeze_reason": freeze_reason,
        "vault_shredding_blocked": freeze_reason is not None,
        "scitt_log": scitt_summary,
    }
    print(json.dumps(out, indent=2))
    return 0


def _cmd_incident_declare(args: argparse.Namespace) -> int:
    from argus_verify.incident_response import IncidentCommanderController

    state_root = Path(args.state_dir)
    ctrl = IncidentCommanderController(state_dir=state_root)
    scitt_summary = _inspect_enclave_scitt_summary(state_root)
    rec = ctrl.declare_incident(
        declared_by=args.actor,
        declared_role=args.role,
        severity=args.severity,
        symptom_summary=args.symptom,
        harmed_population=args.harmed,
        first_harm_at_utc=args.first_harm_utc,
        stop_mutations=not bool(args.no_halt),
        scitt_tree_size_at_declare=int(scitt_summary["tree_size"]),
        scitt_root_hash_at_declare=str(scitt_summary["root_hash"]),
    )
    print(json.dumps(rec, indent=2))
    return 0


def _cmd_incident_par(args: argparse.Namespace) -> int:
    from argus_verify.incident_response import (
        IncidentCommanderController,
        compute_incident_blast_radius_par,
    )

    state_root = Path(args.state_dir)
    bundles_root = (
        Path(args.bundles_dir)
        if getattr(args, "bundles_dir", None)
        else (state_root / "bundles" if (state_root / "bundles").is_dir() else state_root)
    )
    ctrl = IncidentCommanderController(state_dir=state_root)
    par = compute_incident_blast_radius_par(
        incident_id=args.incident_id,
        bundles_dir=bundles_root,
        harm_started_at_utc=args.start_utc,
        harm_stopped_at_utc=args.stop_utc,
        compiler_key_ids=args.compiler_key_id or (),
    )
    scanned_count = len(list(bundles_root.glob("*.zip"))) if bundles_root.is_dir() else 0
    out: dict[str, Any] = {
        "bundles_dir_scanned": str(bundles_root.resolve()),
        "total_bundles_in_dir": scanned_count,
        "par": par.to_dict(),
        "quarantined_entries": [],
    }
    if args.quarantine:
        _rec, entries = ctrl.quarantine_blast_radius(
            incident_id=args.incident_id,
            par=par,
            quarantined_by=args.actor,
            reason=args.reason,
        )
        out["quarantined_entries"] = [e.to_dict() for e in entries]
    print(json.dumps(out, indent=2))
    return 0


def _cmd_incident_handover(args: argparse.Namespace) -> int:
    from argus_verify.incident_response import IncidentCommanderController

    ctrl = IncidentCommanderController(state_dir=Path(args.state_dir))
    rec = ctrl.handover_command_role(
        incident_id=args.incident_id,
        role=args.role,
        outgoing_holder=args.outgoing,
        incoming_holder=args.incoming,
        confirm_incident_id=args.confirm_incident_id,
        confirm_active_harm_status=args.confirm_status,
        briefing_summary=args.briefing,
    )
    print(json.dumps(rec, indent=2))
    return 0


def _cmd_incident_hypothesis(args: argparse.Namespace) -> int:
    from argus_verify.incident_response import IncidentCommanderController

    ctrl = IncidentCommanderController(state_dir=Path(args.state_dir))
    rec = ctrl.register_hypothesis(
        incident_id=args.incident_id,
        proposed_by=args.actor,
        statement=args.statement,
        falsifying_test=args.falsifying_test,
    )
    print(json.dumps(rec, indent=2))
    return 0


def _cmd_incident_remediate(args: argparse.Namespace) -> int:
    from argus_verify.incident_response import IncidentCommanderController

    ctrl = IncidentCommanderController(state_dir=Path(args.state_dir))
    rec = ctrl.record_person_remediation(
        incident_id=args.incident_id,
        bundle_id=args.bundle_id,
        disposition=args.disposition,
        remediated_by=args.actor,
        rationale=args.rationale,
        replacement_bundle_id=args.replacement_bundle_id,
        fincen_item_1b_xml_sha256=args.item_1b_sha256,
        restriction_lifted_verified=not bool(args.restriction_not_lifted),
    )
    print(json.dumps(rec, indent=2))
    return 0


def _cmd_incident_notice(args: argparse.Namespace) -> int:
    from argus_verify.incident_response import IncidentCommanderController, compile_incident_notice

    ctrl = IncidentCommanderController(state_dir=Path(args.state_dir))
    existing = ctrl.get_incident(args.incident_id)
    notice = compile_incident_notice(
        incident_id=args.incident_id,
        audience=args.audience,
        issued_by=args.actor,
        known_facts=args.known,
        unknown_facts=args.unknown,
        remediation_taken=args.remediation,
        next_update_at_utc=args.next_update_utc,
        contact_channel=args.contact,
        par_summary=existing.get("blast_radius_par"),
    )
    rec = ctrl.attach_communication_notice(incident_id=args.incident_id, notice=notice)
    print(json.dumps({"notice": notice, "incident_status": rec["status"]}, indent=2))
    return 0


def _cmd_incident_recover_scitt(args: argparse.Namespace) -> int:
    """Single-command fail-closed torn SCITT JSONL tail recovery with automatic STH discovery from sealed bundles."""
    from argus_verify.bundle import read_hardened_bundle_zip
    from argus_verify.canonical import loads_strict_json
    from argus_verify.transparency import JsonlFileLogStore, SignedTreeHead, verify_signed_tree_head

    state_root = Path(args.state_dir)
    log_path = state_root / "scitt_log.jsonl"
    log_pub_pem = Path(args.log_pub).read_bytes()
    expected_sth: SignedTreeHead | None = None
    sth_source = "explicit"

    if args.expected_sth:
        raw_sth = loads_strict_json(Path(args.expected_sth).read_bytes())
        expected_sth = SignedTreeHead.from_dict(dict(raw_sth))
    else:
        # Auto-discover the highest-tree_size cryptographically verified STH embedded in sealed bundles
        bundles_root = state_root / "bundles" if (state_root / "bundles").is_dir() else state_root
        best_sth: SignedTreeHead | None = None
        for zp in sorted(bundles_root.glob("*.zip"), key=lambda p: p.name):
            try:
                members = read_hardened_bundle_zip(zp.read_bytes())
                receipt_raw = members.get("scitt_receipt.json")
                if not receipt_raw:
                    continue
                receipt = loads_strict_json(receipt_raw)
                sth_dict = receipt.get("sth") if isinstance(receipt, Mapping) else None
                if not isinstance(sth_dict, Mapping):
                    continue
                cand = SignedTreeHead.from_dict(dict(sth_dict))
                ok_sth, _errs = verify_signed_tree_head(cand, log_pub_pem)
                if ok_sth and (best_sth is None or cand.tree_size > best_sth.tree_size):
                    best_sth = cand
                    sth_source = f"auto_bundle:{zp.name}"
            except Exception:
                continue
        expected_sth = best_sth

    if expected_sth is None:
        print(
            json.dumps(
                {
                    "recovered": False,
                    "error": "NO_VERIFIED_STH_FOUND: pass --expected-sth <sth.json> or ensure sealed bundles contain signed scitt_receipt.json",
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2

    store = JsonlFileLogStore(log_path, fsync=True)
    rec_res = store.recover_torn_tail(expected_sth=expected_sth, log_public_key_pem=log_pub_pem)
    post_summary = _inspect_enclave_scitt_summary(state_root)
    out = {
        "recovered": bool(post_summary["healthy"]),
        "sth_source": sth_source,
        "expected_tree_size": expected_sth.tree_size,
        "expected_root_hash": expected_sth.root_hash,
        "recovery_result": rec_res,
        "post_recovery_scitt": post_summary,
    }
    print(json.dumps(out, indent=2))
    return 0 if post_summary["healthy"] else 1


def _cmd_incident_resume_and_close(args: argparse.Namespace) -> int:
    """Record post-restart/re-trigger proof, resume Emergency Halt via exact readback, and enforce 5-Gate Cold-Ember closeout."""
    from argus_verify.incident_response import IncidentCommanderController
    from argus_verify.safeguard_monitor import run_safeguard_surveillance_self_test

    state_root = Path(args.state_dir)
    ctrl = IncidentCommanderController(state_dir=state_root)
    surv = run_safeguard_surveillance_self_test()
    scitt_summary = _inspect_enclave_scitt_summary(state_root)

    ctrl.record_restart_and_retrigger_proof(
        incident_id=args.incident_id,
        verified_by=args.actor,
        retrigger_scenario=args.retrigger_scenario,
        retrigger_passed=bool(surv.all_healthy and scitt_summary["healthy"]),
        post_restart_health_digest=surv.report_digest,
        detail=args.retrigger_detail,
    )

    if ctrl.emergency_halt.is_halted:
        ctrl.emergency_halt.resume(
            resumed_by=args.actor,
            reason=args.resume_reason,
            confirm_halt_id=args.confirm_halt_id,
        )

    closed = ctrl.close_incident_cold_ember(
        incident_id=args.incident_id,
        closed_by=args.actor,
        safeguards_all_healthy=bool(surv.all_healthy),
        scitt_log_healthy=bool(scitt_summary["healthy"]),
        queue_backlog_accounted=not bool(args.backlog_unaccounted),
        preventive_check_ref=args.preventive_check,
        next_drill_due_utc=args.next_drill_utc,
        closeout_summary=args.closeout_summary,
    )
    out = {
        "closed": closed["status"] == "CLOSED_COLD_EMBER",
        "incident_id": closed["incident_id"],
        "status": closed["status"],
        "safeguards_passed": f"{surv.passed_count}/{surv.total_count}",
        "scitt_log": scitt_summary,
        "emergency_halt_active": ctrl.emergency_halt.is_halted,
        "evidence_freeze_active": ctrl.quarantine_registry.is_evidence_frozen()[0],
        "closeout_certificate": closed.get("closeout_certificate"),
    }
    print(json.dumps(out, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ARGUS 3 a.m. Operator Control Plane: live posture, zero-GHCR traffic-flip rollback, incident command, OIDC audit & FinOps."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Inspect live Cloud Run or ACA revisions, warm LKG standby, KEK DR portability & /health")
    p_st.add_argument("--cloud", choices=("gcp", "azure"), default="gcp")
    p_st.add_argument("--project", default=None, help="GCP Project ID (defaults to GCP_PROJECT_ID)")
    p_st.add_argument("--region", default="us-central1", help="GCP Cloud Run region")
    p_st.add_argument("--service", default="argus-verify-api", help="GCP Cloud Run service name")
    p_st.add_argument("--app", default="argus-verify-api-62xhee")
    p_st.add_argument("--resource-group", default="rg-argus-verify-free")
    p_st.add_argument("--subscription-id", default=None)
    p_st.add_argument("--url", default=None, help="Optional direct HTTPS sidecar URL (bypass control-plane discovery)")
    p_st.add_argument("--health-timeout", type=float, default=60.0, help="Cold-wake aware HTTPS /health budget (s)")
    p_st.add_argument("--arm-timeout", type=float, default=25.0, help="Control-plane query timeout (s)")

    p_rb = sub.add_parser("rollback", help="Instant zero-GHCR traffic-weight flip to warm healthy LKG revision (Cloud Run or ACA)")
    p_rb.add_argument("--cloud", choices=("gcp", "azure"), default="gcp")
    p_rb.add_argument("--project", default=None, help="GCP Project ID (defaults to GCP_PROJECT_ID)")
    p_rb.add_argument("--region", default="us-central1", help="GCP Cloud Run region")
    p_rb.add_argument("--service", default="argus-verify-api", help="GCP Cloud Run service name")
    p_rb.add_argument("--url", default=None, help="Optional direct HTTPS sidecar URL")
    p_rb.add_argument("--app", default="argus-verify-api-62xhee")
    p_rb.add_argument("--resource-group", default="rg-argus-verify-free")
    p_rb.add_argument("--to-revision", default=None, help="Explicit revision name (auto-selects warm LKG standby if omitted)")
    p_rb.add_argument("--api-token-env", default=None)
    p_rb.add_argument("--allow-halted", action="store_true", help="Permit rollback verification while Vital Emergency Halt is latched")
    p_rb.add_argument("--wait-seconds", type=float, default=60.0)
    p_rb.add_argument("--dry-run", action="store_true")

    p_oidc = sub.add_parser("audit-oidc", help="Audit GCP Workload Identity Federation or Entra ID OIDC credentials fail-closed")
    p_oidc.add_argument("--cloud", choices=("gcp", "azure"), default="gcp")
    p_oidc.add_argument("--project", default=None, help="GCP Project ID (defaults to GCP_PROJECT_ID)")
    p_oidc.add_argument("--wif-pool", default="github-actions-pool")
    p_oidc.add_argument("--wif-provider", default="github-oidc")
    p_oidc.add_argument("--client-id", default="9717d506-69d7-44d7-b763-5d8ffa0c2d46")
    p_oidc.add_argument("--allow-subject", action="append", default=[])

    p_cost = sub.add_parser("cost-forecast", help="Deterministic exact-Decimal GCP ($300) or Azure ($100) monthly cost forecast")
    p_cost.add_argument("--cloud", choices=("gcp", "azure"), default="gcp")
    p_cost.add_argument("--monthly-requests", type=int, default=50_000)
    p_cost.add_argument("--llm-investigations", type=int, default=500)
    p_cost.add_argument("--daily-llm-cap", default="5.00")
    p_cost.add_argument("--budget-ceiling", default="95.00")

    p_ist = sub.add_parser("incident-status", help="Inspect local/mounted enclave incidents, SCITT log, halt latch & quarantine state")
    p_ist.add_argument("--state-dir", required=True)
    p_ist.add_argument("--active-only", action="store_true")

    p_ifrz = sub.add_parser("incident-check-freeze", help="Read-only Evidence Preservation Freeze & SCITT disk integrity check")
    p_ifrz.add_argument("--state-dir", required=True)

    p_idec = sub.add_parser("incident-declare", help="Declare an incident in <2s by observed harm and latch containment + evidence freeze")
    p_idec.add_argument("--state-dir", required=True)
    p_idec.add_argument("--actor", required=True)
    p_idec.add_argument("--role", default="operator")
    p_idec.add_argument("--severity", choices=("SEV-1", "SEV-2", "SEV-3"), default="SEV-1")
    p_idec.add_argument("--symptom", required=True)
    p_idec.add_argument("--harmed", required=True, help="Harmed population or pseudonymous entity_id (never raw customer PII)")
    p_idec.add_argument("--first-harm-utc", default=None)
    p_idec.add_argument("--no-halt", action="store_true")

    p_ipar = sub.add_parser("incident-par", help="Compute Blast-Radius Person Accountability Report (PAR) and optionally quarantine")
    p_ipar.add_argument("--state-dir", required=True)
    p_ipar.add_argument("--bundles-dir", default=None, help="Optional bundles directory (auto-detects <state-dir>/bundles if omitted)")
    p_ipar.add_argument("--incident-id", required=True)
    p_ipar.add_argument("--start-utc", default=None)
    p_ipar.add_argument("--stop-utc", default=None)
    p_ipar.add_argument("--compiler-key-id", action="append", default=[])
    p_ipar.add_argument("--quarantine", action="store_true")
    p_ipar.add_argument("--actor", default="ic-operator")
    p_ipar.add_argument("--reason", default="Quarantined during active incident PAR sweep")

    p_iho = sub.add_parser("incident-handover", help="Aloud challenge-readback command role handover")
    p_iho.add_argument("--state-dir", required=True)
    p_iho.add_argument("--incident-id", required=True)
    p_iho.add_argument("--role", choices=("incident_commander", "operations_lead", "communications_lead", "mlro_authority"), required=True)
    p_iho.add_argument("--outgoing", required=True)
    p_iho.add_argument("--incoming", required=True)
    p_iho.add_argument("--confirm-incident-id", required=True)
    p_iho.add_argument("--confirm-status", required=True)
    p_iho.add_argument("--briefing", required=True)

    p_ihyp = sub.add_parser("incident-hypothesis", help="Register a competing root-cause hypothesis with explicit falsifying test")
    p_ihyp.add_argument("--state-dir", required=True)
    p_ihyp.add_argument("--incident-id", required=True)
    p_ihyp.add_argument("--actor", required=True)
    p_ihyp.add_argument("--statement", required=True)
    p_ihyp.add_argument("--falsifying-test", required=True)

    p_irem = sub.add_parser("incident-remediate", help="Record person-level mending for one quarantined PAR bundle")
    p_irem.add_argument("--state-dir", required=True)
    p_irem.add_argument("--incident-id", required=True)
    p_irem.add_argument("--bundle-id", required=True)
    p_irem.add_argument(
        "--disposition",
        choices=("RESTRICTION_LIFTED_AND_NOTIFIED", "SUPERSEDED_UNFILED", "CORRECTED_FINCEN_ITEM_1B", "REVERIFIED_SOUND_NO_HARM"),
        required=True,
    )
    p_irem.add_argument("--actor", required=True)
    p_irem.add_argument("--rationale", required=True)
    p_irem.add_argument("--replacement-bundle-id", default=None)
    p_irem.add_argument("--item-1b-sha256", default=None)
    p_irem.add_argument("--restriction-not-lifted", action="store_true")

    p_intc = sub.add_parser("incident-notice", help="Compile and attach a 31 U.S.C. 5318(g)(2)-guarded plain-truth notice")
    p_intc.add_argument("--state-dir", required=True)
    p_intc.add_argument("--incident-id", required=True)
    p_intc.add_argument("--audience", choices=("AFFECTED_CUSTOMER_NOTICE", "SUPERVISORY_MLRO_EXAMINER_NOTICE"), required=True)
    p_intc.add_argument("--actor", required=True)
    p_intc.add_argument("--known", required=True)
    p_intc.add_argument("--unknown", required=True)
    p_intc.add_argument("--remediation", required=True)
    p_intc.add_argument("--next-update-utc", required=True)
    p_intc.add_argument("--contact", required=True)

    p_isc = sub.add_parser("incident-recover-scitt", help="Fail-closed torn SCITT JSONL tail recovery with automatic STH discovery")
    p_isc.add_argument("--state-dir", required=True)
    p_isc.add_argument("--log-pub", required=True)
    p_isc.add_argument("--expected-sth", default=None)

    p_icl = sub.add_parser("incident-resume-and-close", help="Verify 9/9 safeguards + SCITT, resume Emergency Halt, and execute 5-Gate Cold-Ember closeout")
    p_icl.add_argument("--state-dir", required=True)
    p_icl.add_argument("--incident-id", required=True)
    p_icl.add_argument("--actor", required=True)
    p_icl.add_argument("--confirm-halt-id", required=True)
    p_icl.add_argument("--resume-reason", required=True)
    p_icl.add_argument("--retrigger-scenario", required=True)
    p_icl.add_argument("--retrigger-detail", required=True)
    p_icl.add_argument("--preventive-check", required=True)
    p_icl.add_argument("--next-drill-utc", required=True)
    p_icl.add_argument("--closeout-summary", required=True)
    p_icl.add_argument("--backlog-unaccounted", action="store_true")

    args = parser.parse_args(argv)
    watchdog_s = (
        max(120, int(getattr(args, "wait_seconds", 60.0)) + 90)
        if args.cmd == "rollback"
        else max(90, int(getattr(args, "health_timeout", 60.0)) + 30)
    )
    faulthandler.dump_traceback_later(watchdog_s, exit=True)
    try:
        if args.cmd == "status":
            return _cmd_status(args)
        if args.cmd == "rollback":
            return _cmd_rollback(args)
        if args.cmd == "audit-oidc":
            return _cmd_audit_oidc(args)
        if args.cmd == "cost-forecast":
            return _cmd_cost_forecast(args)
        if args.cmd == "incident-status":
            return _cmd_incident_status(args)
        if args.cmd == "incident-check-freeze":
            return _cmd_incident_check_freeze(args)
        if args.cmd == "incident-declare":
            return _cmd_incident_declare(args)
        if args.cmd == "incident-par":
            return _cmd_incident_par(args)
        if args.cmd == "incident-handover":
            return _cmd_incident_handover(args)
        if args.cmd == "incident-hypothesis":
            return _cmd_incident_hypothesis(args)
        if args.cmd == "incident-remediate":
            return _cmd_incident_remediate(args)
        if args.cmd == "incident-notice":
            return _cmd_incident_notice(args)
        if args.cmd == "incident-recover-scitt":
            return _cmd_incident_recover_scitt(args)
        if args.cmd == "incident-resume-and-close":
            return _cmd_incident_resume_and_close(args)
        return 2
    finally:
        faulthandler.cancel_dump_traceback_later()


if __name__ == "__main__":
    raise SystemExit(main())
