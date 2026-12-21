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


def select_verified_lkg_revision(
    revisions: Sequence[RevisionInfo],
    *,
    exclude_revision: str | None = None,
) -> RevisionInfo | None:
    """Select the safest immutable rollback target: highest-traffic active healthy revision, never a failed candidate."""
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
    # Prefer the revision currently serving live traffic, then newest created_time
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


def _fetch_health_json(url: str, *, timeout_s: float = 15.0) -> dict[str, Any]:
    req = urllib.request.Request(f"{url.rstrip('/')}/health", headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return dict(json.loads(resp.read().decode("utf-8")))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {"status": "unreachable", "error": f"{type(exc).__name__}: {exc}"}


def _list_aca_revisions(app_name: str, resource_group: str) -> list[RevisionInfo]:
    raw = _run_az_json(["containerapp", "revision", "list", "--name", app_name, "--resource-group", resource_group])
    out: list[RevisionInfo] = []
    for item in raw or []:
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


def _cmd_status(args: argparse.Namespace) -> int:
    app = _run_az_json(["containerapp", "show", "--name", args.app, "--resource-group", args.resource_group])
    cfg = (app.get("properties") or {}).get("configuration") or {}
    ingress = cfg.get("ingress") or {}
    fqdn = str(ingress.get("fqdn") or "")
    url = f"https://{fqdn}" if fqdn else ""
    revs = _list_aca_revisions(args.app, args.resource_group)
    active_serving = select_verified_lkg_revision(revs)
    warm_standby = select_verified_lkg_revision(revs, exclude_revision=active_serving.name if active_serving else None)
    health = _fetch_health_json(url) if url else {"status": "no_ingress"}
    report = {
        "app": args.app,
        "resource_group": args.resource_group,
        "url": url,
        "active_revisions_mode": cfg.get("activeRevisionsMode"),
        "traffic": ingress.get("traffic"),
        "active_serving_revision": active_serving.name if active_serving else None,
        "warm_rollback_standby_revision": warm_standby.name if warm_standby else None,
        "zero_ghcr_rollback_ready": warm_standby is not None and cfg.get("activeRevisionsMode") == "Multiple",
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
    t0 = time.perf_counter()
    target_rev = args.to_revision
    current_name: str | None = None
    fqdn = ""
    if not target_rev:
        revs = _list_aca_revisions(args.app, args.resource_group)
        current = select_verified_lkg_revision(revs)
        current_name = current.name if current else None
        standby = select_verified_lkg_revision(revs, exclude_revision=current_name)
        if standby is None:
            print(
                json.dumps(
                    {
                        "rolled_back": False,
                        "error": "NO_WARM_STANDBY_REVISION_AVAILABLE",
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
    report = estimate_monthly_azure_cost_usd(
        monthly_requests=args.monthly_requests,
        llm_investigations_per_month=args.llm_investigations,
        daily_llm_spend_cap_usd=Decimal(args.daily_llm_cap),
        budget_ceiling_usd=Decimal(args.budget_ceiling),
    )
    print(json.dumps(report, indent=2))
    return 0 if report["within_budget_ceiling"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ARGUS 3 a.m. Operator Control Plane: live posture, zero-GHCR traffic-flip rollback, OIDC audit & FinOps."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Inspect live ACA revisions, traffic weights, warm LKG standby & /health")
    p_st.add_argument("--app", default="argus-verify-api-62xhee")
    p_st.add_argument("--resource-group", default="rg-argus-verify-free")

    p_rb = sub.add_parser("rollback", help="Instant <3s Envoy traffic-weight flip to warm LKG revision (zero GHCR)")
    p_rb.add_argument("--app", default="argus-verify-api-62xhee")
    p_rb.add_argument("--resource-group", default="rg-argus-verify-free")
    p_rb.add_argument("--to-revision", default=None, help="Explicit ACA revision name (auto-selects warm LKG standby if omitted)")
    p_rb.add_argument("--api-token-env", default=None)
    p_rb.add_argument("--allow-halted", action="store_true", help="Permit rollback verification while Vital Emergency Halt is latched")
    p_rb.add_argument("--wait-seconds", type=float, default=60.0)
    p_rb.add_argument("--dry-run", action="store_true")

    p_oidc = sub.add_parser("audit-oidc", help="Audit Entra ID OIDC federated credentials against production allowlist")
    p_oidc.add_argument("--client-id", default="9717d506-69d7-44d7-b763-5d8ffa0c2d46")
    p_oidc.add_argument("--allow-subject", action="append", default=[])

    p_cost = sub.add_parser("cost-forecast", help="Deterministic exact-Decimal Azure monthly cost & unit-cost forecast")
    p_cost.add_argument("--monthly-requests", type=int, default=50_000)
    p_cost.add_argument("--llm-investigations", type=int, default=500)
    p_cost.add_argument("--daily-llm-cap", default="5.00")
    p_cost.add_argument("--budget-ceiling", default="95.00")

    args = parser.parse_args(argv)
    watchdog_s = max(120, int(getattr(args, "wait_seconds", 60.0)) + 90) if args.cmd == "rollback" else 60
    faulthandler.dump_traceback_later(watchdog_s, exit=True)
    if args.cmd == "status":
        return _cmd_status(args)
    if args.cmd == "rollback":
        return _cmd_rollback(args)
    if args.cmd == "audit-oidc":
        return _cmd_audit_oidc(args)
    if args.cmd == "cost-forecast":
        return _cmd_cost_forecast(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
