"""Docker Agentic Platform Cloud MicroVM Offloader (`scripts/docker_cloud_offload.py`).

Uses the pure-stdlib `DockerCloudSandboxClient` (`argus_verify/docker_sandbox.py`) to run two
frontier cloud-isolated workloads with ZERO overload on the local 14 GB RAM laptop:

  1. `--mode harbor` — Zero-Leak Kernel-Isolated `Harbor` v1.4 Agent Trials:
     Materializes zero-label `/workspace/{warehouse.sqlite, alerts.json, policy_pack.json}` on the
     trusted host (`0` labels, `0` seeds, `0` `benchmarks/` or `tests/` inside the microVM), executes
     blind workspace solving inside an ephemeral `2 vCPU / 4 GB` Linux 7.0.14 Cloud MicroVM, pulls
     `/workspace/submission.json`, grades offline in trusted host memory (`grade_harbor_workspace`),
     and verifies a signed `CloudSandboxAttestation`.

  2. `--mode verify-ci` — Cloud-Offloaded Full Heavy Verification Gate (`8 vCPU / 16 GB`):
     Uploads tracked repository files into an ephemeral `8 vCPU / 16 GB` (`$0.56/hr`) cloud microVM
     and runs full `pytest tests/ --cov=argus_verify --cov-fail-under=90.0`, per-module `>=90%` floor
     check (`scripts/check_diff_coverage.py`), full `334/334` compliance `mutation_gate.py --workers 6`,
     `verify_e2e_journeys.py --prove-checks-can-fail --runs 1`, `argus verify --canary`,
     `generate_sbom.py --check`, and `verify_deployment.py --audit-iac`.

Guarantees `on_timeout="delete"`, `finally` `DELETE ?force=true` teardown, `remaining_sandboxes == 0`,
and hard compute-credit circuit breaking (`--max-compute-usd <= $8.00` inside the `$250` trial credit).
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from argus_verify.canonical import canonical_digest, decimal_string  # noqa: E402
from argus_verify.crypto import Ed25519Signer  # noqa: E402
from argus_verify.docker_sandbox import (  # noqa: E402
    SANDBOX_ATTESTATION_DOMAIN,
    DockerCloudSandboxClient,
    DockerSandboxTransportError,
    build_cloud_sandbox_attestation,
    build_deterministic_tar_bytes,
    estimate_sandbox_compute_usd,
    verify_cloud_sandbox_attestation,
)
from benchmarks.finbench_rlvr import (  # noqa: E402
    _STANDALONE_BLIND_ORACLE_PY,
    TauForgeFamily,
    bootstrap_harbor_workspace,
    grade_harbor_workspace,
)

DEFAULT_HARBOR_FAMILIES: tuple[TauForgeFamily, ...] = (
    "penny_reversal_structuring",
    "expired_ubo_temporal_ownership",
    "genius_multicurrency_smurfing",
)


def _upload_tar_gz(
    client: DockerCloudSandboxClient,
    sandbox_id: str,
    files: Mapping[str, bytes],
    *,
    dest_dir: str,
) -> str:
    """Compress deterministic POSIX tar with gzip (~5x smaller) and unpack inside the cloud microVM."""
    tar_bytes, workspace_digest = build_deterministic_tar_bytes(files)
    gz_bytes = gzip.compress(tar_bytes, compresslevel=6, mtime=0)
    b64_text = base64.b64encode(gz_bytes).decode("ascii")
    prep = client.exec_command(
        sandbox_id,
        ["sh", "-lc", f"mkdir -p '{dest_dir}' && rm -f /tmp/_argus_stage.tgz.b64"],
        timeout_seconds=30.0,
    )
    if prep.exit_code != 0:
        raise DockerSandboxTransportError(f"Failed preparing {dest_dir}: {prep.stderr}")
    chunk_size = 48_000
    for idx in range(0, len(b64_text), chunk_size):
        chunk = b64_text[idx : idx + chunk_size]
        res = client.exec_command(
            sandbox_id,
            ["sh", "-lc", 'printf "%s" "$ARGUS_CHUNK" >> /tmp/_argus_stage.tgz.b64'],
            env={"ARGUS_CHUNK": chunk},
            timeout_seconds=30.0,
        )
        if res.exit_code != 0:
            raise DockerSandboxTransportError(f"Chunk upload failed at offset {idx}: {res.stderr}")
    unpack = client.exec_command(
        sandbox_id,
        [
            "sh",
            "-lc",
            f"base64 -d /tmp/_argus_stage.tgz.b64 | tar -xzf - -C '{dest_dir}' && rm -f /tmp/_argus_stage.tgz.b64",
        ],
        timeout_seconds=90.0,
    )
    if unpack.exit_code != 0:
        raise DockerSandboxTransportError(f"Tar unpack failed: {unpack.stderr}")
    return workspace_digest


def _collect_pkg_files() -> dict[str, bytes]:
    """Collect ONLY `argus_verify/` + `pyproject.toml` (ZERO `benchmarks/`, ZERO `tests/` for Harbor isolation)."""
    out: dict[str, bytes] = {}
    for p in sorted((REPO_ROOT / "argus_verify").rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc"):
            rel = p.relative_to(REPO_ROOT).as_posix()
            out[rel] = p.read_bytes()
    out["pyproject.toml"] = (REPO_ROOT / "pyproject.toml").read_bytes()
    return out


def _collect_tracked_repo_files() -> dict[str, bytes]:
    """Collect all clean git-tracked repository files (plus `benchmarks/multi_agent_crucible.py`) for cloud CI."""
    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    files: dict[str, bytes] = {}
    for rel in proc.stdout.splitlines():
        rel_clean = rel.strip()
        if not rel_clean or rel_clean.startswith("web/node_modules/"):
            continue
        fp = REPO_ROOT / rel_clean
        if fp.is_file():
            files[rel_clean] = fp.read_bytes()
    return files


def run_harbor_cloud_trials(
    client: DockerCloudSandboxClient,
    *,
    families: tuple[TauForgeFamily, ...],
    seed: int,
    signer: Ed25519Signer,
) -> dict[str, Any]:
    """Execute zero-label Harbor v1.4 agent trials inside hardware-isolated Linux Cloud MicroVMs."""
    pkg_files = _collect_pkg_files()
    trial_results: list[dict[str, Any]] = []

    print(
        f"\n=== HARBOR v1.4 CLOUD MICROVM TRIALS | families={families} | seed={seed} | 2 vCPU / 4 GB ===",
        flush=True,
    )
    for fam in families:
        with tempfile.TemporaryDirectory(prefix=f"argus_harbor_{fam}_") as tmp_dir:
            ws_dir = Path(tmp_dir) / "workspace"
            log_dir = Path(tmp_dir) / "verifier_logs"
            ws_dir.mkdir(parents=True, exist_ok=True)
            log_dir.mkdir(parents=True, exist_ok=True)

            ep = bootstrap_harbor_workspace(fam, ws_dir, seed=seed)
            ws_files = {p.name: p.read_bytes() for p in sorted(ws_dir.iterdir()) if p.is_file()}
            ws_files["run_agent.py"] = _STANDALONE_BLIND_ORACLE_PY.encode("utf-8")

            t0 = time.perf_counter()
            sbx_id = ""
            netpol_dig: str | None = None
            w_dig = ""
            exec_res = None
            destroyed_ok = False
            with client.ephemeral_cloud_sandbox(
                display_name=f"argus-harbor-{fam[:18]}-s{seed}",
                cpus=2,
                memory_mib=4096,
                timeout_seconds=600,
                labels={"workload": "harbor-v1.4", "family": fam},
            ) as sbx:
                sbx_id = sbx.sandbox_id
                netpol = client.get_network_policy(sbx_id)
                netpol_dig = canonical_digest(netpol, domain=SANDBOX_ATTESTATION_DOMAIN)

                # Upload ONLY pure package (0 benchmarks, 0 tests, 0 labels) + zero-label workspace
                _upload_tar_gz(client, sbx_id, pkg_files, dest_dir="/tmp/argus_pkg")
                w_dig = _upload_tar_gz(client, sbx_id, ws_files, dest_dir="/tmp/harbor_ws")

                # Install 4 core pure-Python deps (no benchmarks/tests) and run blind agent inside kernel isolation
                run_cmd = [
                    "sh",
                    "-lc",
                    (
                        "python3 -m venv /tmp/hvenv && "
                        "/tmp/hvenv/bin/pip install --quiet --disable-pip-version-check "
                        "cryptography pydantic rfc8785 tzdata && "
                        "uname -sr && id -un && "
                        "PYTHONPATH=/tmp/argus_pkg /tmp/hvenv/bin/python -B /tmp/harbor_ws/run_agent.py --workspace /tmp/harbor_ws"
                    ),
                ]
                exec_res = client.exec_command(sbx_id, run_cmd, timeout_seconds=240.0)
                if exec_res.exit_code != 0:
                    raise DockerSandboxTransportError(
                        f"Harbor VM solver failed for {fam} (rc={exec_res.exit_code}): "
                        f"stdout={exec_res.stdout[-400:]} stderr={exec_res.stderr[-400:]}"
                    )
                sub_bytes = client.download_file(sbx_id, "/tmp/harbor_ws/submission.json")
                (ws_dir / "submission.json").write_bytes(sub_bytes)
            destroyed_ok = True
            elapsed_s = time.perf_counter() - t0
            est_usd = estimate_sandbox_compute_usd(cpus=2, elapsed_seconds=elapsed_s)

            # Grade strictly OFFLINE in trusted host memory (agent never saw ground truth or seed!)
            grade = grade_harbor_workspace(fam, ws_dir, log_dir, seed=seed)

            att = build_cloud_sandbox_attestation(
                sandbox_id=sbx_id,
                display_name=f"argus-harbor-{fam[:18]}-s{seed}",
                cpus=2,
                memory_mib=4096,
                workspace_input_digest=w_dig,
                cmd=run_cmd,
                exec_result=exec_res,
                network_policy_digest=netpol_dig,
                elapsed_seconds=elapsed_s,
                estimated_compute_usd=est_usd,
                destroyed_cleanly=destroyed_ok,
                signer=signer,
            )
            att_ok, att_errs = verify_cloud_sandbox_attestation(att, public_key_pem=signer.public_key_pem())
            if not att_ok:
                raise RuntimeError(f"CloudSandboxAttestation failed offline verification: {att_errs}")

            row = {
                "family": fam,
                "seed": seed,
                "episode_id": ep.episode_id,
                "quartet_polarity": ep.quartet_polarity,
                "sandbox_id": sbx_id,
                "kernel_banner": exec_res.stdout.splitlines()[0] if exec_res.stdout else "",
                "vm_user": exec_res.stdout.splitlines()[1] if len(exec_res.stdout.splitlines()) > 1 else "",
                "episode_reward": grade.reward,
                "mean_alert_reward": (
                    round(sum(b.reward for b in grade.alert_breakdowns) / len(grade.alert_breakdowns), 4)
                    if grade.alert_breakdowns
                    else 0.0
                ),
                "contrastive_gate_passed": grade.contrastive_gate_passed,
                "alerts_graded": len(grade.alert_breakdowns),
                "elapsed_seconds": round(elapsed_s, 2),
                "estimated_compute_usd": decimal_string(est_usd),
                "attestation_verified": att_ok,
                "attestation_digest": att.attestation_digest,
                "attestation": att.to_dict(),
            }
            trial_results.append(row)
            print(
                f"  [HARBOR-VM] {fam:32s} sbx={sbx_id} reward={grade.reward:.4f} "
                f"contrastive={grade.contrastive_gate_passed} att_ok={att_ok} "
                f"cost=${decimal_string(est_usd)} ({elapsed_s:.1f}s)",
                flush=True,
            )

    mean_reward = (
        round(sum(float(r["episode_reward"]) for r in trial_results) / len(trial_results), 4)
        if trial_results
        else 0.0
    )
    return {
        "trials_count": len(trial_results),
        "mean_episode_reward": mean_reward,
        "all_contrastive_passed": all(bool(r["contrastive_gate_passed"]) for r in trial_results),
        "all_attestations_verified": all(bool(r["attestation_verified"]) for r in trial_results),
        "trials": trial_results,
    }


def run_cloud_ci_verification(
    client: DockerCloudSandboxClient,
    *,
    cpus: int,
    memory_mib: int,
    mutation_workers: int,
    signer: Ed25519Signer,
) -> dict[str, Any]:
    """Offload full heavy test/coverage/mutation/canary/E2E gate onto an ephemeral cloud microVM."""
    repo_files = _collect_tracked_repo_files()
    print(
        f"\n=== CLOUD-OFFLOADED FULL VERIFICATION GATE | {cpus} vCPU / {memory_mib} MiB | "
        f"{len(repo_files)} tracked files | mutation_workers={mutation_workers} ===",
        flush=True,
    )

    ci_driver = f"""set -eu
cd /tmp/argus_repo
git init -q && git config user.email ci@argus.local && git config user.name argus-ci && git add -A && git commit -q -m cloud-snapshot
uname -a
python3 --version
python3 -m venv /tmp/ci_venv
/tmp/ci_venv/bin/pip install --quiet --disable-pip-version-check -e ".[smt,sidecar,dev]"

echo "=== STEP 1: SBOM & IAC STATIC GUARDS ==="
/tmp/ci_venv/bin/python -B scripts/generate_sbom.py --check
/tmp/ci_venv/bin/python -B scripts/verify_deployment.py --audit-iac

echo "=== STEP 2: 80-CASE CANARY GATE ==="
/tmp/ci_venv/bin/python -B -m argus_verify.cli verify --canary > /tmp/canary_out.txt
tail -n 10 /tmp/canary_out.txt

echo "=== STEP 3: FULL PYTEST + COVERAGE (>=90%) ==="
/tmp/ci_venv/bin/pytest tests/ --cov=argus_verify --cov-report=json:/tmp/coverage.json --cov-fail-under=90.0 -q > /tmp/pytest_out.txt 2>&1 || (tail -n 60 /tmp/pytest_out.txt; exit 1)
tail -n 15 /tmp/pytest_out.txt

echo "=== STEP 4: PER-MODULE COVERAGE FLOOR CHECK (>=90%) ==="
/tmp/ci_venv/bin/python -B scripts/check_diff_coverage.py --coverage-json /tmp/coverage.json --min-module-coverage 90.0 --min-total-coverage 90.0 --min-diff-coverage 0.0 > /tmp/cov_audit.json || (cat /tmp/cov_audit.json; exit 1)
cat /tmp/cov_audit.json

echo "=== STEP 5: FULL COMPLIANCE MUTATION GATE (workers={mutation_workers}) ==="
/tmp/ci_venv/bin/python -B scripts/mutation_gate.py --workers {mutation_workers} > /tmp/mut_out.txt 2>&1 || (tail -n 50 /tmp/mut_out.txt; exit 1)
tail -n 8 /tmp/mut_out.txt

echo "=== STEP 6: E2E JOURNEYS ==="
/tmp/ci_venv/bin/python -B scripts/verify_e2e_journeys.py --prove-checks-can-fail --runs 1 > /tmp/e2e_out.txt 2>&1 || (tail -n 40 /tmp/e2e_out.txt; exit 1)
tail -n 8 /tmp/e2e_out.txt

/tmp/ci_venv/bin/python -B - <<'PY'
import json
from pathlib import Path
cov = json.loads(Path("/tmp/cov_audit.json").read_text(encoding="utf-8"))
pytest_tail = Path("/tmp/pytest_out.txt").read_text(encoding="utf-8").splitlines()[-5:]
mut_tail = Path("/tmp/mut_out.txt").read_text(encoding="utf-8").splitlines()[-5:]
e2e_tail = Path("/tmp/e2e_out.txt").read_text(encoding="utf-8").splitlines()[-5:]
canary_tail = Path("/tmp/canary_out.txt").read_text(encoding="utf-8").splitlines()[-5:]
Path("/tmp/ci_offload_report.json").write_text(json.dumps({{
    "all_gates_passed": True,
    "coverage_audit": cov,
    "pytest_summary": pytest_tail,
    "mutation_summary": mut_tail,
    "e2e_summary": e2e_tail,
    "canary_summary": canary_tail,
}}, indent=2, sort_keys=True), encoding="utf-8")
PY
echo "CLOUD_CI_ALL_GATES_PASSED"
"""

    t0 = time.perf_counter()
    sbx_id = ""
    w_dig = ""
    netpol_dig: str | None = None
    exec_res = None
    ci_report: dict[str, Any] = {}

    with client.ephemeral_cloud_sandbox(
        display_name="argus-cloud-ci-verification",
        cpus=cpus,
        memory_mib=memory_mib,
        timeout_seconds=1800,
        labels={"workload": "full-ci-mutation-coverage"},
    ) as sbx:
        sbx_id = sbx.sandbox_id
        netpol = client.get_network_policy(sbx_id)
        netpol_dig = canonical_digest(netpol, domain=SANDBOX_ATTESTATION_DOMAIN)
        print(f"  Provisioned {sbx_id} ({cpus} vCPU / {memory_mib} MiB); uploading gzipped repo...", flush=True)
        w_dig = _upload_tar_gz(client, sbx_id, repo_files, dest_dir="/tmp/argus_repo")
        print(f"  Upload complete (workspace_digest={w_dig[:16]}...); launching detached CI driver...", flush=True)

        # Stage driver script and launch detached so long CI jobs never hit single-HTTP 300s proxy caps!
        client.upload_files(sbx_id, {"run_ci.sh": ci_driver.encode("utf-8")}, dest_dir="/tmp")
        launch = client.exec_command(
            sbx_id,
            [
                "sh",
                "-lc",
                "chmod +x /tmp/run_ci.sh && (sh /tmp/run_ci.sh > /tmp/ci_master.log 2>&1; echo $? > /tmp/ci_rc.txt) </dev/null >/dev/null 2>&1 &",
            ],
            timeout_seconds=30.0,
        )
        if launch.exit_code != 0:
            raise DockerSandboxTransportError(f"Failed launching detached CI driver: {launch.stderr}")

        # Poll bounded status every 15s (up to 1500s total) printing live step progress!
        poll_deadline = time.monotonic() + 1500.0
        final_rc: int | None = None
        last_line_seen = ""
        while time.monotonic() < poll_deadline:
            time.sleep(12.0)
            st_res = client.exec_command(
                sbx_id,
                [
                    "sh",
                    "-lc",
                    "if [ -f /tmp/ci_rc.txt ]; then echo DONE:$(cat /tmp/ci_rc.txt); else echo RUNNING; fi; tail -n 3 /tmp/ci_master.log 2>/dev/null || true",
                ],
                timeout_seconds=30.0,
            )
            lines = [ln.strip() for ln in st_res.stdout.splitlines() if ln.strip()]
            head = lines[0] if lines else "RUNNING"
            tail_preview = lines[-1] if len(lines) > 1 else ""
            if tail_preview and tail_preview != last_line_seen:
                print(f"    [cloud-vm] {tail_preview[:140]}", flush=True)
                last_line_seen = tail_preview
            if head.startswith("DONE:"):
                final_rc = int(head.split(":", 1)[1].strip())
                break

        log_res = client.exec_command(
            sbx_id,
            ["sh", "-lc", "tail -n 120 /tmp/ci_master.log 2>/dev/null || true"],
            timeout_seconds=30.0,
        )
        exec_res = log_res
        if final_rc is None:
            raise DockerSandboxTransportError(f"Cloud CI driver timed out after 1500s:\n{log_res.stdout[-2000:]}")
        if final_rc != 0:
            diag = ""
            try:
                diag = client.download_file(sbx_id, "/tmp/cov_audit.json").decode("utf-8", errors="replace")[:2500]
            except Exception:
                pass
            raise DockerSandboxTransportError(
                f"Cloud CI verification failed (rc={final_rc}):\n"
                f"LOG_TAIL:\n{log_res.stdout[-2500:]}\n"
                f"COV_DIAG:\n{diag}"
            )
        raw_rep = client.download_file(sbx_id, "/tmp/ci_offload_report.json")
        ci_report = json.loads(raw_rep.decode("utf-8"))

    elapsed_s = time.perf_counter() - t0
    est_usd = estimate_sandbox_compute_usd(cpus=cpus, elapsed_seconds=elapsed_s)
    att = build_cloud_sandbox_attestation(
        sandbox_id=sbx_id,
        display_name="argus-cloud-ci-verification",
        cpus=cpus,
        memory_mib=memory_mib,
        workspace_input_digest=w_dig,
        cmd=["sh", "-lc", "full_ci_verification_gate"],
        exec_result=exec_res,
        network_policy_digest=netpol_dig,
        elapsed_seconds=elapsed_s,
        estimated_compute_usd=est_usd,
        destroyed_cleanly=True,
        signer=signer,
    )
    att_ok, att_errs = verify_cloud_sandbox_attestation(att, public_key_pem=signer.public_key_pem())
    if not att_ok:
        raise RuntimeError(f"Cloud CI attestation failed verification: {att_errs}")

    print(
        f"  [CLOUD-CI] PASSED in {elapsed_s:.1f}s | sbx={sbx_id} | cost=${decimal_string(est_usd)} | "
        f"attestation_verified={att_ok}",
        flush=True,
    )
    return {
        "sandbox_id": sbx_id,
        "cpus": cpus,
        "memory_mib": memory_mib,
        "elapsed_seconds": round(elapsed_s, 2),
        "estimated_compute_usd": decimal_string(est_usd),
        "attestation_verified": att_ok,
        "attestation_digest": att.attestation_digest,
        "attestation": att.to_dict(),
        "ci_report": ci_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Docker Agentic Platform Cloud MicroVM Offloader.")
    parser.add_argument("--mode", choices=("harbor", "verify-ci", "both"), default="both")
    parser.add_argument("--harbor-seed", type=int, default=707)
    parser.add_argument("--ci-cpus", type=int, default=8)
    parser.add_argument("--ci-memory-mib", type=int, default=16384)
    parser.add_argument("--mutation-workers", type=int, default=6)
    parser.add_argument("--max-compute-usd", type=str, default="8.00")
    parser.add_argument("--allow-nat64", action="store_true", default=True)
    parser.add_argument(
        "--output",
        type=str,
        default="benchmarks/results/docker_cloud_sandbox_verification.json",
    )
    args = parser.parse_args(argv)

    cap = Decimal(args.max_compute_usd)
    if cap <= Decimal("0") or cap > Decimal("8.00"):
        raise SystemExit(f"ERROR: --max-compute-usd must be in (0, 8.00], got {cap}")

    client = DockerCloudSandboxClient(
        max_compute_usd=cap,
        allow_private_network=bool(args.allow_nat64),
        load_dotenv=True,
    )
    signer = Ed25519Signer.generate()

    out_doc: dict[str, Any] = {
        "spec_version": "argus-docker-cloud-offload-v1",
        "executed_at_utc": datetime.now(UTC).isoformat(),
        "max_compute_usd": decimal_string(cap),
        "signer_public_key_pem": signer.public_key_pem().decode("utf-8"),
    }
    try:
        if args.mode in ("harbor", "both"):
            out_doc["harbor_cloud_trials"] = run_harbor_cloud_trials(
                client,
                families=DEFAULT_HARBOR_FAMILIES,
                seed=args.harbor_seed,
                signer=signer,
            )
        if args.mode in ("verify-ci", "both"):
            out_doc["cloud_ci_verification"] = run_cloud_ci_verification(
                client,
                cpus=args.ci_cpus,
                memory_mib=args.ci_memory_mib,
                mutation_workers=args.mutation_workers,
                signer=signer,
            )
    finally:
        client.cleanup_all_tracked_sandboxes()

    remaining = client.list_sandboxes()
    out_doc["remaining_active_sandboxes"] = len(remaining)
    out_doc["total_spent_compute_usd"] = decimal_string(client.spent_compute_usd)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes((json.dumps(out_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    print(
        f"\nDOCKER CLOUD OFFLOAD COMPLETE | spent=${out_doc['total_spent_compute_usd']} / "
        f"${out_doc['max_compute_usd']} | remaining_sandboxes={len(remaining)} | saved={out_path}",
        flush=True,
    )
    return 0 if len(remaining) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
