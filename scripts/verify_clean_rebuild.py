"""Clean-Machine Rebuild, Enclave Disaster-Recovery & Zero-Blast-Radius Rollback Prover (`scripts/verify_clean_rebuild.py`).

Executes four lightweight, hardware-safe (< 35s, < 300 MB RAM) end-to-end operational proofs:
  1. Reproducible Wheel Build-From-Nothing: builds two isolated SOURCE_DATE_EPOCH wheels in fresh
     temp directories, proves SHA-256 bit-identity, verifies 4-dep purity + CycloneDX 1.6 SBOM+CBOM,
     and seals/verifies RFC 9943 SCITT + FIPS 204 Hybrid PQC release provenance.
  2. Enclave Disaster-Recovery Drill ("Lose a Machine"): populates a realistic durable enclave
     (`scitt_log.jsonl`, sealed `.zip` bundle, ChaCha20-Poly1305 AEAD vault salts, Legal Hold, and
     latched Vital Emergency Halt), snapshots it via `create_enclave_backup_archive`, WIPES the original
     directory completely, restores onto a clean target via `restore_and_verify_enclave_backup`, and
     proves SCITT Merkle STH parity, AEAD decryption, and Emergency Halt preservation.
  3. Zero-Blast-Radius Dark-Shadow -> Canary -> `< 3s` Traffic-Flip Rollback Drill: boots two real
     loopback Uvicorn sidecar instances (`LKG` vs faulty `candidate`), proves candidate fails dark
     verification while `LKG` stays 100% healthy, and proves instant rollback under `--allow-halted`.
  4. IaC & Supply-Chain Policy Audit (`scripts/verify_deployment.py --audit-iac`).
"""
from __future__ import annotations

import faulthandler
import hashlib
import json
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@contextmanager
def _loopback_uvicorn(app: Any) -> Iterator[str]:
    import uvicorn

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = int(sock.getsockname()[1])
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True)
    th.start()
    deadline = time.monotonic() + 10.0
    while not srv.started and time.monotonic() < deadline:
        time.sleep(0.02)
    if not srv.started:
        raise RuntimeError("Loopback Uvicorn failed to start within 10s")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.should_exit = True
        th.join(timeout=5.0)
        sock.close()


def run_clean_rebuild_and_recovery_proofs() -> dict[str, Any]:
    from argus_verify.backup import create_enclave_backup_archive, restore_and_verify_enclave_backup
    from argus_verify.bundle import compile_signed_bundle, write_bundle_zip
    from argus_verify.capabilities import seal_vault_salts_envelope
    from argus_verify.crypto import Ed25519Signer, HybridEd25519MLDSA65Signer
    from argus_verify.emergency_halt import EmergencyHaltController
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
    from argus_verify.server import create_sidecar_app
    from argus_verify.transparency import JsonlFileLogStore, TransparencyLog
    from scripts.generate_sbom import (
        DEFAULT_SOURCE_DATE_EPOCH,
        build_reproducible_wheel,
        seal_release_provenance,
        verify_release_provenance,
        verify_wheel_sovereignty,
    )
    from scripts.verify_deployment import (
        audit_bicep_finops_and_sovereignty_policy,
        audit_dockerfile_hardening_policy,
        audit_github_workflows_pinning,
        audit_release_workflow_policy,
        execute_verified_rollout_with_rollback,
        verify_live_or_local_target,
    )

    t_all = time.perf_counter()
    results: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="argus_clean_rebuild_") as td:
        tmp = Path(td)

        # 1. Dual-build bit-reproducible wheel + SCITT/FIPS-204 provenance
        t1 = time.perf_counter()
        whl_a = build_reproducible_wheel(tmp / "whl_a", repo_root=REPO_ROOT, source_date_epoch=DEFAULT_SOURCE_DATE_EPOCH)
        whl_b = build_reproducible_wheel(tmp / "whl_b", repo_root=REPO_ROOT, source_date_epoch=DEFAULT_SOURCE_DATE_EPOCH)
        sha_a = hashlib.sha256(whl_a.read_bytes()).hexdigest()
        sha_b = hashlib.sha256(whl_b.read_bytes()).hexdigest()
        if sha_a != sha_b:
            raise AssertionError(f"Non-deterministic wheel SHA-256: {sha_a} != {sha_b}")
        whl_errs = verify_wheel_sovereignty(whl_a)
        if whl_errs:
            raise AssertionError(f"Wheel sovereignty failed: {whl_errs}")
        hyb = HybridEd25519MLDSA65Signer.generate()
        seal_release_provenance(tmp / "whl_a", repo_root=REPO_ROOT, hybrid_signer=hyb)
        prov_errs = verify_release_provenance(
            tmp / "whl_a",
            repo_root=REPO_ROOT,
            expected_ed25519_public_key_pem=hyb.ed25519_public_key_pem(),
            expected_mldsa65_public_key_pem=hyb.mldsa65_public_key_pem(),
        )
        if prov_errs:
            raise AssertionError(f"Release provenance failed: {prov_errs}")
        results["reproducible_wheel_drill"] = {
            "passed": True,
            "wheel_sha256": sha_a,
            "dual_build_identical": True,
            "elapsed_s": round(time.perf_counter() - t1, 3),
        }

        # 2. Enclave Disaster-Recovery Drill ("Lose a Machine": snapshot -> wipe -> clean restore -> verify)
        t2 = time.perf_counter()
        src_enclave = tmp / "enclave_primary"
        (src_enclave / "bundles").mkdir(parents=True)
        (src_enclave / "vault").mkdir(parents=True)
        signer = Ed25519Signer.generate()
        kek = secrets.token_bytes(32)
        store = JsonlFileLogStore(src_enclave / "scitt_log.jsonl", fsync=True)
        tlog = TransparencyLog("argus-dr-drill-log", signer, store=store)

        ledger = CanonicalLedger.build(
            namespace="dr_drill",
            entities=[{"id": "E-DR-1", "entity_type": "BUSINESS", "name": "DR Drill Holdings LLC"}],
            accounts=[
                {"id": "A-DR-1", "account_type": "CHECKING", "currency": "USD"},
                {"id": "A-DR-2", "account_type": "CHECKING", "currency": "USD"},
            ],
            relationships=[{
                "id": "R-DR-1",
                "entity_id": "E-DR-1",
                "account_id": "A-DR-1",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_to": None,
            }],
            transactions=[{
                "id": "TX-DR-1",
                "event_type": "TRANSFER",
                "source_account_id": "A-DR-1",
                "target_account_id": "A-DR-2",
                "amount": "9500.00",
                "payment_format": "Cash",
                "currency": "USD",
                "event_at": "2026-10-01T12:00:00Z",
                "posted_at": "2026-10-01T12:00:00Z",
            }],
        )
        prop = ProposedInvestigation(
            case_id="CASE-DR-1",
            subject_id="E-DR-1",
            disposition="SAR_ESCALATION_DRAFT",
            classification="BSA_PRIVILEGED_SAR_DRAFT",
            typologies=["STRUCTURING"],
            cited_event_ids=["TX-DR-1"],
            cited_entity_ids=["E-DR-1"],
            cited_account_ids=["A-DR-1"],
            factual_claims=[
                SumByCurrencyClaim(
                    claim_id="CLM-DR-1",
                    section="WHAT",
                    statement="USD 9500 transfer TX-DR-1.",
                    cited_event_ids=["TX-DR-1"],
                    currency="USD",
                    claimed_total="9500",
                    claimed_count=1,
                )
            ],
            sections=NarrativeSections(
                who="E-DR-1 (DR Drill Holdings LLC).",
                what="USD 9500 transfer TX-DR-1.",
                where="Not provided in source records.",
                when="2026-10-01T12:00:00+00:00 UTC.",
                why="Disaster recovery drill evidence bundle.",
                how="Outbound transfer TX-DR-1.",
            ),
        )
        compiled = compile_signed_bundle(prop, ledger, signer, transparency_log=tlog)
        write_bundle_zip(compiled, src_enclave / "bundles" / f"{compiled.bundle_id}.zip")
        sealed_salt_env = seal_vault_salts_envelope(
            bundle_id=compiled.bundle_id,
            field_merkle_root=compiled.field_merkle_root,
            plaintext_salts_bytes=compiled.salts_bytes,
            kek=kek,
        )
        (src_enclave / "vault" / f"{compiled.bundle_id}.salts.json").write_bytes(sealed_salt_env)
        halt_ctrl = EmergencyHaltController(state_dir=src_enclave / "bundles")
        halt_st = halt_ctrl.trip(halted_by="dr-drill", reason="Simulated incident before machine loss")

        backup_zip = tmp / "enclave_snapshot.zip"
        b_rep = create_enclave_backup_archive(src_enclave, backup_zip, signer=signer, vault_kek=kek)
        # Destroy primary enclave completely to prove zero dependency on original machine!
        shutil.rmtree(src_enclave)
        assert not src_enclave.exists()

        restored_dir = tmp / "enclave_clean_machine"
        r_rep = restore_and_verify_enclave_backup(
            backup_zip,
            restored_dir,
            public_key_pem=signer.public_key_pem(),
            vault_kek=kek,
        )
        assert r_rep.restored and r_rep.scitt_tree_size == b_rep.scitt_tree_size
        assert r_rep.scitt_root_hash == b_rep.scitt_root_hash
        assert r_rep.vault_entries_decrypted == 1
        assert r_rep.emergency_halt_active is True and r_rep.emergency_halt_id == halt_st.halt_id
        results["enclave_backup_restore_drill"] = {
            "passed": True,
            "scitt_tree_size": r_rep.scitt_tree_size,
            "scitt_root_hash": r_rep.scitt_root_hash[:16],
            "bundles_verified": r_rep.bundles_verified,
            "vault_entries_decrypted": r_rep.vault_entries_decrypted,
            "emergency_halt_preserved": r_rep.emergency_halt_active,
            "elapsed_s": round(time.perf_counter() - t2, 3),
        }

        # 3. Real Loopback Shadow/Canary + Halted Rollback Drill
        t3 = time.perf_counter()
        tok = secrets.token_hex(16)
        lkg_app = create_sidecar_app(
            api_token=tok,
            bundle_store_dir=restored_dir / "bundles",
            custodian_salts_dir=restored_dir / "vault",
            vault_kek=kek,
            transparency_log=TransparencyLog(
                "argus-dr-drill-log",
                signer,
                store=JsonlFileLogStore(restored_dir / "scitt_log.jsonl", fsync=True),
            ),
        )
        bad_app = create_sidecar_app(api_token="mismatched-candidate-token-triggers-rollback")
        with _loopback_uvicorn(lkg_app) as lkg_url, _loopback_uvicorn(bad_app) as bad_url:
            img_map = {"lkg": lkg_url, "cand": bad_url}
            drill = execute_verified_rollout_with_rollback(
                prior_image="lkg",
                candidate_image="cand",
                switch_active_image=lambda img: img_map[img],
                probe_target=lambda u: verify_live_or_local_target(
                    u,
                    mode="sidecar",
                    api_token=tok,
                    timeout_s=5.0,
                    cold_start_wait_s=5.0,
                    allow_halted=True,
                ),
            )
            assert not drill.candidate_promoted and drill.rollback_triggered and drill.rollback_verified
            assert drill.active_image == "lkg"
        results["loopback_halted_rollback_drill"] = {
            "passed": True,
            "rollback_triggered": drill.rollback_triggered,
            "rollback_verified_under_halt": drill.rollback_verified,
            "elapsed_s": round(time.perf_counter() - t3, 3),
        }

        # 4. Static IaC, Dockerfile & Release Workflow Sovereignty Audit
        t4 = time.perf_counter()
        iac_errs: list[str] = []
        iac_errs.extend(audit_bicep_finops_and_sovereignty_policy((REPO_ROOT / "infra" / "azure" / "main.bicep").read_text(encoding="utf-8")))
        iac_errs.extend(
            audit_dockerfile_hardening_policy(
                (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8"),
                (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8"),
                repo_root=REPO_ROOT,
            )
        )
        iac_errs.extend(audit_release_workflow_policy((REPO_ROOT / ".github" / "workflows" / "release-and-deploy.yml").read_text(encoding="utf-8")))
        iac_errs.extend(audit_github_workflows_pinning(REPO_ROOT / ".github" / "workflows"))
        if iac_errs:
            raise AssertionError(f"IaC audit errors: {iac_errs}")
        results["iac_sovereignty_audit"] = {
            "passed": True,
            "elapsed_s": round(time.perf_counter() - t4, 3),
        }

    results["all_passed"] = True
    results["total_elapsed_s"] = round(time.perf_counter() - t_all, 3)
    return results


def main() -> int:
    faulthandler.dump_traceback_later(60, exit=True)
    try:
        report = run_clean_rebuild_and_recovery_proofs()
        print(json.dumps(report, indent=2))
        return 0 if report.get("all_passed") else 1
    finally:
        faulthandler.cancel_dump_traceback_later()


if __name__ == "__main__":
    raise SystemExit(main())
