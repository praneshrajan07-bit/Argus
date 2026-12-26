"""Delivery Resilience, Fail-Closed Runtime, Same-Origin Workbench SRI & Proof-Carrying Backup/Restore Suite.

Zero `unittest.mock` usage: executes real Uvicorn loopback servers, real ChaCha20-Poly1305 AEAD
enclave vaults, real RFC 9162 SCITT transparency logs, real Emergency Halt latches, real signed
backup/restore archives, real CLI round-trips, and real adversarial falsifiers killing `M361`–`M364`.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import http.server
import json
import socket
import threading
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from argus_verify.backup import (
    BACKUP_MANIFEST_DOMAIN,
    BACKUP_MANIFEST_SIG_DOMAIN,
    EnclaveBackupError,
    create_enclave_backup_archive,
    restore_and_verify_enclave_backup,
)
from argus_verify.bundle import compile_signed_bundle, write_bundle_zip
from argus_verify.canonical import canonical_digest, canonical_json, sha256_hex
from argus_verify.capabilities import (
    PUBLIC_SHOWCASE_CAPABILITIES,
    EndpointCapability,
    RuntimeConfigError,
    SidecarAccessPolicy,
    is_loopback_host,
    is_non_loopback_runtime,
    seal_vault_salts_envelope,
    validate_runtime_environment_config,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer, serialize_signature_envelope
from argus_verify.emergency_halt import EmergencyHaltController
from argus_verify.ledger import CanonicalLedger
from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
from argus_verify.server import _HardenedSidecarASGIMiddleware, create_sidecar_app
from argus_verify.transparency import JsonlFileLogStore, TransparencyLog
from argus_verify.trust_root import InstitutionalTrustRoot, KeyGovernanceRecord
from argus_verify.ui.showcase import export_static_inspector_bundle
from scripts.ops_control import (
    DEFAULT_ALLOWED_OIDC_SUBJECTS,
    RevisionInfo,
    audit_oidc_federated_credentials,
    estimate_monthly_azure_cost_usd,
    select_verified_lkg_revision,
)
from scripts.verify_deployment import (
    audit_bicep_finops_and_sovereignty_policy,
    audit_dockerfile_hardening_policy,
    audit_release_workflow_policy,
    verify_live_or_local_target,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


@contextmanager
def _run_uvicorn_loopback(app: Any) -> Iterator[str]:
    import uvicorn

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = int(sock.getsockname()[1])

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started, "Loopback Uvicorn failed to start within 10s"
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()


def _sri_sha384(raw: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")


def _build_synthetic_web_dist(root: Path, *, omit_sri: bool = False) -> Path:
    assets_dir = root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    css_bytes = b"body { background: #0f172a; color: #f8fafc; }\n"
    js_bytes = b"console.log('argus-workbench-ready');\n"
    (assets_dir / "index-demo.css").write_bytes(css_bytes)
    (assets_dir / "index-demo.js").write_bytes(js_bytes)
    if omit_sri:
        html = (
            "<!doctype html><html><head>"
            '<link rel="stylesheet" href="/assets/index-demo.css">'
            '<script type="module" src="/assets/index-demo.js"></script>'
            "</head><body><div id='root'>ARGUS Workbench</div></body></html>\n"
        )
    else:
        html = (
            "<!doctype html><html><head>"
            f'<link rel="stylesheet" href="/assets/index-demo.css" integrity="{_sri_sha384(css_bytes)}" crossorigin="anonymous">'
            f'<script type="module" src="/assets/index-demo.js" integrity="{_sri_sha384(js_bytes)}" crossorigin="anonymous"></script>'
            "</head><body><div id='root'>ARGUS Workbench</div></body></html>\n"
        )
    (root / "index.html").write_text(html, encoding="utf-8")
    return root


def _populate_real_enclave_state(
    state_dir: Path,
    *,
    compiler_signer: Ed25519Signer,
    log_signer: Ed25519Signer,
    vault_kek: bytes,
    trigger_halt: bool = True,
) -> dict[str, Any]:
    """Create a real populated enclave state dir with SCITT log, signed bundle, AEAD vault, journals & optional halt."""
    bundles_dir = state_dir / "bundles"
    vault_dir = state_dir / "vault"
    bundles_dir.mkdir(parents=True, exist_ok=True)
    vault_dir.mkdir(parents=True, exist_ok=True)

    # 1. Real RFC 9162 SCITT log
    log_path = state_dir / "scitt_log.jsonl"
    store = JsonlFileLogStore(log_path, fsync=True)
    tlog = TransparencyLog("argus-dr-test-log", log_signer, store=store)
    tlog.append_digest_leaf({"event_type": "PRE_CHECKPOINT", "seq": 1})

    # 2. Real compiled & signed AML bundle .zip (also appends SCITT leaf #2)
    ledger = CanonicalLedger.build(
        namespace="dr-test",
        entities=[{"id": "E-DR-1", "name": "DR Drill Holdings LLC", "entity_type": "BUSINESS"}],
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
            "currency": "USD",
            "event_at": "2026-10-01T12:00:00Z",
            "posted_at": "2026-10-01T12:00:00Z",
        }],
    )
    prop = ProposedInvestigation(
        case_id="CASE-DR-001",
        subject_id="E-DR-1",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["OTHER_SUSPICIOUS"],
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
            ),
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
    compiled = compile_signed_bundle(prop, ledger, compiler_signer, transparency_log=tlog)
    sth = tlog.current_sth()
    bundle_id = compiled.bundle_id
    write_bundle_zip(compiled, bundles_dir / f"{bundle_id}.zip")
    (bundles_dir / "_idempotency_journal.jsonl").write_text('{"k":"idem-1"}\n', encoding="utf-8")
    (bundles_dir / "_DAILY_LLM_SPEND_LEDGER.json").write_text('{"day":"2026-12-21","spent_usd":"0.12"}\n', encoding="utf-8")

    # 3. Real AEAD-encrypted custodian salt envelope + co-located KEK (which backup MUST exclude!)
    aead_bytes = seal_vault_salts_envelope(
        bundle_id=bundle_id,
        field_merkle_root=compiled.field_merkle_root,
        plaintext_salts_bytes=compiled.salts_bytes,
        kek=vault_kek,
    )
    (vault_dir / f"{bundle_id}.salts.json").write_bytes(aead_bytes)
    (vault_dir / f"{bundle_id}.legal_holds.jsonl").write_text('{"hold_id":"HOLD-1"}\n', encoding="utf-8")
    (vault_dir / "_enclave_salt_seed.key").write_text("aa" * 32 + "\n", encoding="ascii")
    (vault_dir / ".enclave_vault_kek").write_text(vault_kek.hex() + "\n", encoding="ascii")

    # 4. Optional active Vital Emergency Halt latch
    halt_id: str | None = None
    if trigger_halt:
        ctrl = EmergencyHaltController(state_dir=bundles_dir)
        st = ctrl.trip(halted_by="mlro-dr", reason="DR drill emergency halt latch")
        halt_id = st.halt_id

    return {
        "bundle_id": bundle_id,
        "sth": sth,
        "halt_id": halt_id,
    }


def test_non_loopback_fail_closed_and_runtime_config_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove non-loopback zero-token fail-closed showcase guard (kills M361) & strict startup config validation."""
    assert is_loopback_host(None) is True
    assert is_loopback_host("") is True
    assert is_loopback_host("127.0.0.1") is True
    assert is_loopback_host("localhost") is True
    assert is_loopback_host("::1") is True
    assert is_loopback_host("testserver") is True
    assert is_loopback_host("0.0.0.0") is False
    assert is_loopback_host("10.0.0.5") is False
    assert is_loopback_host("argus-verify-api-62xhee.eastus2.azurecontainerapps.io") is False

    assert is_non_loopback_runtime({}) is False
    assert is_non_loopback_runtime({"ARGUS_DEPLOYMENT_PROFILE": "frontier-100usd"}) is True
    assert is_non_loopback_runtime({"ARGUS_DEPLOYMENT_PROFILE": "always-free"}) is True
    assert is_non_loopback_runtime({"ARGUS_BIND_HOST": "0.0.0.0"}) is True
    assert is_non_loopback_runtime({"KUBERNETES_SERVICE_HOST": "10.96.0.1"}) is True
    assert is_non_loopback_runtime({"WEBSITE_SITE_NAME": "argus-site"}) is True
    assert is_non_loopback_runtime(
        {"ARGUS_BIND_HOST": "0.0.0.0", "ARGUS_UNSAFE_ALLOW_UNAUTH_NONLOOPBACK": "1"}
    ) is False

    # Valid config passes
    valid_cfg = validate_runtime_environment_config({
        "ARGUS_PUBLIC_READONLY_SHOWCASE": "1",
        "ARGUS_DEPLOYMENT_PROFILE": "frontier-100usd",
        "ARGUS_MAX_DAILY_LLM_SPEND_USD": "5.00",
        "ARGUS_MAX_CONCURRENT_COMPUTE": "16",
        "ARGUS_INSPECTOR_MAX_ENTRIES": "256",
        "ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS": "30.0",
        "ARGUS_VAULT_KEK_HEX": "a" * 64,
    })
    assert valid_cfg["ARGUS_PUBLIC_READONLY_SHOWCASE"] is True
    assert valid_cfg["ARGUS_VAULT_KEK_HEX"] == "CONFIGURED_256_BIT"

    # Malformed runtime settings fail closed at startup
    for bad_env in (
        {"ARGUS_PUBLIC_READONLY_SHOWCASE": "maybe"},
        {"ARGUS_DEPLOYMENT_PROFILE": "unbounded-prod"},
        {"ARGUS_MAX_DAILY_LLM_SPEND_USD": "not-a-number"},
        {"ARGUS_MAX_DAILY_LLM_SPEND_USD": "-1"},
        {"ARGUS_MAX_DAILY_LLM_SPEND_USD": "9999"},
        {"ARGUS_MAX_CONCURRENT_COMPUTE": "abc"},
        {"ARGUS_MAX_CONCURRENT_COMPUTE": "0"},
        {"ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS": "bad"},
        {"ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS": "999"},
    ):
        with pytest.raises(RuntimeConfigError):
            validate_runtime_environment_config(bad_env)

    # SidecarAccessPolicy fail-closed check (kills M361!)
    pol = SidecarAccessPolicy(non_loopback_default_readonly=True)
    assert pol.is_effective_readonly_showcase is True
    anon = pol.authenticate(None)
    assert anon is not None and anon.capabilities == PUBLIC_SHOWCASE_CAPABILITIES
    allowed, status, code, _ = pol.check_request(auth_header=None, required=EndpointCapability.PROPOSE_COMPILE)
    assert allowed is False and status == 403 and code == "PUBLIC_SHOWCASE_READONLY"

    # Full FastAPI sidecar with ARGUS_BIND_HOST=0.0.0.0 and ZERO tokens MUST fail closed!
    monkeypatch.setenv("ARGUS_BIND_HOST", "0.0.0.0")
    monkeypatch.delenv("ARGUS_PUBLIC_READONLY_SHOWCASE", raising=False)
    app = create_sidecar_app()
    client = TestClient(app)
    health = client.get("/health").json()
    assert health["security_posture"]["public_readonly_showcase"] is True
    assert health["security_posture"]["non_loopback_default_readonly"] is True
    compile_resp = client.post("/v1/compile", json={})
    assert compile_resp.status_code == 403
    assert compile_resp.json()["error_code"] == "PUBLIC_SHOWCASE_READONLY"
    assert client.get("/inspector/demo").status_code == 200

    # Invalid env var blocks create_sidecar_app() startup cleanly
    monkeypatch.setenv("ARGUS_DEPLOYMENT_PROFILE", "broken-profile")
    with pytest.raises(RuntimeConfigError):
        create_sidecar_app()

    # Defense-in-depth per-request ASGI middleware guard on 0.0.0.0 socket with zero tokens
    monkeypatch.delenv("ARGUS_DEPLOYMENT_PROFILE", raising=False)
    monkeypatch.delenv("ARGUS_BIND_HOST", raising=False)

    async def _probe_0000_guard() -> int:
        sent_status = 0

        async def _inner(_scope: Any, _receive: Any, _send: Any) -> None:
            raise AssertionError("Inner ASGI app must not run on unauth 0.0.0.0 mutation")

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def _send(msg: Any) -> None:
            nonlocal sent_status
            if msg.get("type") == "http.response.start":
                sent_status = int(msg["status"])

        mw = _HardenedSidecarASGIMiddleware(_inner)
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/v1/compile",
            "server": ("0.0.0.0", 8000),
            "client": ("203.0.113.10", 54321),
            "headers": [(b"content-type", b"application/json")],
        }
        await mw(scope, _recv, _send)
        return sent_status

    assert asyncio.run(_probe_0000_guard()) == 403


def test_same_origin_workbench_serving_sri_and_path_traversal_guard(tmp_path: Path) -> None:
    """Prove same-origin React 19 /workbench + /assets/* serving with live SHA-384 SRI & path confinement."""
    web_dist = _build_synthetic_web_dist(tmp_path / "web_dist")
    (tmp_path / "secret_outside.txt").write_text("TOP_SECRET", encoding="utf-8")

    state_dir = tmp_path / "state"
    signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-wb-test", signer, store=JsonlFileLogStore(state_dir / "scitt_log.jsonl", fsync=True))
    app = create_sidecar_app(
        compiler_signer=signer,
        transparency_log=tlog,
        api_token="argus-workbench-test-token",
        bundle_store_dir=state_dir / "bundles",
        custodian_salts_dir=state_dir / "vault",
        web_dist_dir=web_dist,
    )
    client = TestClient(app)
    headers = {"Authorization": "Bearer argus-workbench-test-token"}

    hjson = client.get("/health").json()
    assert hjson["workbench_ui_available"] is True
    assert hjson["durable_state_mounted"] is True
    assert hjson["lkg_eligible"] is True

    overview_html = client.get("/", headers={**headers, "Accept": "text/html"})
    assert overview_html.status_code == 200
    assert 'href="/workbench"' in overview_html.text

    wb = client.get("/workbench", headers=headers)
    assert wb.status_code == 200 and "ARGUS Workbench" in wb.text
    assert client.get("/workbench/cases/demo", headers=headers).status_code == 200
    css_resp = client.get("/assets/index-demo.css", headers=headers)
    assert css_resp.status_code == 200 and "text/css" in css_resp.headers["content-type"]
    js_resp = client.get("/assets/index-demo.js", headers=headers)
    assert js_resp.status_code == 200 and "text/javascript" in js_resp.headers["content-type"]

    # Path traversal & missing asset fail closed
    assert client.get("/assets/..%2Fsecret_outside.txt", headers=headers).status_code == 404
    assert client.get("/assets/missing.js", headers=headers).status_code == 404

    # Live loopback verify_deployment.py proves /workbench SRI + /v1/telemetry/safeguards + /v1/workbench/overview
    with _run_uvicorn_loopback(app) as url:
        rep = verify_live_or_local_target(
            url,
            mode="sidecar",
            api_token="argus-workbench-test-token",
            timeout_s=5.0,
            cold_start_wait_s=5.0,
        )
        assert rep.passed, f"Same-origin workbench sidecar failed verification: {rep.failures}"
        assert "sidecar:workbench:sri" in rep.checks_passed
        assert "sidecar:workbench:overview" in rep.checks_passed
        assert "sidecar:safeguards:all-healthy" in rep.checks_passed

    # Sidecar without web_dist reports workbench_ui_available=False and degrades /workbench cleanly (303 -> /inspector)
    app_no_wb = create_sidecar_app(web_dist_dir=tmp_path / "absent_web_dist")
    c_no_wb = TestClient(app_no_wb)
    assert c_no_wb.get("/health").json()["workbench_ui_available"] is False
    redir = c_no_wb.get("/workbench", follow_redirects=False)
    assert redir.status_code == 303 and redir.headers["location"] == "/inspector"


def test_enclave_backup_and_clean_machine_restore_roundtrip_and_tamper_falsifiers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove proof-carrying enclave backup & clean-machine restore, CLI round-trip, and tamper rejection (M362-M364)."""
    compiler_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    vault_kek = hashlib.sha256(b"argus-dr-test-vault-kek-v1").digest()

    state_dir = tmp_path / "live_enclave"
    meta = _populate_real_enclave_state(
        state_dir,
        compiler_signer=compiler_signer,
        log_signer=log_signer,
        vault_kek=vault_kek,
        trigger_halt=True,
    )

    archive_path = tmp_path / "enclave_backup.zip"
    b_rep = create_enclave_backup_archive(
        state_dir,
        archive_path,
        signer=compiler_signer,
        log_signer=log_signer,
        log_id="argus-dr-test-log",
        vault_kek=vault_kek,
    )
    assert b_rep.bundles_count == 1
    assert b_rep.encrypted_vault_entries == 1
    assert b_rep.scitt_tree_size == 2
    assert b_rep.scitt_root_hash == meta["sth"].root_hash
    assert b_rep.emergency_halt_active is True
    assert b_rep.emergency_halt_id == meta["halt_id"]
    assert b_rep.vault_kek_excluded is True
    assert b_rep.to_dict()["scitt_tree_size"] == 2

    # Confirm .enclave_vault_kek was NEVER archived inside backup zip
    with zipfile.ZipFile(archive_path, "r") as zin:
        assert not any(".enclave_vault_kek" in n for n in zin.namelist())

    # Clean-machine restore (verified with compiler public key + log public key + AEAD vault KEK)
    clean_dir = tmp_path / "clean_machine_state"
    r_rep = restore_and_verify_enclave_backup(
        archive_path,
        clean_dir,
        public_key_pem=compiler_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        vault_kek=vault_kek,
    )
    assert r_rep.restored is True
    assert r_rep.bundles_verified == 1
    assert r_rep.vault_entries_verified == 1
    assert r_rep.vault_entries_decrypted == 1
    assert r_rep.scitt_tree_size == 2
    assert r_rep.scitt_root_hash == meta["sth"].root_hash
    assert r_rep.emergency_halt_active is True
    assert r_rep.emergency_halt_id == meta["halt_id"]
    assert r_rep.to_dict()["restored"] is True

    # Restore via InstitutionalTrustRoot & allow_nonempty_target=True also succeeds
    tr = InstitutionalTrustRoot.build(
        "TEST-BANK",
        [
            KeyGovernanceRecord.create(
                principal_id="compiler-01",
                allowed_roles=("COMPILER",),
                public_key_pem=compiler_signer.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2030-01-01T00:00:00Z",
            )
        ],
    )
    r_tr = restore_and_verify_enclave_backup(
        archive_path,
        clean_dir,
        trust_root=tr,
        vault_kek=vault_kek,
        allow_nonempty_target=True,
    )
    assert r_tr.restored is True

    # CLI round-trip (`argus verify --backup-state` and `--restore-state`)
    priv_pem_path = tmp_path / "compiler_priv.pem"
    pub_pem_path = tmp_path / "compiler_pub.pem"
    log_priv_path = tmp_path / "log_priv.pem"
    log_pub_path = tmp_path / "log_pub.pem"
    priv_pem_path.write_bytes(compiler_signer.private_key_pem())
    pub_pem_path.write_bytes(compiler_signer.public_key_pem())
    log_priv_path.write_bytes(log_signer.private_key_pem())
    log_pub_path.write_bytes(log_signer.public_key_pem())

    cli_archive = tmp_path / "cli_backup.zip"
    cli_restored = tmp_path / "cli_restored"
    monkeypatch.setenv("ARGUS_VAULT_KEK_HEX", vault_kek.hex())
    assert (
        cli_main([
            "verify",
            "--backup-state",
            str(state_dir),
            "--out",
            str(cli_archive),
            "--key",
            str(priv_pem_path),
            "--log-key",
            str(log_priv_path),
            "--format",
            "json",
        ])
        == 0
    )
    assert (
        cli_main([
            "verify",
            "--restore-state",
            str(cli_archive),
            "--out",
            str(cli_restored),
            "--compiler-pub",
            str(pub_pem_path),
            "--log-pub",
            str(log_pub_path),
            "--format",
            "json",
        ])
        == 0
    )

    # CLI error boundaries (--backup-state / --restore-state missing --out -> rc=2; invalid inputs -> rc=1)
    assert cli_main(["verify", "--backup-state", str(state_dir), "--format", "json"]) == 2
    assert cli_main(["verify", "--restore-state", str(cli_archive), "--format", "json"]) == 2
    assert (
        cli_main([
            "verify",
            "--backup-state",
            str(tmp_path / "missing_enclave_dir"),
            "--out",
            str(tmp_path / "nope.zip"),
            "--key",
            str(priv_pem_path),
            "--format",
            "json",
        ])
        == 1
    )
    assert (
        cli_main([
            "verify",
            "--restore-state",
            str(tmp_path / "missing_archive.zip"),
            "--out",
            str(tmp_path / "nope_restore"),
            "--compiler-pub",
            str(pub_pem_path),
            "--format",
            "json",
        ])
        == 1
    )

    # Backup/restore structural error edges
    with pytest.raises(EnclaveBackupError, match="does not exist"):
        create_enclave_backup_archive(tmp_path / "no_such_state", tmp_path / "x.zip", signer=compiler_signer)
    with pytest.raises(EnclaveBackupError, match="not found"):
        restore_and_verify_enclave_backup(tmp_path / "no_such.zip", tmp_path / "r1", public_key_pem=compiler_signer.public_key_pem())

    no_man_zip = tmp_path / "no_manifest.zip"
    with zipfile.ZipFile(no_man_zip, "w") as zout:
        zout.writestr("scitt_log.jsonl", b"{}\n")
    with pytest.raises(EnclaveBackupError, match="BACKUP_MANIFEST_MISSING"):
        restore_and_verify_enclave_backup(no_man_zip, tmp_path / "r_noman", public_key_pem=compiler_signer.public_key_pem())

    bad_man_zip = tmp_path / "bad_manifest.zip"
    with zipfile.ZipFile(bad_man_zip, "w") as zout:
        zout.writestr("backup_manifest.json", b"{not-json")
    with pytest.raises(EnclaveBackupError, match="BACKUP_MANIFEST_INVALID_JSON"):
        restore_and_verify_enclave_backup(bad_man_zip, tmp_path / "r_badman", public_key_pem=compiler_signer.public_key_pem())

    bad_ver_zip = tmp_path / "bad_ver.zip"
    with zipfile.ZipFile(bad_ver_zip, "w") as zout:
        zout.writestr("backup_manifest.json", json.dumps({"backup_version": "v999"}).encode("utf-8"))
    with pytest.raises(EnclaveBackupError, match="BACKUP_MANIFEST_VERSION_INVALID"):
        restore_and_verify_enclave_backup(bad_ver_zip, tmp_path / "r_badver", public_key_pem=compiler_signer.public_key_pem())

    trav_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(trav_zip, "w") as zout:
        zout.writestr("../escape.txt", b"boom")
    with pytest.raises(EnclaveBackupError, match="BACKUP_UNSAFE_MEMBER_PATH"):
        restore_and_verify_enclave_backup(trav_zip, tmp_path / "r_trav", public_key_pem=compiler_signer.public_key_pem())

    # Falsifier 1 (kills M362): cleartext non-AEAD .salts.json MUST be refused fail-closed!
    cleartext_dir = tmp_path / "cleartext_state"
    _populate_real_enclave_state(
        cleartext_dir,
        compiler_signer=compiler_signer,
        log_signer=log_signer,
        vault_kek=vault_kek,
        trigger_halt=False,
    )
    (cleartext_dir / "vault" / "plain-leak.salts.json").write_text(
        json.dumps({"bundle_id": "plain-leak", "salts": {"subject_id": "deadbeef"}}),
        encoding="utf-8",
    )
    with pytest.raises(EnclaveBackupError, match="BACKUP_CLEARTEXT_SALTS_FORBIDDEN"):
        create_enclave_backup_archive(cleartext_dir, tmp_path / "blocked.zip", signer=compiler_signer)

    # Falsifier 2 (kills M363): corrupted SCITT root hash mismatch even with re-signed manifest MUST fail!
    tampered_scitt_zip = tmp_path / "tampered_scitt.zip"
    with zipfile.ZipFile(archive_path, "r") as zin:
        orig_members = {n: zin.read(n) for n in zin.namelist()}
    man = json.loads(orig_members["backup_manifest.json"].decode("utf-8"))
    man["scitt_root_hash"] = "0" * 64
    man_body = {k: v for k, v in man.items() if k not in ("manifest_digest", "signature")}
    man_digest = canonical_digest(man_body, domain=BACKUP_MANIFEST_DOMAIN)
    man["manifest_digest"] = man_digest
    man["signature"] = serialize_signature_envelope(compiler_signer, BACKUP_MANIFEST_SIG_DOMAIN, man_digest)
    with zipfile.ZipFile(tampered_scitt_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for k, v in orig_members.items():
            zout.writestr(k, canonical_json(man) if k == "backup_manifest.json" else v)
    with pytest.raises(EnclaveBackupError, match="BACKUP_SCITT_MERKLE_MISMATCH"):
        restore_and_verify_enclave_backup(
            tampered_scitt_zip,
            tmp_path / "fail_scitt_restore",
            public_key_pem=compiler_signer.public_key_pem(),
        )

    # Falsifier 3 (kills M364): active Emergency Halt cleared in archive while manifest claims active MUST fail!
    tampered_halt_zip = tmp_path / "tampered_halt.zip"
    cleared_latch = json.dumps({"halted": False, "halt_id": None}).encode("utf-8")
    man_h = json.loads(orig_members["backup_manifest.json"].decode("utf-8"))
    for fentry in man_h["files"]:
        if fentry["path"] == "bundles/_EMERGENCY_HALT_LATCH.json":
            fentry["sha256"] = sha256_hex(cleared_latch)
            fentry["size_bytes"] = len(cleared_latch)
    man_h_body = {k: v for k, v in man_h.items() if k not in ("manifest_digest", "signature")}
    man_h_digest = canonical_digest(man_h_body, domain=BACKUP_MANIFEST_DOMAIN)
    man_h["manifest_digest"] = man_h_digest
    man_h["signature"] = serialize_signature_envelope(compiler_signer, BACKUP_MANIFEST_SIG_DOMAIN, man_h_digest)
    with zipfile.ZipFile(tampered_halt_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for k, v in orig_members.items():
            if k == "bundles/_EMERGENCY_HALT_LATCH.json":
                zout.writestr(k, cleared_latch)
            elif k == "backup_manifest.json":
                zout.writestr(k, canonical_json(man_h))
            else:
                zout.writestr(k, v)
    with pytest.raises(EnclaveBackupError, match="BACKUP_EMERGENCY_HALT_LATCH_LOST"):
        restore_and_verify_enclave_backup(
            tampered_halt_zip,
            tmp_path / "fail_halt_restore",
            public_key_pem=compiler_signer.public_key_pem(),
        )

    # Falsifier 4: wrong verification key, non-empty target, missing key, smuggled file, KEK smuggling, corrupt zip
    other_signer = Ed25519Signer.generate()
    with pytest.raises(EnclaveBackupError, match="BACKUP_MANIFEST_SIGNATURE_INVALID"):
        restore_and_verify_enclave_backup(archive_path, tmp_path / "bad_key", public_key_pem=other_signer.public_key_pem())
    with pytest.raises(EnclaveBackupError, match="BACKUP_TARGET_NOT_EMPTY"):
        restore_and_verify_enclave_backup(archive_path, clean_dir, public_key_pem=compiler_signer.public_key_pem())
    with pytest.raises(EnclaveBackupError, match="BACKUP_RESTORE_KEY_REQUIRED"):
        restore_and_verify_enclave_backup(archive_path, tmp_path / "no_key")

    smuggled_zip = tmp_path / "smuggled.zip"
    with zipfile.ZipFile(smuggled_zip, "w") as zout:
        for k, v in orig_members.items():
            zout.writestr(k, v)
        zout.writestr("bundles/extra.txt", b"smuggled")
    with pytest.raises(EnclaveBackupError, match="BACKUP_SMUGGLED_MEMBERS"):
        restore_and_verify_enclave_backup(smuggled_zip, tmp_path / "bad_smuggle", public_key_pem=compiler_signer.public_key_pem())

    kek_zip = tmp_path / "kek_smuggled.zip"
    with zipfile.ZipFile(kek_zip, "w") as zout:
        for k, v in orig_members.items():
            zout.writestr(k, v)
        zout.writestr("vault/.enclave_vault_kek", b"00" * 32)
    with pytest.raises(EnclaveBackupError, match="BACKUP_KEK_FORBIDDEN_IN_ARCHIVE"):
        restore_and_verify_enclave_backup(kek_zip, tmp_path / "bad_kek", public_key_pem=compiler_signer.public_key_pem())

    bad_zip = tmp_path / "not_a_zip.zip"
    bad_zip.write_bytes(b"not-valid-zip")
    with pytest.raises(EnclaveBackupError, match="BACKUP_ARCHIVE_CORRUPTED"):
        restore_and_verify_enclave_backup(bad_zip, tmp_path / "bad_zip", public_key_pem=compiler_signer.public_key_pem())


def test_allow_halted_rollback_probe_swa_root_sri_and_iac_audit_falsifiers(tmp_path: Path) -> None:
    """Prove --allow-halted rollback probing, SWA root SRI enforcement, and new Bicep/Dockerfile/CD audit rules."""
    # 1. Halted sidecar probe: fails without allow_halted, passes with allow_halted=True without unlatching halt
    state_dir = tmp_path / "halted_state"
    app = create_sidecar_app(
        api_token="argus-halt-probe-token",
        bundle_store_dir=state_dir / "bundles",
    )
    app.state.emergency_halt.trip(halted_by="mlro-test", reason="Test emergency halt rollback")
    with _run_uvicorn_loopback(app) as url:
        rep_strict = verify_live_or_local_target(
            url,
            mode="sidecar",
            api_token="argus-halt-probe-token",
            timeout_s=5.0,
            cold_start_wait_s=2.0,
        )
        assert rep_strict.passed is False
        assert any("HEALTH_PAYLOAD_INVALID" in f for f in rep_strict.failures)

        rep_halted = verify_live_or_local_target(
            url,
            mode="sidecar",
            api_token="argus-halt-probe-token",
            timeout_s=5.0,
            cold_start_wait_s=2.0,
            allow_halted=True,
        )
        assert rep_halted.passed is True, f"Halted rollback probe unexpectedly failed: {rep_halted.failures}"
        assert "sidecar:health:halted" in rep_halted.checks_passed
        assert "sidecar:halted-mutation-probes-deferred" in rep_halted.checks_passed
        assert app.state.emergency_halt.get_state().halted is True

    # 2. SWA root `/` unpinned JS/CSS MUST fail closed with SRI_UNPINNED_ASSET_TAG
    swa_dist = tmp_path / "swa_unpinned"
    export_static_inspector_bundle(swa_dist)
    _build_synthetic_web_dist(swa_dist, omit_sri=True)
    swa_cfg = json.loads((swa_dist / "staticwebapp.config.json").read_text(encoding="utf-8"))
    global_headers = dict(swa_cfg["globalHeaders"])

    class _UnpinnedSwaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            p = self.path.split("?", 1)[0]
            rel = "/index.html" if p == "/" else p
            fp = (swa_dist / rel.lstrip("/")).resolve()
            if not fp.is_file():
                self.send_response(404)
                self.end_headers()
                return
            raw = fp.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            for k, v in global_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _UnpinnedSwaHandler)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        rep_unpinned = verify_live_or_local_target(f"http://127.0.0.1:{httpd.server_address[1]}", mode="swa", timeout_s=5.0)
        assert rep_unpinned.passed is False
        assert any("SRI_UNPINNED_ASSET_TAG" in f for f in rep_unpinned.failures)
    finally:
        httpd.shutdown()
        httpd.server_close()

    # 3. IaC, Dockerfile & Release Workflow new audit falsifiers
    bicep_text = (REPO_ROOT / "infra" / "azure" / "main.bicep").read_text(encoding="utf-8")
    assert audit_bicep_finops_and_sovereignty_policy(bicep_text) == []
    assert any(
        "BICEP_MISSING_SYMPTOM_ALERTS" in e
        for e in audit_bicep_finops_and_sovereignty_policy(bicep_text.replace("Microsoft.Insights/metricAlerts@", "removed@"))
    )
    assert any(
        "BICEP_MISSING_WARM_ROLLBACK_RETENTION" in e
        for e in audit_bicep_finops_and_sovereignty_policy(bicep_text.replace("maxInactiveRevisions", "removedProp"))
    )

    df_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    di_text = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert audit_dockerfile_hardening_policy(df_text, di_text, repo_root=REPO_ROOT) == []
    assert any(
        "DOCKERFILE_MISSING_FAIL_CLOSED_ENV: ARGUS_PUBLIC_READONLY_SHOWCASE=1" in e
        for e in audit_dockerfile_hardening_policy(df_text.replace("ARGUS_PUBLIC_READONLY_SHOWCASE=1", ""), di_text)
    )
    assert any(
        "DOCKERFILE_MISSING_RUNTIME_CONSTRAINTS" in e
        for e in audit_dockerfile_hardening_policy(df_text.replace("container-runtime.txt", "none.txt"), di_text)
    )
    assert any(
        "DOCKERFILE_MISSING_SAME_ORIGIN_WORKBENCH" in e
        for e in audit_dockerfile_hardening_policy(
            df_text.replace("COPY --from=web-builder /web_dist /app/web_dist", ""), di_text
        )
    )

    wf_text = (REPO_ROOT / ".github" / "workflows" / "release-and-deploy.yml").read_text(encoding="utf-8")
    assert audit_release_workflow_policy(wf_text) == []
    assert any(
        "RELEASE_WORKFLOW_MISSING_GREEN_MAIN_CD" in e
        for e in audit_release_workflow_policy(wf_text.replace("workflow_run:", "removed:"))
    )
    assert any(
        "RELEASE_WORKFLOW_MISSING_CANARY_AND_WARM_ROLLBACK" in e
        for e in audit_release_workflow_policy(wf_text.replace("rollback_to_revision", "removed_rb"))
    )


def test_ops_control_lkg_selection_oidc_audit_and_finops_forecast() -> None:
    """Prove 3 a.m. operator control-plane logic: LKG selection, OIDC blast-radius audit & exact-Decimal FinOps."""
    revs = [
        RevisionInfo("rev-broken", True, 0, "Unhealthy", "Failed", "2026-12-21T10:00:00Z", "img:bad", "bad.fqdn"),
        RevisionInfo("rev-lkg-old", True, 0, "Healthy", "Running", "2026-12-20T09:00:00Z", "img:old", "old.fqdn"),
        RevisionInfo("rev-lkg-live", True, 100, "Healthy", "Running", "2026-12-21T08:00:00Z", "img:live", "live.fqdn"),
        RevisionInfo("rev-inactive", False, 0, "Healthy", "Stopped", "2026-12-19T08:00:00Z", "img:stop", "stop.fqdn"),
    ]
    live = select_verified_lkg_revision(revs)
    assert live is not None and live.name == "rev-lkg-live"
    standby = select_verified_lkg_revision(revs, exclude_revision=live.name)
    assert standby is not None and standby.name == "rev-lkg-old"
    assert select_verified_lkg_revision([revs[0], revs[3]]) is None

    # OIDC blast-radius audit
    good_subj = next(iter(DEFAULT_ALLOWED_OIDC_SUBJECTS))
    clean_oidc = audit_oidc_federated_credentials([
        {
            "id": "1",
            "name": "github-argus07-prod-env-immutable",
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": good_subj,
        }
    ])
    assert clean_oidc["passed"] is True
    assert clean_oidc["violations"] == []

    dirty_oidc = audit_oidc_federated_credentials([
        {
            "id": "1",
            "name": "github-argus07-prod-env-immutable",
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": good_subj,
        },
        {
            "id": "2",
            "name": "branch-bypass",
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": "repo:praneshrajan07-bit@325982653/Argus@1496404136:ref:refs/heads/main",
        },
        {
            "id": "3",
            "name": "retired-repo",
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": "repo:Praneshrajank15@111/ARGUS@222:environment:production",
        },
        {
            "id": "4",
            "name": "evil-issuer",
            "issuer": "https://evil.example",
            "subject": good_subj,
        },
    ])
    assert dirty_oidc["passed"] is False
    reasons = {v["reason"] for v in dirty_oidc["violations"]}
    assert "ENVIRONMENT_GATE_BYPASS_BRANCH_CREDENTIAL" in reasons
    assert "STALE_RETIRED_REPOSITORY_CREDENTIAL" in reasons
    assert any(r.startswith("UNTRUSTED_ISSUER") for r in reasons)

    # Exact-Decimal FinOps cost forecast inside $95/$100 ceiling
    default_fc = estimate_monthly_azure_cost_usd()
    assert default_fc["within_budget_ceiling"] is True
    assert Decimal(default_fc["estimated_monthly_total_usd"]) < Decimal("5.00")
    assert default_fc["breakdown_usd"]["azure_container_apps"] == "0.0000"
    assert default_fc["breakdown_usd"]["azure_monitor_log_analytics"] == "0.0000"
    assert default_fc["breakdown_usd"]["azure_monitor_metric_alerts"] == "0.0000"

    heavy_fc = estimate_monthly_azure_cost_usd(
        monthly_requests=10_000_000,
        avg_request_duration_ms=250.0,
        metric_alert_series_count=15,
        log_daily_quota_gb=Decimal("1.0"),
        budget_ceiling_usd=Decimal("95.00"),
    )
    assert Decimal(heavy_fc["breakdown_usd"]["azure_container_apps"]) > Decimal("0")
    assert Decimal(heavy_fc["breakdown_usd"]["azure_monitor_metric_alerts"]) == Decimal("0.5000")
    assert Decimal(heavy_fc["breakdown_usd"]["azure_monitor_log_analytics"]) > Decimal("0")
