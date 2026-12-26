"""Frontier Security Hardening Attack-Proving Suite (`W1`–`W10`, `M342`–`M350`).

Zero `unittest.mock` usage — every proof exercises real cryptographic signers, real AEAD
`ChaCha20-Poly1305` custodian envelopes, real ASGI/FastAPI middleware, real SSRF IP validation,
and real goAML XML / ViewModel compilers so every closed weakness is verified by attacks that fail.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
from collections.abc import Mapping, MutableMapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from argus_verify.bundle import compile_signed_bundle
from argus_verify.canonical import canonical_json
from argus_verify.capabilities import (
    CapabilityConfigError,
    EndpointCapability,
    SidecarAccessPolicy,
    VaultCryptoError,
    open_vault_salts_envelope,
    parse_vault_kek_hex,
    resolve_vault_kek,
    seal_vault_salts_envelope,
    validate_vault_kek_bytes,
    verify_bearer_secret_constant_time,
)
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
)
from argus_verify.crypto import Ed25519Signer
from argus_verify.docker_sandbox import (
    DockerCloudSandboxClient,
    DockerSandboxError,
    SandboxExecResult,
)
from argus_verify.goaml_xml import GoAMLReportingEntityConfig, compile_goaml_str_xml
from argus_verify.ledger import CanonicalLedger
from argus_verify.llm_adapter import LLMAdapterError, NebiusGLM54Adapter, _validate_single_ip
from argus_verify.proposer import ProposedInvestigation
from argus_verify.selective_disclosure import (
    CustodianVaultManager,
    SaltedClaimTree,
    SelectiveDisclosureProof,
    TippingOffViolationError,
    create_selective_disclosure,
    sign_joint_sar_agreement,
    sign_legal_hold_record,
    verify_crypto_shredding_certificate,
    verify_selective_disclosure,
)
from argus_verify.server import create_sidecar_app
from argus_verify.transparency import JsonlFileLogStore, TransparencyLog
from argus_verify.trust_root import InstitutionalTrustRoot, KeyGovernanceRecord
from argus_verify.ui.view_model import SealedInspectorArtifact, build_inspector_view_model


def _sar_ledger_and_proposal(case_id: str = "CASE-SEC-001") -> tuple[CanonicalLedger, ProposedInvestigation]:
    led = CanonicalLedger.build(
        namespace="sec_frontier",
        entities=[
            {"id": "ENT-SUBJ", "name": "Vanguard Shell Holdings", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-CP", "name": "Offshore Wire Desk", "entity_type": "BUSINESS", "country": "CY"},
        ],
        accounts=[
            {"id": "ACC-1", "account_type": "CHECKING", "currency": "USD", "bank_id": "BANK-A", "institution_name": "BankA"},
            {"id": "ACC-2", "account_type": "CHECKING", "currency": "USD", "bank_id": "BANK-B", "institution_name": "BankB"},
        ],
        relationships=[
            {"id": "REL-1", "entity_id": "ENT-SUBJ", "account_id": "ACC-1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "REL-2", "entity_id": "ENT-CP", "account_id": "ACC-2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACC-1",
                "target_account_id": "ACC-2",
                "amount": "9000.00",
                "currency": "USD",
                "payment_format": "Cash",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:00Z",
                "status": "POSTED",
            },
            {
                "id": "TX-2",
                "event_type": "TRANSFER",
                "source_account_id": "ACC-1",
                "target_account_id": "ACC-2",
                "amount": "9500.00",
                "currency": "USD",
                "payment_format": "Cash",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:00:00Z",
                "status": "POSTED",
            },
        ],
    )
    ir = ClaimIR(
        case_id=case_id,
        subject_id="ENT-SUBJ",
        event_legs=(
            EventLegBinding(binding_id="LEG-1", section="WHAT", event_id="TX-1"),
            EventLegBinding(binding_id="LEG-2", section="WHAT", event_id="TX-2"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-USD",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-1", "TX-2"),
                claim_id="CLM-USD",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                entity_id="ENT-SUBJ",
                account_id="ACC-1",
                event_id="TX-1",
                claim_id="CLM-OWN-1",
            ),
        ),
        methodology_note="Compiled from typed bindings over the pinned ledger.",
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="deterministic:test",
        contributors=["analyst-proposer"],
    )
    return led, prop


def _mixed_ccy_ledger_and_proposal() -> tuple[CanonicalLedger, ProposedInvestigation]:
    led = CanonicalLedger.build(
        namespace="sec_mixed_fx",
        entities=[
            {"id": "ENT-SUBJ", "name": "Crypto Bridge LLC", "entity_type": "BUSINESS", "country": "US"},
            {"id": "ENT-CP", "name": "Peer Exchange", "entity_type": "BUSINESS", "country": "GB"},
        ],
        accounts=[
            {"id": "ACC-1", "account_type": "CHECKING", "currency": "USD", "bank_id": "BANK-A", "institution_name": "BankA"},
            {"id": "ACC-2", "account_type": "CRYPTO", "currency": "BTC", "bank_id": "BANK-B", "institution_name": "BankB"},
        ],
        relationships=[
            {"id": "REL-1", "entity_id": "ENT-SUBJ", "account_id": "ACC-1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "REL-2", "entity_id": "ENT-CP", "account_id": "ACC-2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-USD",
                "event_type": "TRANSFER",
                "source_account_id": "ACC-1",
                "target_account_id": "ACC-2",
                "amount": "9000.00",
                "currency": "USD",
                "payment_format": "Cash",
                "event_at": "2026-06-15T10:00:00Z",
                "posted_at": "2026-06-15T10:00:00Z",
                "status": "POSTED",
            },
            {
                "id": "TX-BTC",
                "event_type": "TRANSFER",
                "source_account_id": "ACC-1",
                "target_account_id": "ACC-2",
                "amount": "1.50",
                "currency": "BTC",
                "payment_format": "CRYPTO",
                "event_at": "2026-06-15T11:00:00Z",
                "posted_at": "2026-06-15T11:00:00Z",
                "status": "POSTED",
            },
        ],
    )
    ir = ClaimIR(
        case_id="CASE-MIXED-FX",
        subject_id="ENT-SUBJ",
        event_legs=(
            EventLegBinding(binding_id="LEG-1", section="WHAT", event_id="TX-USD"),
            EventLegBinding(binding_id="LEG-2", section="WHAT", event_id="TX-BTC"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-USD",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-USD",),
                claim_id="CLM-USD",
            ),
            AggregateMetricBinding(
                binding_id="AGG-BTC",
                metric="SUM_BY_CURRENCY",
                currency="BTC",
                event_ids=("TX-BTC",),
                claim_id="CLM-BTC",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                entity_id="ENT-SUBJ",
                account_id="ACC-1",
                event_id="TX-USD",
                claim_id="CLM-OWN-1",
            ),
        ),
        methodology_note="Split fiat and BTC layering.",
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="deterministic:test",
        contributors=["analyst-proposer"],
    )
    return led, prop


def test_w1_disclose_fail_closed_audience_joint_sar_agreement_and_aead_vault(tmp_path: Path) -> None:
    """Close W1 & kill M342/M343: AEAD vault encryption, fail-closed audience default, signed Joint SAR agreement."""
    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    rogue = Ed25519Signer.generate()
    kek = bytes.fromhex("ab" * 32)
    vault_dir = tmp_path / "vault"
    tlog = TransparencyLog("w1-log", comp, store=JsonlFileLogStore(tmp_path / "w1.jsonl"))

    app = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=tlog,
        custodian_salts_dir=vault_dir,
        vault_kek=kek,
    )
    client = TestClient(app)
    led, prop = _sar_ledger_and_proposal("CASE-W1-001")
    r_comp = client.post(
        "/v1/compile",
        json={"ledger": led.to_dict(), "proposal": prop.model_dump(mode="json"), "log_to_scitt": True},
    )
    assert r_comp.status_code == 200, r_comp.text
    body = r_comp.json()
    bid = body["bundle_id"]

    # 1. Custodian salts on disk MUST be ChaCha20-Poly1305 AEAD encrypted with zero plaintext PII/salts & zero disk KEK
    salts_file = vault_dir / f"{bid}.salts.json"
    assert salts_file.is_file()
    assert not (vault_dir / ".enclave_vault_kek").exists()
    raw_disk = salts_file.read_bytes()
    assert b"argus-vault-aead-v1" in raw_disk
    assert b"salt_hex" not in raw_disk
    assert b"SAR_ESCALATION_DRAFT" not in raw_disk
    assert b"ENT-SUBJ" not in raw_disk

    # 2. Tampering ciphertext OR swapping expected_bundle_id AAD MUST fail closed with VaultCryptoError (M342)
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(raw_disk, expected_bundle_id="WRONG-BUNDLE-ID", kek=kek)
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(raw_disk, expected_bundle_id=bid, kek=bytes.fromhex("cd" * 32))
    tampered = raw_disk.replace(b'"ciphertext_b64":"', b'"ciphertext_b64":"A', 1)
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(tampered, expected_bundle_id=bid, kek=kek)

    # 3. Omitting `audience` on /v1/disclose defaults fail-closed to SECTION_314B_PARTNER -> blocks `disposition` (403)
    r_omit = client.post("/v1/disclose", json={"bundle_id": bid, "reveal_fields": ["disposition"]})
    assert r_omit.status_code == 403
    assert "31 U.S.C." in r_omit.text or "prohibited" in r_omit.text.lower()

    # 4. Dummy 64-hex joint_sar_agreement_digest without cryptographic signature MUST be rejected (403, M343)
    r_dummy_joint = client.post(
        "/v1/disclose",
        json={
            "bundle_id": bid,
            "reveal_fields": ["disposition"],
            "audience": "JOINT_SAR_COFILER",
            "joint_sar_agreement_digest": "0" * 64,
        },
    )
    assert r_dummy_joint.status_code == 403

    # 5. Self-signed rogue SignedJointSarAgreement + caller-supplied public key MUST be rejected (403)
    rogue_agr = sign_joint_sar_agreement(
        agreement_id="JSA-ROGUE-01",
        bundle_id=bid,
        field_merkle_root=body["field_merkle_root"],
        cofiler_institution_id="BANK-ROGUE",
        authorized_by="rogue-officer",
        signer=rogue,
    )
    r_rogue_joint = client.post(
        "/v1/disclose",
        json={
            "bundle_id": bid,
            "reveal_fields": ["disposition"],
            "audience": "JOINT_SAR_COFILER",
            "signed_joint_sar_agreement": rogue_agr.to_dict(),
            "agreement_public_key_pem": rogue.public_key_pem().decode("utf-8"),
        },
    )
    assert r_rogue_joint.status_code == 403

    # 6. Legitimate MLRO-signed SignedJointSarAgreement succeeds (200) & verifies offline
    legit_agr = sign_joint_sar_agreement(
        agreement_id="JSA-MLRO-2026-01",
        bundle_id=bid,
        field_merkle_root=body["field_merkle_root"],
        cofiler_institution_id="BANK-COFILER-B",
        authorized_by="mlro-chief-officer",
        signer=mlro,
    )
    r_legit_joint = client.post(
        "/v1/disclose",
        json={
            "bundle_id": bid,
            "reveal_fields": ["disposition"],
            "audience": "JOINT_SAR_COFILER",
            "signed_joint_sar_agreement": legit_agr.to_dict(),
        },
    )
    assert r_legit_joint.status_code == 200, r_legit_joint.text
    ok_sd, errs_sd = verify_selective_disclosure(
        SelectiveDisclosureProof.from_dict(r_legit_joint.json()),
        expected_field_root=body["field_merkle_root"],
        expected_audience="JOINT_SAR_COFILER",
    )
    assert ok_sd and errs_sd == []

    # 7. SDK direct check: require_audience=True and require_signed_joint_sar_agreement=True fail closed (M343)
    tree = SaltedClaimTree.from_salts_dict(CustodianVaultManager(vault_dir, vault_kek=kek).read_salts(bid))
    with pytest.raises(TippingOffViolationError):
        create_selective_disclosure(bid, tree, ["disposition"], audience=None, require_audience=True)
    with pytest.raises(TippingOffViolationError):
        create_selective_disclosure(
            bid,
            tree,
            ["disposition"],
            audience="JOINT_SAR_COFILER",
            joint_sar_agreement_digest="0" * 64,
            require_signed_joint_sar_agreement=True,
        )


def test_w2_w10_vault_simulated_clock_blocked_and_legal_hold_authority_pinned(tmp_path: Path) -> None:
    """Close W2 & W10 (kill M344 & M347): block simulated-clock shredding and self-signed subpoena hold release."""
    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    rogue = Ed25519Signer.generate()
    vault_dir = tmp_path / "vault"
    tlog = TransparencyLog("w2-log", comp, store=JsonlFileLogStore(tmp_path / "w2.jsonl"))

    app = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=tlog,
        custodian_salts_dir=vault_dir,
    )
    client = TestClient(app)
    led, prop = _sar_ledger_and_proposal("CASE-W2-001")
    r_comp = client.post(
        "/v1/compile",
        json={
            "ledger": led.to_dict(),
            "proposal": prop.model_dump(mode="json"),
            "compiled_at_utc": "2026-06-15T12:00:00Z",
            "log_to_scitt": True,
        },
    )
    assert r_comp.status_code == 200
    bid = r_comp.json()["bundle_id"]
    fmr = r_comp.json()["field_merkle_root"]

    # W2 (M344): Default production sidecar MUST reject allow_simulated_clock=True with HTTP 403 and preserve vault
    r_sim_shred = client.post(
        "/v1/vault/shred",
        json={
            "bundle_id": bid,
            "evaluation_time_utc": "2040-01-01T00:00:00Z",
            "allow_simulated_clock": True,
        },
    )
    assert r_sim_shred.status_code == 403
    assert r_sim_shred.json()["error_code"] == "SIMULATED_CLOCK_FORBIDDEN"
    assert (vault_dir / f"{bid}.salts.json").is_file()

    # W2 offline verifier: simulated_clock=True certificate fails default audit (allow_simulated_clock=False)
    sim_mgr = CustodianVaultManager(tmp_path / "sim_vault")
    sim_salts = canonical_json(SaltedClaimTree.build({"case_id": "C-SIM", "status": "PASSED"}).to_salts_dict())
    sim_mgr.seal_salts("B-SIM-01", sim_salts, sealed_at_utc="2026-06-15T00:00:00Z")
    sim_cert = sim_mgr.shred_expired_salts(
        "B-SIM-01",
        signer=comp,
        evaluation_time_utc="2035-01-01T00:00:00Z",
        allow_simulated_clock=True,
    )
    ok_default, errs_default = verify_crypto_shredding_certificate(sim_cert, public_key_pem=comp.public_key_pem())
    assert ok_default is False and any("simulated_clock=True" in e for e in errs_default)
    ok_optin, errs_optin = verify_crypto_shredding_certificate(
        sim_cert,
        public_key_pem=comp.public_key_pem(),
        allow_simulated_clock=True,
    )
    assert ok_optin is True and errs_optin == []

    # W10 (M347): MLRO places DOJ subpoena legal hold; rogue attacker cannot release it with self-signed key or trust_root
    hold_place = sign_legal_hold_record(
        hold_id="HOLD-DOJ-W10",
        bundle_id=bid,
        field_merkle_root=fmr,
        action="PLACE",
        authority="FINCEN_314A_SUBPOENA",
        reason="Active federal subpoena",
        signer=mlro,
        effective_at_utc="2026-07-01T00:00:00Z",
    )
    r_place = client.post("/v1/vault/legal-hold", json={"legal_hold": hold_place.to_dict()})
    assert r_place.status_code == 200 and "HOLD-DOJ-W10" in r_place.json()["active_hold_ids"]

    rogue_release = sign_legal_hold_record(
        hold_id="HOLD-DOJ-W10",
        bundle_id=bid,
        field_merkle_root=fmr,
        action="RELEASE",
        authority="FINCEN_314A_SUBPOENA",
        reason="Forged rogue release",
        signer=rogue,
        effective_at_utc="2026-07-02T00:00:00Z",
    )
    r_rogue_key = client.post(
        "/v1/vault/legal-hold",
        json={
            "legal_hold": rogue_release.to_dict(),
            "public_key_pem": rogue.public_key_pem().decode("utf-8"),
        },
    )
    assert r_rogue_key.status_code == 403
    assert r_rogue_key.json()["error_code"] == "UNTRUSTED_LEGAL_HOLD_SIGNER"

    rogue_tr = InstitutionalTrustRoot.build(
        institution_id="ROGUE-INST",
        issued_at_utc="2026-01-01T00:00:00Z",
        records=(
            KeyGovernanceRecord.create(
                principal_id="rogue-mlro",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=rogue.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ),
        root_signer=rogue,
    )
    r_rogue_tr = client.post(
        "/v1/vault/legal-hold",
        json={"legal_hold": rogue_release.to_dict(), "trust_root": rogue_tr.to_dict()},
    )
    assert r_rogue_tr.status_code == 403
    assert r_rogue_tr.json()["error_code"] == "UNTRUSTED_LEGAL_HOLD_SIGNER"

    # Confirm the subpoena hold is STILL active on disk!
    assert "HOLD-DOJ-W10" in CustodianVaultManager(vault_dir).inspect_retention_status(bid).active_hold_ids


def test_w3_role_separated_sod_public_showcase_raw_key_and_scitt_admission(tmp_path: Path) -> None:
    """Close W3 & kill M345/M346: role-separated SoD, public read-only showcase, raw-key ban, strict SCITT admission."""
    # 1. Colliding role tokens MUST fail closed at construction
    with pytest.raises(CapabilityConfigError):
        SidecarAccessPolicy(proposer_token="same-secret", mlro_token="same-secret")

    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    vault_dir = tmp_path / "vault"
    tlog = TransparencyLog("w3-log", comp, store=JsonlFileLogStore(tmp_path / "w3.jsonl"))

    # 2. Public Read-Only Showcase mode allows GET reads and blocks ALL mutating/signing/disclosure/vault routes (403)
    app_pub = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=tlog,
        custodian_salts_dir=vault_dir,
        public_readonly_showcase=True,
    )
    c_pub = TestClient(app_pub)
    assert c_pub.get("/health").status_code == 200
    assert c_pub.get("/health").json()["security_posture"]["public_readonly_showcase"] is True
    assert c_pub.get("/v1/workbench/overview").status_code == 200
    assert c_pub.get("/inspector/demo").status_code == 200
    for ep, payload in (
        ("/v1/compile", {"ledger": {}, "proposal": {}}),
        ("/v1/approve", {"bundle_id": "x", "reviewer_id": "m"}),
        ("/v1/disclose", {"bundle_id": "x", "reveal_fields": ["disposition"]}),
        ("/v1/vault/shred", {"bundle_id": "x"}),
        ("/v1/transparency/append", {"leaf_payload": {"evil": True}}),
        ("/v1/workbench/faq4-clear", {"case_id": "c", "subject_id": "s", "ledger": {}}),
        ("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    ):
        r_blk = c_pub.post(ep, json=payload)
        assert r_blk.status_code == 403, f"Expected 403 on {ep} in public showcase mode, got {r_blk.status_code}"
        assert r_blk.json()["error_code"] == "PUBLIC_SHOWCASE_READONLY"

    # 3. Role-separated tokens enforce strict Separation of Duties across Proposer / MLRO / Vault Admin
    app_rbac = create_sidecar_app(
        compiler_signer=comp,
        reviewer_signer=mlro,
        transparency_log=tlog,
        custodian_salts_dir=vault_dir,
        proposer_token="tok-proposer-001",
        mlro_token="tok-mlro-002",
        examiner_token="tok-examiner-003",
        vault_admin_token="tok-vault-004",
    )
    c_rbac = TestClient(app_rbac)
    h_prop = {"Authorization": "Bearer tok-proposer-001"}
    h_mlro = {"Authorization": "Bearer tok-mlro-002"}
    h_exam = {"Authorization": "Bearer tok-examiner-003"}
    h_vadm = {"Authorization": "Bearer tok-vault-004"}

    led, prop = _sar_ledger_and_proposal("CASE-W3-RBAC")
    # Missing auth or invalid bearer token -> 401
    assert c_rbac.post("/v1/compile", json={"ledger": led.to_dict(), "proposal": prop.model_dump(mode="json")}).status_code == 401
    r_bad_tok = c_rbac.post(
        "/v1/compile",
        headers={"Authorization": "Bearer forged-invalid-token"},
        json={"ledger": led.to_dict(), "proposal": prop.model_dump(mode="json")},
    )
    assert r_bad_tok.status_code == 401 and r_bad_tok.json()["error_code"] == "AUTH_INVALID_BEARER_TOKEN"
    # Vault admin & examiner CANNOT compile -> 403
    assert c_rbac.post("/v1/compile", headers=h_vadm, json={"ledger": led.to_dict(), "proposal": prop.model_dump(mode="json")}).status_code == 403
    assert c_rbac.post("/v1/compile", headers=h_exam, json={"ledger": led.to_dict(), "proposal": prop.model_dump(mode="json")}).status_code == 403

    # Proposer CAN compile -> 200
    r_c = c_rbac.post(
        "/v1/compile",
        headers=h_prop,
        json={"ledger": led.to_dict(), "proposal": prop.model_dump(mode="json"), "log_to_scitt": True},
    )
    assert r_c.status_code == 200, r_c.text
    bid = r_c.json()["bundle_id"]

    # Proposer CANNOT approve (SoD!), CANNOT do examiner disclosure, CANNOT shred vault
    assert c_rbac.post("/v1/approve", headers=h_prop, json={"bundle_id": bid, "reviewer_id": "mlro-1"}).status_code == 403
    r_prop_exam = c_rbac.post(
        "/v1/disclose",
        headers=h_prop,
        json={"bundle_id": bid, "reveal_fields": ["disposition"], "audience": "SOVEREIGN_EXAMINER"},
    )
    assert r_prop_exam.status_code == 403 and r_prop_exam.json()["error_code"] == "INSUFFICIENT_CAPABILITY"
    assert c_rbac.post("/v1/vault/shred", headers=h_prop, json={"bundle_id": bid}).status_code == 403

    # Proposer CAN perform safe Section 314(b) disclosure (non-tipping-off fields only)
    r_safe_314b = c_rbac.post(
        "/v1/disclose",
        headers=h_prop,
        json={"bundle_id": bid, "reveal_fields": ["typologies"], "audience": "SECTION_314B_PARTNER"},
    )
    assert r_safe_314b.status_code == 200

    # Examiner CAN perform SOVEREIGN_EXAMINER disclosure
    r_exam_ok = c_rbac.post(
        "/v1/disclose",
        headers=h_exam,
        json={"bundle_id": bid, "reveal_fields": ["disposition"], "audience": "SOVEREIGN_EXAMINER"},
    )
    assert r_exam_ok.status_code == 200

    # MLRO CANNOT send raw reviewer_private_key_pem over HTTP by default (W3, M345)
    r_raw_key = c_rbac.post(
        "/v1/approve",
        headers=h_mlro,
        json={
            "bundle_id": bid,
            "reviewer_id": "mlro-independent",
            "reviewer_private_key_pem": mlro.private_key_pem().decode("utf-8"),
        },
    )
    assert r_raw_key.status_code == 403
    assert r_raw_key.json()["error_code"] == "RAW_PRIVATE_KEY_TRANSIT_FORBIDDEN"

    # MLRO CAN approve via server-side enclave reviewer_signer (zero raw key over HTTP) & CAN emergency-halt runs
    r_mlro_ok = c_rbac.post(
        "/v1/approve",
        headers=h_mlro,
        json={"bundle_id": bid, "reviewer_id": "mlro-independent", "review_note": "Independent review"},
    )
    assert r_mlro_ok.status_code == 200, r_mlro_ok.text
    r_mlro_halt = c_rbac.post(
        "/v1/workbench/runs/run-3am-test/halt",
        headers=h_mlro,
        json={"operator_id": "mlro-3am", "reason": "Emergency containment"},
    )
    assert r_mlro_halt.status_code == 200

    # 4. Strict SCITT admission (W3, M346): arbitrary unsigned dict rejected (403); verified audit_receipt admitted (200)
    r_poison = c_rbac.post("/v1/transparency/append", headers=h_prop, json={"leaf_payload": {"evil": "poison"}})
    assert r_poison.status_code == 403
    assert r_poison.json()["error_code"] == "UNVERIFIED_SCITT_LEAF_REJECTED"

    r_good_leaf = c_rbac.post(
        "/v1/transparency/append",
        headers=h_prop,
        json={"leaf_payload": r_c.json()["audit_receipt"]},
    )
    assert r_good_leaf.status_code == 200


def test_w4_cli_paste_jacking_withheld_for_unsafe_typed_hole_id() -> None:
    """Close W4 & kill M348: untrusted manifest hole_id with shell metacharacters withholds CLI template."""
    comp = Ed25519Signer.generate()
    led, base_prop = _sar_ledger_and_proposal("CASE-W4-001")
    clean_hole = TypedHole(
        hole_id="HOLE-314A-01",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Off-ledger evidence review",
        required_approver_role="MLRO",
    )
    assert base_prop.claim_ir is not None
    ir_with_hole = base_prop.claim_ir.model_copy(update={"typed_holes": (clean_hole,)})
    prop_with_hole, _ = compile_claim_ir_to_proposal(
        ir_with_hole,
        led,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="deterministic:test",
        contributors=["analyst-proposer"],
    )
    bundle_ok = compile_signed_bundle(prop_with_hole, led, comp)
    art_ok = SealedInspectorArtifact.from_compiled_bundle(bundle_ok, compiler_public_key_pem=comp.public_key_pem())

    # Inject adversarial shell metacharacters into raw untrusted manifest.json hole_id (paste-jacking vector)
    tampered_manifest = json.loads(art_ok.manifest_bytes.decode("utf-8"))
    tampered_manifest["case"]["typed_holes"][0]["hole_id"] = 'H1="x"; calc.exe #'
    art_evil = replace(art_ok, manifest_bytes=json.dumps(tampered_manifest).encode("utf-8"))
    vm_evil = build_inspector_view_model(art_evil)
    tpl = vm_evil.panel_governance.mlro_signoff_cli_template
    assert tpl.startswith("# CLI TEMPLATE WITHHELD BY PASTE-JACKING GUARD")
    assert "calc.exe" not in tpl
    assert "--resolve-hole" not in tpl

    # Clean identifier still generates the normal offline CLI template
    vm_ok = build_inspector_view_model(art_ok)
    assert "--resolve-hole HOLE-314A-01=" in vm_ok.panel_governance.mlro_signoff_cli_template


def test_w5_unconditional_host_header_blocks_0000_dns_rebinding_without_origin() -> None:
    """Close W5 & kill M310: Host allowlist is enforced unconditionally on 0.0.0.0 even on GET without Origin."""
    app = create_sidecar_app(compiler_signer=Ed25519Signer.generate())

    async def _call_raw_asgi(host_header: str, *, bound_host: str = "0.0.0.0", path: str = "/v1/workbench/overview") -> tuple[int, bytes]:
        status_out = 0
        chunks: list[bytes] = []
        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": [(b"host", host_header.encode("latin-1"))],
            "client": ("127.0.0.1", 55000),
            "server": (bound_host, 8000),
        }

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: MutableMapping[str, Any]) -> None:
            nonlocal status_out
            if msg["type"] == "http.response.start":
                status_out = int(msg["status"])
            elif msg["type"] == "http.response.body":
                chunks.append(bytes(msg.get("body", b"")))

        await app(scope, _recv, _send)
        return status_out, b"".join(chunks)

    # DNS-rebinding attack on 0.0.0.0 without Origin header MUST be blocked (403)
    st_evil, body_evil = asyncio.run(_call_raw_asgi("evil-dns-rebind.attacker.example:8000", bound_host="0.0.0.0"))
    assert st_evil == 403 and b"UNTRUSTED_HOST_HEADER" in body_evil

    # Synthetic 'testserver' Host MUST also be blocked when bound to real 0.0.0.0 socket!
    st_ts, body_ts = asyncio.run(_call_raw_asgi("testserver:8000", bound_host="0.0.0.0"))
    assert st_ts == 403 and b"UNTRUSTED_HOST_HEADER" in body_ts

    # Legitimate loopback Host passes (200)
    st_ok, _ = asyncio.run(_call_raw_asgi("127.0.0.1:8000", bound_host="0.0.0.0"))
    assert st_ok == 200


def test_w6_workbench_case_exposes_complete_webcrypto_envelope() -> None:
    """Close W6 backend gap: /v1/workbench/case/demo supplies full digest cross-checks and witness array."""
    client = TestClient(create_sidecar_app(compiler_signer=Ed25519Signer.generate()))
    resp = client.get("/v1/workbench/case/demo")
    assert resp.status_code == 200
    env = resp.json()["view_model"]["webcrypto_envelope"]
    assert env["payload_digest"] and len(env["payload_digest"]) == 64
    assert env["approval_payload_digest"] == env["payload_digest"]
    assert env["audit_receipt_payload_digest"] == env["payload_digest"]
    assert env["archive_security_error"] is None
    assert isinstance(env["witness_cosignatures"], list)


def test_w7_docker_sandbox_positional_argv_blocks_shell_and_option_injection() -> None:
    """Close W7 & kill M349: upload/download pass filenames via positional argv (`$1`) and reject unsafe paths."""
    captured_cmds: list[list[str]] = []

    class _RecordingSandboxClient(DockerCloudSandboxClient):
        def exec_command(
            self,
            sandbox_id: str,
            cmd: Sequence[str],
            *,
            env: Mapping[str, str] | None = None,
            working_dir: str | None = None,
            user: str | None = None,
            timeout_seconds: float = 180.0,
        ) -> SandboxExecResult:
            del env, working_dir, user, timeout_seconds
            cmd_list = [str(c) for c in cmd]
            captured_cmds.append(cmd_list)
            if len(cmd_list) >= 3 and "base64" in cmd_list[2] and '"$1"' in cmd_list[2]:
                b64_out = base64.b64encode(b"clean-evidence").decode("ascii")
                return SandboxExecResult(
                    exit_code=0,
                    stdout=b64_out,
                    stderr="",
                    incomplete=False,
                    elapsed_seconds=0.01,
                    stdout_bytes=b64_out.encode("ascii"),
                )
            return SandboxExecResult(
                exit_code=0,
                stdout="",
                stderr="",
                incomplete=False,
                elapsed_seconds=0.01,
            )

    sbx = _RecordingSandboxClient(pat="test-pat-for-argv-proof", load_dotenv=False)
    evil_path = "/tmp/a'; touch /tmp/pwned #"
    sbx.upload_files("sbx-1", {"evidence.json": b"payload"}, dest_dir=evil_path)
    downloaded = sbx.download_file("sbx-1", evil_path)
    assert downloaded == b"clean-evidence"

    assert len(captured_cmds) >= 3
    for cmd in captured_cmds:
        # Command string itself MUST NEVER contain the attacker filename!
        assert evil_path not in cmd[2]
        assert "touch /tmp/pwned" not in cmd[2]
        assert cmd[0] == "sh" and cmd[1] == "-c" and cmd[3] == "argus-sbx"
    assert any(evil_path in cmd[4:] for cmd in captured_cmds)

    # Leading-dash option injection and NUL/control characters fail closed before any exec_command
    for bad_path in ("-rf", "/tmp/bad\x00file", "/tmp/line\nbreak", ""):
        with pytest.raises(DockerSandboxError):
            sbx.download_file("sbx-1", bad_path)

    # Chunk-staging and unpack failure branches fail closed cleanly
    class _FailingStepSandbox(DockerCloudSandboxClient):
        def __init__(self, fail_on: str) -> None:
            super().__init__(pat="test-pat-for-argv-proof", load_dotenv=False)
            self._fail_on = fail_on

        def exec_command(
            self,
            sandbox_id: str,
            cmd: Sequence[str],
            *,
            env: Mapping[str, str] | None = None,
            working_dir: str | None = None,
            user: str | None = None,
            timeout_seconds: float = 180.0,
        ) -> SandboxExecResult:
            del sandbox_id, env, working_dir, user, timeout_seconds
            cmd_txt = " ".join(str(c) for c in cmd)
            rc = 1 if self._fail_on in cmd_txt else 0
            return SandboxExecResult(exit_code=rc, stdout="", stderr="step boom" if rc else "", incomplete=False, elapsed_seconds=0.01)

    with pytest.raises(DockerSandboxError, match="staging chunk"):
        _FailingStepSandbox("ARGUS_CHUNK").upload_files("sbx-1", {"a.txt": b"x"}, dest_dir="/tmp/work")
    with pytest.raises(DockerSandboxError, match="extracting staged workspace"):
        _FailingStepSandbox("tar -xf").upload_files("sbx-1", {"a.txt": b"x"}, dest_dir="/tmp/work")


def test_w8_nat64_narrow_ssrf_blocks_rfc1918_and_imds_while_allowing_public_nat64() -> None:
    """Close W8: Nebius NAT64 egress permits public 64:ff9b::/96 only and blocks RFC-1918/loopback/IMDS."""
    # Public IPv4 embedded in RFC 6052 NAT64 passes ONLY when allow_nat64_public_egress=True
    _validate_single_ip(
        ipaddress.ip_address("64:ff9b::93.184.216.34"),
        allow_loopback=False,
        allow_private_network=False,
        allow_nat64_public_egress=True,
    )
    with pytest.raises(LLMAdapterError):
        _validate_single_ip(
            ipaddress.ip_address("64:ff9b::93.184.216.34"),
            allow_loopback=False,
            allow_private_network=False,
            allow_nat64_public_egress=False,
        )

    # RFC-1918, loopback, IMDS, AND NAT64-wrapped private/IMDS MUST ALL be blocked under narrow NAT64 mode!
    for forbidden_ip in (
        "10.0.0.4",
        "172.16.0.9",
        "192.168.1.5",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "fe80::1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
    ):
        with pytest.raises(LLMAdapterError):
            _validate_single_ip(
                ipaddress.ip_address(forbidden_ip),
                allow_loopback=False,
                allow_private_network=False,
                allow_nat64_public_egress=True,
            )

    # NebiusGLM54Adapter defaults to _allow_private_network=False + _allow_nat64_public_egress=True
    neb = NebiusGLM54Adapter(api_key="test-key", load_dotenv=False)
    assert neb._allow_private_network is False
    assert neb._allow_nat64_public_egress is True


def test_w9_goaml_xml_blocks_unconverted_mixed_currency_summation_and_supports_fx() -> None:
    """Close W9 & kill M350: goAML STR refuses adding unconverted USD + BTC and converts accurately with FX rates."""
    led, prop = _mixed_ccy_ledger_and_proposal()
    cfg = GoAMLReportingEntityConfig(
        rentity_id="999",
        rentity_branch="HQ",
        submission_code="E",
        currency_code_local="USD",
    )

    # Without fx_rates_to_local, mixing USD + BTC MUST fail closed (never emit 9001.50 BTC!)
    with pytest.raises(ValueError, match="unconverted multi-currency"):
        compile_goaml_str_xml(prop, led, config=cfg)

    # With exact Decimal FX rates to local USD, 9000.00 USD + 1.50 BTC * 60000.00 = 99000.00 USD
    res = compile_goaml_str_xml(
        prop,
        led,
        config=cfg,
        fx_rates_to_local={"BTC": "60000.00"},
    )
    xml_out = res.xml_bytes.decode("utf-8")
    assert res.currency_code_local == "USD"
    assert res.total_suspicious_amount == "99000"
    assert "<currency_code_local>USD</currency_code_local>" in xml_out
    assert "<amount_local>90000</amount_local>" in xml_out
    assert "<foreign_amount>1.5</foreign_amount>" in xml_out


def test_stage5_iac_and_workflow_sha_pinning_audit_red_to_green(tmp_path: Path) -> None:
    """Prove Stage 5 IaC & GitHub Actions SHA-pinning guards pass on repo and catch regressions."""
    from scripts import verify_deployment as vd

    repo_root = Path(__file__).resolve().parent.parent
    bicep_txt = (repo_root / "infra" / "azure" / "main.bicep").read_text(encoding="utf-8")
    df_txt = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    di_txt = (repo_root / ".dockerignore").read_text(encoding="utf-8")

    assert vd.audit_bicep_finops_and_sovereignty_policy(bicep_txt) == []
    assert vd.audit_dockerfile_hardening_policy(df_txt, di_txt, repo_root=repo_root) == []
    assert vd.audit_github_workflows_pinning(repo_root / ".github" / "workflows") == []

    # Red-to-green: removing public read-only showcase flag OR unpinning Action tag MUST fail audit!
    assert any(
        "BICEP_MISSING_SECURITY_ENV" in e
        for e in vd.audit_bicep_finops_and_sovereignty_policy(
            bicep_txt.replace("ARGUS_PUBLIC_READONLY_SHOWCASE", "REMOVED_FLAG")
        )
    )
    assert any(
        "DOCKERFILE_MISSING_FAIL_CLOSED_ENV" in e
        for e in vd.audit_dockerfile_hardening_policy(
            df_txt.replace("ARGUS_ALLOW_SIMULATED_CLOCK=0", "ARGUS_ALLOW_SIMULATED_CLOCK=1"),
            di_txt,
        )
    )
    bad_wf_dir = tmp_path / "wf"
    bad_wf_dir.mkdir()
    (bad_wf_dir / "bad.yml").write_text(
        "steps:\n  - uses: actions/checkout@v6\n  - run: npm ci --no-audit\n",
        encoding="utf-8",
    )
    wf_errs = vd.audit_github_workflows_pinning(bad_wf_dir)
    assert any("WORKFLOW_UNPINNED_ACTION" in e for e in wf_errs)
    assert any("WORKFLOW_NPM_AUDIT_DISABLED" in e for e in wf_errs)


def test_capabilities_and_vault_aead_edge_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exhaustive branch proofs for argus_verify.capabilities (SoD, Bearer checks, KEK resolution, AEAD validation)."""
    # Constant-time bearer malformed headers
    assert verify_bearer_secret_constant_time("", "secret") is False
    assert verify_bearer_secret_constant_time("Basic abc", "secret") is False
    assert verify_bearer_secret_constant_time("Bearer ", "secret") is False
    assert verify_bearer_secret_constant_time("Bearer secret", "secret") is True

    # Legacy api_token collision with named role token fails closed
    with pytest.raises(CapabilityConfigError):
        SidecarAccessPolicy(api_token="dup-tok", mlro_token="dup-tok")

    # Legacy api_token alongside dedicated role tokens automatically drops dedicated privileges
    mixed = SidecarAccessPolicy(
        api_token="api-tok",
        mlro_token="mlro-tok",
        examiner_token="exam-tok",
        vault_admin_token="vadm-tok",
    )
    assert mixed.requires_authentication is True
    assert mixed.is_role_separated is True
    ok_pub, st_pub, _, _ = mixed.check_request(auth_header=None, required=EndpointCapability.PUBLIC_READ)
    assert ok_pub is True and st_pub == 200
    ok_unauth, st_unauth, code_unauth, _ = mixed.check_request(auth_header=None, required=EndpointCapability.VERIFY_READONLY)
    assert ok_unauth is False and st_unauth == 401 and code_unauth == "UNAUTHORIZED"
    ok_api_mlro, st_api_mlro, code_api_mlro, _ = mixed.check_request(
        auth_header="Bearer api-tok",
        required=EndpointCapability.MLRO_APPROVE,
    )
    assert ok_api_mlro is False and st_api_mlro == 403 and code_api_mlro == "INSUFFICIENT_CAPABILITY"
    ok_api_exam, st_api_exam, _, _ = mixed.check_request(
        auth_header="Bearer api-tok",
        required=EndpointCapability.DISCLOSE_EXAMINER_PRIVILEGED,
    )
    assert ok_api_exam is False and st_api_exam == 403
    ok_api_vadm, st_api_vadm, _, _ = mixed.check_request(
        auth_header="Bearer api-tok",
        required=EndpointCapability.VAULT_ADMIN,
    )
    assert ok_api_vadm is False and st_api_vadm == 403
    ok_api_comp, st_api_comp, _, _ = mixed.check_request(
        auth_header="Bearer api-tok",
        required=EndpointCapability.PROPOSE_COMPILE,
    )
    assert ok_api_comp is True and st_api_comp == 200

    # forbid_flat_token_mlro_approval strips MLRO_APPROVE from flat api_token
    strict_flat = SidecarAccessPolicy(api_token="flat-only", forbid_flat_token_mlro_approval=True)
    ok_sf, st_sf, _, _ = strict_flat.check_request(
        auth_header="Bearer flat-only",
        required=EndpointCapability.MLRO_APPROVE,
    )
    assert ok_sf is False and st_sf == 403

    # Public read-only showcase vs local loopback dev check_request paths
    pub_pol = SidecarAccessPolicy(public_readonly_showcase=True)
    assert pub_pol.authenticate(None) is not None
    ok_ro, st_ro, code_ro, _ = pub_pol.check_request(auth_header=None, required=EndpointCapability.PROPOSE_COMPILE)
    assert ok_ro is False and st_ro == 403 and code_ro == "PUBLIC_SHOWCASE_READONLY"
    dev_pol = SidecarAccessPolicy(public_readonly_showcase=False)
    ok_dev, st_dev, _, _ = dev_pol.check_request(auth_header=None, required=EndpointCapability.MLRO_APPROVE)
    assert ok_dev is True and st_dev == 200

    # KEK parsing & resolution modes (explicit, env, ephemeral, 64-hex keyfile, 32-byte raw keyfile, corrupt keyfile)
    with pytest.raises(VaultCryptoError):
        validate_vault_kek_bytes(b"short")
    with pytest.raises(VaultCryptoError):
        parse_vault_kek_hex("abcd")
    with pytest.raises(VaultCryptoError):
        parse_vault_kek_hex("z" * 64)

    env_kek_hex = "12" * 32
    monkeypatch.setenv("ARGUS_VAULT_KEK_HEX", env_kek_hex)
    k_env, mode_env = resolve_vault_kek(tmp_path / "env_dir")
    assert k_env == bytes.fromhex(env_kek_hex) and mode_env == "EXTERNAL_ENV_KEK_ZERO_DISK_KEY"

    monkeypatch.delenv("ARGUS_VAULT_KEK_HEX", raising=False)
    k_eph, mode_eph = resolve_vault_kek(None)
    assert len(k_eph) == 32 and mode_eph == "EPHEMERAL_RAM_KEK"

    raw_dir = tmp_path / "raw_kek_dir"
    raw_dir.mkdir()
    (raw_dir / ".enclave_vault_kek").write_bytes(b"\x55" * 32)
    k_raw, mode_raw = resolve_vault_kek(raw_dir)
    assert k_raw == b"\x55" * 32 and mode_raw == "LOCAL_KEYFILE_DEV_ONLY"

    bad_dir = tmp_path / "bad_kek_dir"
    bad_dir.mkdir()
    (bad_dir / ".enclave_vault_kek").write_bytes(b"corrupt-short")
    with pytest.raises(VaultCryptoError):
        resolve_vault_kek(bad_dir)

    # AEAD seal & open fail-closed error branches
    kek = bytes.fromhex("ef" * 32)
    root = "a" * 64
    with pytest.raises(VaultCryptoError):
        seal_vault_salts_envelope(bundle_id="", field_merkle_root=root, plaintext_salts_bytes=b"{}", kek=kek)
    with pytest.raises(VaultCryptoError):
        seal_vault_salts_envelope(bundle_id="B1", field_merkle_root=root, plaintext_salts_bytes=b"{}", kek=kek, nonce=b"123")

    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(b"not-json{", expected_bundle_id="B1", kek=kek)
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(b"[1, 2, 3]", expected_bundle_id="B1", kek=kek)

    legacy_plain = canonical_json({"field_merkle_root": root, "leaves": []})
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(legacy_plain, expected_bundle_id="B1", kek=kek, allow_legacy_plaintext=False)
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(
            legacy_plain,
            expected_bundle_id="B1",
            kek=kek,
            expected_field_merkle_root="b" * 64,
            allow_legacy_plaintext=True,
        )
    assert open_vault_salts_envelope(
        legacy_plain,
        expected_bundle_id="B1",
        kek=kek,
        expected_field_merkle_root=root,
        allow_legacy_plaintext=True,
    )["field_merkle_root"] == root

    good_env = json.loads(
        seal_vault_salts_envelope(
            bundle_id="B1",
            field_merkle_root=root,
            plaintext_salts_bytes=legacy_plain,
            kek=kek,
        ).decode("utf-8")
    )
    bad_alg = dict(good_env, algorithm="NONE")
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(canonical_json(bad_alg), expected_bundle_id="B1", kek=kek)
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(
            canonical_json(good_env),
            expected_bundle_id="B1",
            kek=kek,
            expected_field_merkle_root="b" * 64,
        )
    bad_b64 = dict(good_env, nonce_b64="!!!invalid!!!")
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(canonical_json(bad_b64), expected_bundle_id="B1", kek=kek)
    bad_len = dict(good_env, nonce_b64=base64.b64encode(b"short").decode("ascii"))
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(canonical_json(bad_len), expected_bundle_id="B1", kek=kek)

    non_dict_env = seal_vault_salts_envelope(
        bundle_id="B1",
        field_merkle_root=root,
        plaintext_salts_bytes=b"[1,2]",
        kek=kek,
    )
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(non_dict_env, expected_bundle_id="B1", kek=kek)
    diverged_root_env = seal_vault_salts_envelope(
        bundle_id="B1",
        field_merkle_root=root,
        plaintext_salts_bytes=canonical_json({"field_merkle_root": "c" * 64}),
        kek=kek,
    )
    with pytest.raises(VaultCryptoError):
        open_vault_salts_envelope(diverged_root_env, expected_bundle_id="B1", kek=kek)
