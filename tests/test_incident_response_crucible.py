"""Zero-Mock Adversarial Incident Response Crucible (`ADR-028`, `SG-11`..`SG-12`, `M365`..`M370`).

Exercises every incident lifecycle stage on real Ed25519 signers, real AEAD vaults, real SCITT JSONL logs,
real FinCEN/goAML XML compilers, real MCP firewall calls, and real FastAPI Sidecar routes (0 `unittest.mock`).
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import argus_verify
from argus_verify.backup import (
    EnclaveBackupError,
    create_enclave_backup_archive,
    restore_and_verify_enclave_backup,
)
from argus_verify.bundle import (
    BundleError,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    extract_verified_fincen_xml,
    extract_verified_goaml_xml,
    write_bundle_zip,
)
from argus_verify.capabilities import (
    PROPOSER_ROLE_CAPABILITIES,
    PUBLIC_SHOWCASE_CAPABILITIES,
    EndpointCapability,
    assess_vault_kek_portability,
    compute_vault_kek_fingerprint,
    seal_vault_salts_envelope,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.emergency_halt import (
    BundleQuarantinedError,
    IncidentQuarantineRegistry,
    check_enclave_evidence_freeze_or_halt,
)
from argus_verify.fincen_xml import (
    FINCEN_NS,
    FilingInstitutionConfig,
    validate_fincen_sar_xml,
)
from argus_verify.goaml_xml import GoAMLReportingEntityConfig
from argus_verify.incident_response import (
    IncidentCloseoutIncompleteError,
    IncidentCommanderController,
    IncidentError,
    IncidentHandoverError,
    IncidentHarmSentinel,
    IncidentSingleChangeViolationError,
    compile_fincen_item_1b_amendment,
    compile_incident_notice,
    compute_incident_blast_radius_par,
)
from argus_verify.ledger import CanonicalLedger
from argus_verify.mcp_server import ArgusMCPServer
from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
from argus_verify.safeguard_monitor import run_safeguard_surveillance_self_test
from argus_verify.selective_disclosure import (
    CustodianVaultManager,
    PrematureCryptoShredError,
    TippingOffViolationError,
)
from argus_verify.server import create_sidecar_app
from argus_verify.transparency import JsonlFileLogStore, TransparencyLog
from scripts.ops_control import (
    RevisionInfo,
    select_current_serving_revision,
    select_verified_lkg_revision,
)
from scripts.ops_control import (
    main as ops_control_main,
)

from .proven_text import with_proven_text


def _institution_cfg() -> FilingInstitutionConfig:
    return FilingInstitutionConfig(
        transmitter_name="First Frontier Trust Bank",
        transmitter_tin="123456789",
        filing_institution_name="First Frontier Trust Bank",
        filing_institution_tin="123456789",
        activity_institution_name="Main Compliance Desk",
    )


def _make_case(
    *,
    case_id: str,
    subject_id: str,
    subject_name: str,
    counterparty_id: str = "E-CP-CLEAN",
    counterparty_name: str = "Clean Counterparty LLC",
    event_at: str = "2026-07-19T10:00:00Z",
    disposition: str = "SAR_ESCALATION_DRAFT",
) -> tuple[CanonicalLedger, ProposedInvestigation]:
    ledger = CanonicalLedger.build(
        namespace=f"inc_{case_id.lower()}",
        entities=[
            {"id": subject_id, "entity_type": "BUSINESS", "name": subject_name},
            {"id": counterparty_id, "entity_type": "PERSON", "name": counterparty_name},
        ],
        accounts=[
            {"id": f"A-{subject_id}", "account_type": "CHECKING", "currency": "USD"},
            {"id": f"A-{counterparty_id}", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": f"R1-{case_id}",
                "entity_id": subject_id,
                "account_id": f"A-{subject_id}",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_to": None,
            },
            {
                "id": f"R2-{case_id}",
                "entity_id": counterparty_id,
                "account_id": f"A-{counterparty_id}",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_to": None,
            },
        ],
        transactions=[
            {
                "id": f"TX-{case_id}-01",
                "event_type": "TRANSFER",
                "source_account_id": f"A-{counterparty_id}",
                "target_account_id": f"A-{subject_id}",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": event_at,
                "posted_at": event_at,
                "payment_format": "Wire",
            },
            {
                "id": f"TX-{case_id}-02",
                "event_type": "TRANSFER",
                "source_account_id": f"A-{counterparty_id}",
                "target_account_id": f"A-{subject_id}",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": event_at,
                "posted_at": event_at,
                "payment_format": "Wire",
            },
        ],
    )
    prop = ProposedInvestigation(
        case_id=case_id,
        subject_id=subject_id,
        disposition=disposition,  # type: ignore[arg-type]
        classification=(
            "BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION"
        ),
        typologies=["STRUCTURING"],
        cited_event_ids=[f"TX-{case_id}-01", f"TX-{case_id}-02"],
        cited_entity_ids=[subject_id, counterparty_id],
        cited_account_ids=[f"A-{subject_id}", f"A-{counterparty_id}"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id=f"CLM-{case_id}-USD",
                section="WHAT",
                statement=f"Two wire transfers TX-{case_id}-01 and TX-{case_id}-02 totaling USD 19000.",
                cited_event_ids=[f"TX-{case_id}-01", f"TX-{case_id}-02"],
                currency="USD",
                claimed_total="19000",
                claimed_count=2,
            )
        ],
        sections=NarrativeSections(
            who=f"{subject_id} ({subject_name}) received transfers from {counterparty_id} ({counterparty_name}).",
            what=f"Two wire transfers TX-{case_id}-01 and TX-{case_id}-02 totaling USD 19000.",
            where="Not provided in source records.",
            when=f"{event_at} UTC.",
            why="Split wires immediately below USD 10000 reporting threshold.",
            how="Same-day sequential wire transfers.",
        ),
    )
    return ledger, prop


# ── M365: Failed / Degraded / Activating Rollback LKG Selection ────────────


def test_m365_rollback_selects_warm_healthy_standby_when_serving_revision_is_failed_or_degraded() -> None:
    """Prove `select_current_serving_revision` identifies 100%-weight Failed/Degraded revision so LKG standby is chosen."""
    revs = [
        RevisionInfo(
            name="argus-verify-api--lkg-healthy",
            active=True,
            traffic_weight=0,
            health_state="Healthy",
            running_state="ScaledToZero",
            created_time="2026-12-20T10:00:00Z",
            image="ghcr.io/praneshrajan07-bit/argus-verify@sha256:" + "a" * 64,
            fqdn="argus-verify-api--lkg-healthy.eastus2.azurecontainerapps.io",
        ),
        RevisionInfo(
            name="argus-verify-api--broken-canary",
            active=True,
            traffic_weight=100,
            health_state="Unhealthy",
            running_state="Failed",
            created_time="2026-12-21T10:00:00Z",
            image="ghcr.io/praneshrajan07-bit/argus-verify@sha256:" + "b" * 64,
            fqdn="argus-verify-api--broken-canary.eastus2.azurecontainerapps.io",
        ),
    ]
    current = select_current_serving_revision(revs)
    assert current is not None
    assert current.name == "argus-verify-api--broken-canary"

    standby = select_verified_lkg_revision(revs, exclude_revision=current.name)
    assert standby is not None
    assert standby.name == "argus-verify-api--lkg-healthy"

    # Also prove a 100%-weight Failed revision is still chosen as `current` even when a newer 0%-weight healthy shadow revision exists!
    revs_with_newer_shadow = [
        RevisionInfo(
            name="argus-verify-api--failed-serving",
            active=True,
            traffic_weight=100,
            health_state="Unhealthy",
            running_state="Failed",
            created_time="2026-12-21T09:00:00Z",
            image="ghcr.io/praneshrajan07-bit/argus-verify@sha256:" + "d" * 64,
            fqdn="",
        ),
        RevisionInfo(
            name="argus-verify-api--newer-shadow-lkg",
            active=True,
            traffic_weight=0,
            health_state="Healthy",
            running_state="ScaledToZero",
            created_time="2026-12-21T13:00:00Z",
            image="ghcr.io/praneshrajan07-bit/argus-verify@sha256:" + "e" * 64,
            fqdn="",
        ),
    ]
    cur_shadow = select_current_serving_revision(revs_with_newer_shadow)
    assert cur_shadow is not None and cur_shadow.name == "argus-verify-api--failed-serving"
    lkg_shadow = select_verified_lkg_revision(revs_with_newer_shadow, exclude_revision=cur_shadow.name)
    assert lkg_shadow is not None and lkg_shadow.name == "argus-verify-api--newer-shadow-lkg"

    # Also prove Degraded and Activating 100%-weight revisions are properly detected as current
    for bad_state in ("Degraded", "Activating"):
        revs_alt = [
            revs[0],
            RevisionInfo(
                name="argus-verify-api--degraded",
                active=True,
                traffic_weight=100,
                health_state="Unhealthy",
                running_state=bad_state,
                created_time="2026-12-21T12:00:00Z",
                image="ghcr.io/praneshrajan07-bit/argus-verify@sha256:" + "c" * 64,
                fqdn="",
            ),
        ]
        cur = select_current_serving_revision(revs_alt)
        assert cur is not None and cur.name == "argus-verify-api--degraded"
        lkg = select_verified_lkg_revision(revs_alt, exclude_revision=cur.name)
        assert lkg is not None and lkg.name == "argus-verify-api--lkg-healthy"


# ── M366: Universal Blame-Free Mayday + Role-Separated Recovery ────────────


def test_m366_universal_blame_free_mayday_allows_proposer_halt_but_blocks_unauthorized_resume_and_unauth(
    tmp_path: Path,
) -> None:
    """Any authenticated role (including PROPOSER & EXAMINER) can declare/halt; only MLRO/VAULT_ADMIN can resume/close."""
    assert EndpointCapability.INCIDENT_DECLARE_HALT in PROPOSER_ROLE_CAPABILITIES
    assert EndpointCapability.INCIDENT_DECLARE_HALT not in PUBLIC_SHOWCASE_CAPABILITIES

    app = create_sidecar_app(
        bundle_store_dir=tmp_path / "enclave",
        proposer_token="tok-prop-m366",
        examiner_token="tok-exam-m366",
        mlro_token="tok-mlro-m366",
        vault_admin_token="tok-vadm-m366",
    )
    client = TestClient(app)
    h_p = {"Authorization": "Bearer tok-prop-m366"}
    h_e = {"Authorization": "Bearer tok-exam-m366"}
    h_m = {"Authorization": "Bearer tok-mlro-m366"}

    # Unauthenticated caller rejected fail-closed
    assert (
        client.post(
            "/v1/incidents/declare",
            json={
                "severity": "SEV-1",
                "symptom_summary": "Unauthenticated declare attempt",
                "harmed_population": "Customers",
            },
        ).status_code
        == 401
    )

    # Proposer declares SEV-1 incident by observed harm without knowing root cause -> 200 & Emergency Halt latched
    r_dec = client.post(
        "/v1/incidents/declare",
        headers=h_p,
        json={
            "severity": "SEV-1",
            "symptom_summary": "Suspected innocent victim listed on pending SAR bundle",
            "harmed_population": "Innocent fraud victims",
            "declared_by": "junior-analyst-3am",
            "stop_mutations": True,
        },
    )
    assert r_dec.status_code == 200, r_dec.text
    inc = r_dec.json()
    inc_id = inc["incident_id"]
    halt_id = inc["linked_halt_id"]
    assert inc["declared_role"] == "proposer"
    assert halt_id is not None
    assert client.get("/health").json()["emergency_halt_active"] is True

    # Examiner can also trigger /v1/admin/emergency-halt directly (blame-free universal Mayday)
    r_ex_halt = client.post(
        "/v1/admin/emergency-halt",
        headers=h_e,
        json={"operator_id": "examiner-oncall", "reason": "Examiner spotted integrity anomaly"},
    )
    assert r_ex_halt.status_code == 200

    # Proposer CANNOT resume Emergency Halt (403) and CANNOT execute MLRO-only remediate/closeout (403)
    assert (
        client.post(
            "/v1/admin/emergency-resume",
            headers=h_p,
            json={
                "operator_id": "junior-analyst-3am",
                "confirm_halt_id": r_ex_halt.json()["state"]["halt_id"],
                "reason": "Proposer trying to release halt unilaterally.",
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/v1/incidents/{inc_id}/closeout",
            headers=h_p,
            json={
                "closed_by": "junior-analyst-3am",
                "queue_backlog_accounted": True,
                "preventive_check_ref": "M366",
                "next_drill_due_utc": "2027-03-21T00:00:00Z",
                "closeout_summary": "Proposer attempting premature unauthorized closeout.",
            },
        ).status_code
        == 403
    )
    # MLRO CAN resume the halt
    r_res = client.post(
        "/v1/admin/emergency-resume",
        headers=h_m,
        json={
            "operator_id": "mlro-lead",
            "confirm_halt_id": r_ex_halt.json()["state"]["halt_id"],
            "reason": "MLRO verified incident containment complete before resumption.",
        },
    )
    assert r_res.status_code == 200


# ── M367 & M368: Blast-Radius PAR Quarantine + Vault Evidence Freeze ───────


def test_m367_m368_quarantine_blocks_fincen_goaml_mcp_cli_and_freezes_vault_shredding(tmp_path: Path) -> None:
    """Prove PAR quarantine blocks FinCEN/goAML extraction, MCP disclosure/sealing, CLI extraction, & vault shredding."""
    enclave = tmp_path / "enclave"
    bundles_dir = enclave / "bundles"
    vault_dir = enclave / "vault"
    bundles_dir.mkdir(parents=True)
    vault_dir.mkdir(parents=True)

    comp_signer = Ed25519Signer.generate()
    mlro_signer = Ed25519Signer.generate()
    inst = _institution_cfg()

    led1, prop1 = _make_case(case_id="CASE-TAINT-01", subject_id="E-INNOCENT-1", subject_name="Alice Victim")
    led2, prop2 = _make_case(case_id="CASE-CLEAN-02", subject_id="E-SUSPECT-2", subject_name="Shell Ops LLC")

    salts_captured: dict[str, bytes] = {}
    b1 = compile_signed_bundle(
        with_proven_text(prop1, led1),
        led1,
        comp_signer,
        institution=inst,
        compiled_at_utc="2026-12-21T02:00:00Z",
        on_salts_sealed=lambda bid, sb: salts_captured.__setitem__(bid, sb),
    )
    b1_zip = write_bundle_zip(b1, bundles_dir / f"{b1.bundle_id}.zip")
    add_approval_to_bundle_zip(
        b1_zip,
        b1_zip,
        reviewer_id="mlro-1",
        reviewer_signer=mlro_signer,
        decision="APPROVED",
        confirmed_subject_id="E-INNOCENT-1",
    )

    b2 = compile_signed_bundle(
        with_proven_text(prop2, led2),
        led2,
        comp_signer,
        institution=inst,
        compiled_at_utc="2026-12-20T01:00:00Z",
    )
    write_bundle_zip(b2, bundles_dir / f"{b2.bundle_id}.zip")

    # Seal AEAD vault salts for b1 with a 6-year-old creation date so shred_expired_salts would normally shred it
    kek = bytes.fromhex("ab" * 32)
    old_created = (datetime.now(UTC) - timedelta(days=2000)).isoformat()
    mgr = CustodianVaultManager(vault_dir, vault_kek=kek)
    mgr.seal_salts(b1.bundle_id, salts_captured[b1.bundle_id], sealed_at_utc=old_created)

    # Declare incident & compute Blast-Radius PAR scoped to 2026-12-21 window
    ctrl = IncidentCommanderController(state_dir=enclave)
    inc = ctrl.declare_incident(
        declared_by="oncall-1",
        declared_role="proposer",
        severity="SEV-1",
        symptom_summary="False Party 33 subject mapping detected in 02:00 UTC window",
        harmed_population="Innocent fraud victim E-INNOCENT-1",
        stop_mutations=True,
        signer=comp_signer,
    )
    inc_id = inc["incident_id"]

    # M368: Active incident Evidence Preservation Freeze MUST block vault crypto-shredding even past 5 years!
    with pytest.raises(PrematureCryptoShredError, match="INCIDENT_EVIDENCE_PRESERVATION_FREEZE"):
        mgr.shred_expired_salts(b1.bundle_id, signer=mlro_signer)
    freeze_reason = check_enclave_evidence_freeze_or_halt(vault_dir)
    assert freeze_reason is not None and ("EmergencyHalt" in freeze_reason or "freeze" in freeze_reason.lower())

    par = compute_incident_blast_radius_par(
        incident_id=inc_id,
        bundles_dir=bundles_dir,
        harm_started_at_utc="2026-12-21T00:00:00Z",
        harm_stopped_at_utc="2026-12-21T06:00:00Z",
        filed_bsa_ids_by_bundle={b1.bundle_id: "31000999888777"},
    )
    assert len(par.affected_records) == 1
    assert len(par.unique_subject_ids) == 1
    assert par.affected_records[0].bundle_id == b1.bundle_id
    assert par.affected_records[0].already_filed_bsa_id == "31000999888777"

    _rec, entries = ctrl.quarantine_blast_radius(
        incident_id=inc_id,
        par=par,
        quarantined_by="ic-mlro",
        reason="Quarantining tainted Party 33 bundle pending Item 1b amendment",
        signer=comp_signer,
    )
    assert len(entries) == 1

    # M367: Quarantined bundle MUST be blocked from FinCEN XML & goAML XML extraction (direct + CLI!)
    with pytest.raises(BundleError, match="BUNDLE_QUARANTINED_BY_INCIDENT"):
        extract_verified_fincen_xml(
            b1_zip,
            out_xml_path=tmp_path / "blocked_fincen.xml",
            compiler_public_key_pem=comp_signer.public_key_pem(),
            reviewer_public_key_pem=mlro_signer.public_key_pem(),
            quarantine_registry=ctrl.quarantine_registry,
        )
    goaml_cfg = GoAMLReportingEntityConfig(
        rentity_id="EU-BANK-9991",
        reporting_entity_name="First Frontier EU Bank AG",
        rentity_branch="HQ",
        submission_code="E",
        report_code="STR",
        fiu_country_code="DE",
        currency_code_local="EUR",
        amla_sector="CREDIT_INSTITUTION",
    )
    with pytest.raises(BundleError, match="BUNDLE_QUARANTINED_BY_INCIDENT"):
        extract_verified_goaml_xml(
            b1_zip,
            goaml_config=goaml_cfg,
            out_xml_path=tmp_path / "blocked_goaml.xml",
            compiler_public_key_pem=comp_signer.public_key_pem(),
            reviewer_public_key_pem=mlro_signer.public_key_pem(),
            quarantine_registry=ctrl.quarantine_registry,
        )

    # CLI --quarantine-dir also refuses extraction (exit code 1)
    comp_pub_file = tmp_path / "comp.pub.pem"
    rev_pub_file = tmp_path / "rev.pub.pem"
    comp_pub_file.write_bytes(comp_signer.public_key_pem())
    rev_pub_file.write_bytes(mlro_signer.public_key_pem())
    rc_cli = cli_main(
        [
            "verify",
            str(b1_zip),
            "--extract-fincen-xml",
            str(tmp_path / "cli_blocked.xml"),
            "--compiler-pub",
            str(comp_pub_file),
            "--reviewer-pub",
            str(rev_pub_file),
            "--quarantine-dir",
            str(enclave),
            "--format",
            "json",
        ]
    )
    assert rc_cli == 1
    assert not (tmp_path / "cli_blocked.xml").exists()

    # MCP server refuses 314(b) disclosure on quarantined bundle & sealing on quarantined compiler key
    mcp = ArgusMCPServer(signer=comp_signer, quarantine_registry=ctrl.quarantine_registry)
    res_disc, is_err_disc = mcp.call_tool(
        "argus_disclose_314b_safe",
        {
            "bundle_id": b1.bundle_id,
            "salts": {"bundle_id": b1.bundle_id},
            "reveal_fields": ["disposition"],
        },
    )
    assert is_err_disc is True
    assert "BUNDLE_QUARANTINED_BY_INCIDENT" in str(res_disc)

    ctrl.quarantine_registry.quarantine(
        incident_id=inc_id,
        scope_kind="COMPILER_KEY",
        target_value=comp_signer.key_id,
        quarantined_by="ic-mlro",
        reason="Compromised compiler signing key test",
    )
    res_seal, is_err_seal = mcp.call_tool(
        "argus_seal_bundle",
        {"ledger": led2.to_dict(), "proposal": prop2.model_dump(mode="json"), "log_to_scitt": False},
    )
    assert is_err_seal is True
    assert "BUNDLE_QUARANTINED_BY_INCIDENT" in str(res_seal)

    # FinCEN Item 1b Corrected/Amended SAR XML compiler succeeds and passes XSD validation!
    amend_xml = tmp_path / "item_1b_amendment.xml"
    amend_res = compile_fincen_item_1b_amendment(
        source_bundle_zip=b1_zip,
        prior_document_number="31000999888777",
        filing_config=inst,
        correction_explanation="Removed erroneously attributed fraud victim E-INNOCENT-1 from Party 33.",
        corrected_subject_id="E-CP-CLEAN",
        out_xml_path=amend_xml,
    )
    assert amend_xml.is_file()
    assert amend_res["is_corrects_amends"] is True
    assert amend_res["prior_document_number"] == "31000999888777"
    root = ET.fromstring(amend_xml.read_bytes())
    assert root.findtext(f".//{{{FINCEN_NS}}}CorrectsAmendsPriorReportIndicator") == "Y"
    assert root.findtext(f".//{{{FINCEN_NS}}}EFilingPriorDocumentNumber") == "31000999888777"
    val_1b = validate_fincen_sar_xml(amend_xml.read_bytes())
    assert val_1b.valid is True, val_1b.errors

    # Corrupted quarantine registry file on disk FAILS CLOSED!
    (enclave / "_INCIDENT_QUARANTINE_REGISTRY.json").write_bytes(b"{broken-json")
    with pytest.raises(BundleQuarantinedError, match="corrupted"):
        IncidentQuarantineRegistry(state_dir=enclave).assert_not_quarantined(action="test", bundle_id=b1.bundle_id)


# ── M369 & M370: 5318(g)(2) Notice Guard, Anti-Fixation, Handover & 5-Gate Closeout ──


def test_m369_m370_full_incident_lifecycle_anti_fixation_candor_5318_and_5gate_cold_ember(
    tmp_path: Path,
) -> None:
    """Exercise full I-1 lifecycle: handover, >=2 hypotheses, 1-change lock, 5318(g)(2) guard, & 5-Gate Cold-Ember."""
    enclave = tmp_path / "enclave_life"
    bundles_dir = enclave / "bundles"
    bundles_dir.mkdir(parents=True)
    signer = Ed25519Signer.generate()
    inst = _institution_cfg()
    led, prop = _make_case(case_id="CASE-MEND-01", subject_id="E-SUBJ-MEND", subject_name="Marta Morales")
    bundle = compile_signed_bundle(prop, led, signer, institution=inst)
    write_bundle_zip(bundle, bundles_dir / f"{bundle.bundle_id}.zip")

    ctrl = IncidentCommanderController(state_dir=enclave)
    rec = ctrl.declare_incident(
        declared_by="analyst-3am",
        declared_role="proposer",
        severity="SEV-1",
        symptom_summary="Customer account restriction triggered by corrupted rule bundle",
        harmed_population="Individual retail customer E-SUBJ-MEND",
        stop_mutations=True,
        scitt_tree_size_at_declare=4,
        scitt_root_hash_at_declare="a" * 64,
        signer=signer,
    )
    inc_id = rec["incident_id"]

    # 1. Aloud challenge-readback command handover
    with pytest.raises(IncidentHandoverError, match="HANDOVER_READBACK_MISMATCH"):
        ctrl.handover_command_role(
            incident_id=inc_id,
            role="incident_commander",
            outgoing_holder="analyst-3am",
            incoming_holder="mlro-commander",
            confirm_incident_id="INC-WRONG",
            confirm_active_harm_status="CONTAINED_INVESTIGATING",
            briefing_summary="Handing over active incident command with emergency halt latched.",
        )
    with pytest.raises(IncidentHandoverError, match="HANDOVER_STATUS_MISMATCH"):
        ctrl.handover_command_role(
            incident_id=inc_id,
            role="incident_commander",
            outgoing_holder="analyst-3am",
            incoming_holder="mlro-commander",
            confirm_incident_id=inc_id,
            confirm_active_harm_status="WRONG_STATUS",
            briefing_summary="Handing over active incident command with emergency halt latched.",
        )
    rec = ctrl.handover_command_role(
        incident_id=inc_id,
        role="incident_commander",
        outgoing_holder="analyst-3am",
        incoming_holder="mlro-commander",
        confirm_incident_id=inc_id,
        confirm_active_harm_status="CONTAINED_INVESTIGATING",
        briefing_summary="Verified emergency halt latched, zero pending XML filings, transferring IC authority.",
        signer=signer,
    )
    assert rec["command_roles"]["incident_commander"] == "mlro-commander"

    # 2. Anti-fixation: REPAIR_MUTATION blocked until >= 2 competing hypotheses exist
    with pytest.raises(IncidentSingleChangeViolationError, match="ANTI_FIXATION_HYPOTHESIS_REQUIRED"):
        ctrl.propose_action(
            incident_id=inc_id,
            actor_id="mlro-commander",
            action_kind="REPAIR_MUTATION",
            description="Roll back policy pack to previous verified digest",
            evidence_basis="Initial alert correlation on rule digest change",
            worse_than_doing_nothing_check="Rollback is reversible via warm standby and preserves all SCITT evidence.",
            rollback_plan="Re-enable prior revision weight via ops_control.py rollback.",
        )

    rec = ctrl.register_hypothesis(
        incident_id=inc_id,
        proposed_by="mlro-commander",
        statement="Hypothesis A: Recent policy pack revision lowered structuring floor below statutory bound.",
        falsifying_test="Compare active policy_digest against last-known-good manifest digest.",
        signer=signer,
    )
    rec = ctrl.register_hypothesis(
        incident_id=inc_id,
        proposed_by="ops-lead",
        statement="Hypothesis B: Upstream TMS currency normalization mapped minor units as whole dollars.",
        falsifying_test="Inspect raw TMS intake certificate source_file_sha256 and ledger amounts.",
        signer=signer,
    )
    rec = ctrl.update_hypothesis(
        incident_id=inc_id,
        hypothesis_id="H1",
        status="CONFIRMED",
        updated_by="mlro-commander",
        evidence_summary="Policy digest diff confirmed misconfigured structuring threshold on rev 2.",
        evidence_digest="b" * 64,
        signer=signer,
    )
    rec = ctrl.update_hypothesis(
        incident_id=inc_id,
        hypothesis_id="H2",
        status="FALSIFIED",
        updated_by="ops-lead",
        evidence_summary="TMS intake certificate exact amounts match source wire settlements penny-for-penny.",
        signer=signer,
    )

    # 3. One-Change-At-A-Time lock: cannot start 2nd action while 1st action is IN_PROGRESS
    rec, act_id = ctrl.propose_action(
        incident_id=inc_id,
        actor_id="mlro-commander",
        action_kind="REPAIR_MUTATION",
        description="Restore verified LKG policy pack digest and isolate bad bundle",
        evidence_basis="Hypothesis H-1 confirmed via cryptographic policy digest comparison",
        worse_than_doing_nothing_check="Restoring LKG policy stops false holds immediately and is fully reversible.",
        rollback_plan="Revert revision traffic weight to previous revision if verification fails.",
        signer=signer,
    )
    with pytest.raises(IncidentSingleChangeViolationError, match="CONCURRENT_REPAIR_MUTATION_FORBIDDEN"):
        ctrl.propose_action(
            incident_id=inc_id,
            actor_id="ops-lead",
            action_kind="REPAIR_MUTATION",
            description="Simultaneous uncoordinated second repair mutation",
            evidence_basis="Concurrent action attempt during active fix",
            worse_than_doing_nothing_check="Unsafe concurrent mutation while first repair is still in progress.",
            rollback_plan="None",
        )
    rec = ctrl.complete_action(
        incident_id=inc_id,
        action_id=act_id,
        actor_id="mlro-commander",
        observed_outcome="LKG policy restored and verified against canary cases with zero regressions.",
        succeeded=True,
        signer=signer,
    )

    # 4. Quarantine Blast-Radius PAR
    par = compute_incident_blast_radius_par(
        incident_id=inc_id,
        bundles_dir=bundles_dir,
        explicit_bundle_ids=(bundle.bundle_id,),
    )
    ctrl.quarantine_blast_radius(
        incident_id=inc_id,
        par=par,
        quarantined_by="mlro-commander",
        reason="Quarantining single affected draft bundle prior to withdrawal",
        signer=signer,
    )

    # 5. M369: 31 U.S.C. § 5318(g)(2) tipping-off guard MUST reject SAR/FinCEN/314(b) terminology in customer notices!
    for forbidden_phrase in (
        "We mistakenly generated a Suspicious Activity Report on your account.",
        "Our FinCEN SAR review caused a temporary hold on your transfers.",
        "We submitted a Section 314(b) inquiry regarding your recent wires.",
        "This alert triggered a BSA AML compliance escalation in our system.",
    ):
        with pytest.raises(TippingOffViolationError, match="5318"):
            compile_incident_notice(
                incident_id=inc_id,
                audience="AFFECTED_CUSTOMER_NOTICE",
                issued_by="comms-lead",
                known_facts=forbidden_phrase,
                unknown_facts="Final reconciliation of fee reimbursements is in progress.",
                remediation_taken="Account access has been fully restored with fee waiver.",
                next_update_at_utc="2026-12-21T18:00:00Z",
                contact_channel="support@frontierbank.example",
            )

    # Plain-truth customer restoration notice without tipping-off language succeeds!
    clean_notice = compile_incident_notice(
        incident_id=inc_id,
        audience="AFFECTED_CUSTOMER_NOTICE",
        issued_by="comms-lead",
        known_facts="A technical processing error caused a temporary restriction on your account today.",
        unknown_facts="Our operational audit of fee impact across pending transfers is still underway.",
        remediation_taken="We removed the restriction, restored full access, and reversed all associated fees.",
        next_update_at_utc="2026-12-21T18:00:00Z",
        contact_channel="support@frontierbank.example",
        par_summary=par.to_dict(),
    )
    assert clean_notice["bsa_tipping_off_verified_clean"] is True
    ctrl.attach_communication_notice(incident_id=inc_id, notice=clean_notice, signer=signer)

    # 6. M370: 5-Gate Cold-Ember Closeout MUST FAIL while person is unremediated and restart/retrigger proof missing!
    with pytest.raises(IncidentCloseoutIncompleteError, match="COLD_EMBER_CLOSEOUT_BLOCKED"):
        ctrl.close_incident_cold_ember(
            incident_id=inc_id,
            closed_by="mlro-commander",
            safeguards_all_healthy=True,
            scitt_log_healthy=True,
            queue_backlog_accounted=True,
            preventive_check_ref="M370",
            next_drill_due_utc="2027-03-21T00:00:00Z",
            closeout_summary="Attempting closeout before mending affected customer.",
            signer=signer,
        )

    # Remediate the affected person
    ctrl.record_person_remediation(
        incident_id=inc_id,
        bundle_id=bundle.bundle_id,
        disposition="RESTRICTION_LIFTED_AND_NOTIFIED",
        remediated_by="mlro-commander",
        rationale="Withdrew unfiled draft bundle and confirmed full customer account restoration.",
        restriction_lifted_verified=True,
        signer=signer,
    )

    # Still blocked without post-restart & re-trigger survival proof!
    with pytest.raises(IncidentCloseoutIncompleteError, match="COLD_EMBER_CLOSEOUT_BLOCKED"):
        ctrl.close_incident_cold_ember(
            incident_id=inc_id,
            closed_by="mlro-commander",
            safeguards_all_healthy=True,
            scitt_log_healthy=True,
            queue_backlog_accounted=True,
            preventive_check_ref="M370",
            next_drill_due_utc="2027-03-21T00:00:00Z",
            closeout_summary="Attempting closeout before restart and re-trigger proof.",
            signer=signer,
        )

    # Record passing restart + re-trigger proof
    ctrl.record_restart_and_retrigger_proof(
        incident_id=inc_id,
        verified_by="ops-lead",
        retrigger_scenario="Replayed exact triggering ledger after fresh process restart",
        retrigger_passed=True,
        post_restart_health_digest="c" * 64,
        detail="Service restarted cleanly and same triggering input produced zero false holds.",
        signer=signer,
    )

    # Still blocked if safeguards or SCITT are unhealthy
    with pytest.raises(IncidentCloseoutIncompleteError, match="COLD_EMBER_CLOSEOUT_BLOCKED"):
        ctrl.close_incident_cold_ember(
            incident_id=inc_id,
            closed_by="mlro-commander",
            safeguards_all_healthy=False,
            scitt_log_healthy=True,
            queue_backlog_accounted=True,
            preventive_check_ref="M370",
            next_drill_due_utc="2027-03-21T00:00:00Z",
            closeout_summary="Attempting closeout while safeguard probe is failing.",
            signer=signer,
        )

    # Resume Emergency Halt (required by Gate 1 before Cold-Ember closeout!)
    ctrl.emergency_halt.resume(
        resumed_by="mlro-commander",
        reason="All affected bundles remediated and restart/re-trigger proof passed.",
        confirm_halt_id=str(rec["linked_halt_id"]),
        signer=signer,
    )

    # All 5 Cold-Ember gates satisfied -> CLOSED_COLD_EMBER & Evidence Freeze released!
    closed = ctrl.close_incident_cold_ember(
        incident_id=inc_id,
        closed_by="mlro-commander",
        safeguards_all_healthy=True,
        scitt_log_healthy=True,
        queue_backlog_accounted=True,
        preventive_check_ref="tests/test_incident_response_crucible.py + M370",
        next_drill_due_utc="2027-03-21T00:00:00Z",
        closeout_summary="All affected people made whole, restart and re-trigger verified, safeguards green.",
        signer=signer,
    )
    assert closed["status"] == "CLOSED_COLD_EMBER"
    assert closed["closeout_certificate"]["all_five_gates_passed"] is True
    assert ctrl.quarantine_registry.is_evidence_frozen()[0] is False

    # Reloaded controller from disk preserves the closed record intact
    reloaded = IncidentCommanderController(state_dir=enclave)
    assert reloaded.get_incident(inc_id)["status"] == "CLOSED_COLD_EMBER"
    assert len(reloaded.list_incidents(active_only=True)) == 0
    assert len(reloaded.list_incidents(active_only=False)) == 1


# ── Bounded Autonomous Harm Sentinel + Vault KEK Portability & DR Backup ───


def test_harm_sentinel_bounds_disable_switch_and_vault_kek_portability_dr_backup(tmp_path: Path) -> None:
    """Verify bounded IncidentHarmSentinel limit/disable-switch, KEK DR guard, and quarantine backup/restore."""
    enclave = tmp_path / "sentinel_enclave"
    ctrl = IncidentCommanderController(state_dir=enclave)
    sentinel = IncidentHarmSentinel(ctrl, max_auto_containments=1, http_5xx_threshold=3)

    # Nominal signals -> zero auto-containment, but non-portable KEK surfaces advisory warning
    r0 = sentinel.evaluate_signals(
        safeguards_healthy=True,
        log_store_healthy=True,
        http_5xx_count=0,
        vault_kek_portable_for_dr=False,
    )
    assert r0["auto_declared_incident_id"] is None
    assert any("VAULT_KEK_LOCAL_DEV_ONLY_DR_RISK" in w for w in r0["advisory_warnings"])

    # Disable switch halts autonomous triggering
    sentinel.set_enabled(False)
    r_dis = sentinel.evaluate_signals(safeguards_healthy=False)
    assert r_dis["auto_declared_incident_id"] is None
    assert r_dis["sentinel_enabled"] is False

    # Re-enable: triggers once, latches halt, hands over to mlro_authority, and respects max_auto_containments=1
    sentinel.set_enabled(True)
    r_trip = sentinel.evaluate_signals(safeguards_healthy=False, http_5xx_count=5)
    assert r_trip["auto_declared_incident_id"] is not None
    assert r_trip["handover_to_role"] == "mlro_authority"
    assert ctrl.emergency_halt.is_halted is True

    # Second breach hits cap (never loops infinitely!)
    r_cap = sentinel.evaluate_signals(log_store_healthy=False, confidentiality_violations=3)
    assert r_cap["auto_declared_incident_id"] is None
    assert any("BUDGET_EXHAUSTED" in w for w in r_cap["advisory_warnings"])

    # Vault KEK portability & fingerprint checks
    kek = bytes.fromhex("11" * 32)
    fp = compute_vault_kek_fingerprint(kek)
    assert len(fp) == 16 and all(c in "0123456789abcdef" for c in fp)
    assert assess_vault_kek_portability(durable_state_mounted=True, kek_custody_mode="LOCAL_KEYFILE_DEV_ONLY")["portable_for_dr"] is False
    assert assess_vault_kek_portability(durable_state_mounted=True, kek_custody_mode="EXTERNAL_ENV_KEK_ZERO_DISK_KEY")["portable_for_dr"] is True

    # Backup archive preserves quarantine registry and blocks require_portable_kek=True on local dev KEK!
    dr_state = tmp_path / "dr_state"
    bundles_dr = dr_state / "bundles"
    vault_dir = dr_state / "vault"
    bundles_dr.mkdir(parents=True)
    vault_dir.mkdir(parents=True)
    comp_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-dr-log", log_signer, store=JsonlFileLogStore(dr_state / "scitt_log.jsonl"))
    tlog.append_digest_leaf({"kind": "dr_test", "digest": "a" * 64})
    sealed_salt = seal_vault_salts_envelope(
        bundle_id="b-dr-01",
        field_merkle_root="d" * 64,
        plaintext_salts_bytes=b'{"bundle_id":"b-dr-01","field_merkle_root":"' + b"d" * 64 + b'","salts":{}}',
        kek=kek,
    )
    (vault_dir / "b-dr-01.salts.json").write_bytes(sealed_salt)
    # Plant co-located .enclave_vault_kek to simulate LOCAL_KEYFILE_DEV_ONLY
    (vault_dir / ".enclave_vault_kek").write_text(kek.hex() + "\n", encoding="ascii")
    qreg = IncidentQuarantineRegistry(state_dir=bundles_dr)
    qreg.quarantine(
        incident_id="inc-dr-01",
        scope_kind="BUNDLE",
        target_value="b-dr-01",
        quarantined_by="mlro",
        reason="DR quarantine test",
    )

    with pytest.raises(EnclaveBackupError, match="BACKUP_NON_PORTABLE_VAULT_KEK"):
        create_enclave_backup_archive(
            dr_state,
            tmp_path / "fail_kek.zip",
            signer=comp_signer,
            log_signer=log_signer,
            log_id="argus-dr-log",
            require_portable_kek=True,
        )

    ok_bak = create_enclave_backup_archive(
        dr_state,
        tmp_path / "ok_kek.zip",
        signer=comp_signer,
        log_signer=log_signer,
        log_id="argus-dr-log",
        vault_kek=kek,
        require_portable_kek=True,
    )
    assert ok_bak.active_quarantine_count == 1
    assert ok_bak.vault_kek_portable_for_dr is True
    assert ok_bak.vault_kek_fingerprint == fp

    restored_dir = tmp_path / "dr_restored"
    res = restore_and_verify_enclave_backup(
        tmp_path / "ok_kek.zip",
        restored_dir,
        public_key_pem=comp_signer.public_key_pem(),
        log_public_key_pem=log_signer.public_key_pem(),
        vault_kek=kek,
    )
    assert res.restored is True
    assert res.active_quarantine_count == 1
    restored_qreg = IncidentQuarantineRegistry(state_dir=restored_dir / "bundles")
    assert restored_qreg.find_active_match(bundle_id="b-dr-01") is not None


# ── Full Sidecar HTTP + Ops Control + SG-11/SG-12 Surveillance End-to-End ──


def test_sidecar_incident_routes_quarantine_423_ops_control_cli_and_9_of_9_safeguards(
    tmp_path: Path,
) -> None:
    """Drive every `/v1/incidents/*` HTTP route, quarantine HTTP 423, ops_control incident CLIs, and 9/9 probes."""
    state_dir = tmp_path / "sidecar_enclave"
    comp_signer = Ed25519Signer.generate()
    mlro_signer = Ed25519Signer.generate()
    app = create_sidecar_app(
        compiler_signer=comp_signer,
        bundle_store_dir=state_dir,
        proposer_token="tok-p-e2e",
        mlro_token="tok-m-e2e",
        vault_admin_token="tok-v-e2e",
    )
    client = TestClient(app)
    h_p = {"Authorization": "Bearer tok-p-e2e"}
    h_m = {"Authorization": "Bearer tok-m-e2e"}

    # 1. Live surveillance runs all 9 IEEE 603 interlocks (SG-01..SG-12)
    surv = run_safeguard_surveillance_self_test()
    assert surv.all_healthy is True
    assert surv.total_count == 9
    assert surv.passed_count == 9
    assert any(c.safeguard_id == "SG_INCIDENT_MAYDAY_AND_TAINTED_QUARANTINE" for c in surv.checks)
    assert any(c.safeguard_id == "SG_INCIDENT_CANDOR_5318_AND_COLD_EMBER_GATE" for c in surv.checks)

    # Compile a real bundle into the sidecar enclave
    led, prop = _make_case(case_id="CASE-HTTP-01", subject_id="E-HTTP-SUBJ", subject_name="Elena Brooks")
    r_comp = client.post(
        "/v1/compile",
        headers=h_p,
        json={"ledger": led.to_dict(), "proposal": prop.model_dump(mode="json")},
    )
    assert r_comp.status_code == 200, r_comp.text
    bundle_id = r_comp.json()["bundle_id"]

    # 2. Declare incident via HTTP (Lane-0, latches halt & freezes /v1/compile)
    r_dec = client.post(
        "/v1/incidents/declare",
        headers=h_p,
        json={
            "severity": "SEV-1",
            "symptom_summary": "HTTP crucible test: suspected false accusation on bundle",
            "harmed_population": "Customer E-HTTP-SUBJ",
            "declared_by": "analyst-http",
            "stop_mutations": True,
        },
    )
    assert r_dec.status_code == 200
    inc_id = r_dec.json()["incident_id"]
    halt_id = r_dec.json()["linked_halt_id"]

    # Check GET /v1/incidents & GET /v1/incidents/sentinel & GET /v1/incidents/{id}
    assert client.get("/v1/incidents", headers=h_m).json()["active_count"] == 1
    assert client.get(f"/v1/incidents/{inc_id}", headers=h_m).json()["incident_id"] == inc_id
    assert client.get("/v1/incidents/sentinel", headers=h_m).status_code == 200

    # 3. Handover, 2 hypotheses, action lifecycle, and PAR quarantine over HTTP
    r_ho = client.post(
        f"/v1/incidents/{inc_id}/handover",
        headers=h_p,
        json={
            "role": "incident_commander",
            "outgoing_holder": "analyst-http",
            "incoming_holder": "mlro-http",
            "confirm_incident_id": inc_id,
            "confirm_active_harm_status": "CONTAINED_INVESTIGATING",
            "briefing_summary": "Verified halt active; transferring Incident Commander role to MLRO.",
        },
    )
    assert r_ho.status_code == 200
    for idx, stmt in enumerate(
        (
            "Hypothesis 1: Rule threshold regression flagged benign wire.",
            "Hypothesis 2: Upstream ledger timestamp shift duplicated transaction.",
        ),
        1,
    ):
        r_h = client.post(
            f"/v1/incidents/{inc_id}/hypotheses",
            headers=h_m,
            json={
                "proposed_by": "mlro-http",
                "statement": stmt,
                "falsifying_test": f"Verify cryptographic digest check #{idx} against baseline.",
            },
        )
        assert r_h.status_code == 200
    assert (
        client.post(
            f"/v1/incidents/{inc_id}/hypotheses/H1",
            headers=h_m,
            json={
                "status": "CONFIRMED",
                "updated_by": "mlro-http",
                "evidence_summary": "Verified threshold mismatch in policy pack.",
            },
        ).status_code
        == 200
    )
    r_act = client.post(
        f"/v1/incidents/{inc_id}/actions",
        headers=h_m,
        json={
            "actor_id": "mlro-http",
            "action_kind": "REPAIR_MUTATION",
            "description": "Quarantine tainted bundle and restore baseline threshold",
            "evidence_basis": "Confirmed H-1 via policy digest diff",
            "worse_than_doing_nothing_check": "Quarantine stops filing harm immediately and is reversible.",
            "rollback_plan": "Restore previous revision traffic if probes fail.",
        },
    )
    assert r_act.status_code == 200
    act_id = r_act.json()["action_id"]
    assert (
        client.post(
            f"/v1/incidents/{inc_id}/actions/{act_id}/complete",
            headers=h_m,
            json={
                "actor_id": "mlro-http",
                "observed_outcome": "Baseline threshold restored and verified cleanly.",
                "succeeded": True,
            },
        ).status_code
        == 200
    )

    # PAR quarantine over HTTP
    r_par = client.post(
        f"/v1/incidents/{inc_id}/par-quarantine",
        headers=h_m,
        json={
            "explicit_bundle_ids": [bundle_id],
            "quarantined_by": "mlro-http",
            "reason": "Quarantining tainted bundle via HTTP PAR sweep",
        },
    )
    assert r_par.status_code == 200
    assert len(r_par.json()["par"]["affected_records"]) == 1

    # Resume Emergency Halt so we can prove HTTP 423 quarantine lock on /v1/approve and /v1/disclose!
    assert (
        client.post(
            "/v1/admin/emergency-resume",
            headers=h_m,
            json={
                "operator_id": "mlro-http",
                "confirm_halt_id": halt_id,
                "reason": "Verified containment and quarantined tainted bundle before resuming.",
            },
        ).status_code
        == 200
    )
    r_app_423 = client.post(
        "/v1/approve",
        headers=h_m,
        json={"bundle_id": bundle_id, "reviewer_id": "mlro-http", "decision": "APPROVED"},
    )
    assert r_app_423.status_code == 423
    r_disc_423 = client.post(
        "/v1/disclose",
        headers=h_p,
        json={"bundle_id": bundle_id, "reveal_fields": ["disposition"]},
    )
    assert r_disc_423.status_code == 423

    # 4. Communications: tipping-off rejected (403), plain-truth accepted (200)
    r_tip = client.post(
        f"/v1/incidents/{inc_id}/communications",
        headers=h_m,
        json={
            "audience": "AFFECTED_CUSTOMER_NOTICE",
            "issued_by": "mlro-http",
            "known_facts": "We accidentally created a FinCEN SAR filing draft on your account.",
            "unknown_facts": "We are reviewing secondary billing adjustments.",
            "remediation_taken": "Your account access has been fully restored.",
            "next_update_at_utc": "2026-12-21T20:00:00Z",
            "contact_channel": "support@bank.example",
        },
    )
    assert r_tip.status_code == 403
    assert (
        client.post(
            f"/v1/incidents/{inc_id}/communications",
            headers=h_m,
            json={
                "audience": "AFFECTED_CUSTOMER_NOTICE",
                "issued_by": "mlro-http",
                "known_facts": "A technical error placed a temporary restriction on your account today.",
                "unknown_facts": "We are auditing whether any transfer fees need automatic credit.",
                "remediation_taken": "We lifted the restriction and restored full account access.",
                "next_update_at_utc": "2026-12-21T20:00:00Z",
                "contact_channel": "support@bank.example",
            },
        ).status_code
        == 200
    )

    # 5. Remediate person, record restart proof, and complete 5-Gate Cold-Ember closeout over HTTP
    assert (
        client.post(
            f"/v1/incidents/{inc_id}/remediate",
            headers=h_m,
            json={
                "bundle_id": bundle_id,
                "disposition": "RESTRICTION_LIFTED_AND_NOTIFIED",
                "remediated_by": "mlro-http",
                "rationale": "Draft withdrawn before any filing and customer access verified normal.",
                "restriction_lifted_verified": True,
            },
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/v1/incidents/{inc_id}/restart-proof",
            headers=h_m,
            json={
                "verified_by": "mlro-http",
                "retrigger_scenario": "Replayed triggering ledger post-restart",
                "retrigger_passed": True,
                "post_restart_health_digest": "e" * 64,
                "detail": "Service restarted cleanly and same trigger stayed healthy.",
            },
        ).status_code
        == 200
    )
    r_close = client.post(
        f"/v1/incidents/{inc_id}/closeout",
        headers=h_m,
        json={
            "closed_by": "mlro-http",
            "queue_backlog_accounted": True,
            "preventive_check_ref": "M365..M370",
            "next_drill_due_utc": "2027-03-21T00:00:00Z",
            "closeout_summary": "All five Cold-Ember gates verified and signed.",
        },
    )
    assert r_close.status_code == 200, r_close.text
    assert r_close.json()["status"] == "CLOSED_COLD_EMBER"

    # 6. Exercise ops_control.py incident CLI subcommands & lazy top-level exports
    assert ops_control_main(["incident-status", "--state-dir", str(state_dir)]) == 0
    assert (
        ops_control_main(
            [
                "incident-declare",
                "--state-dir",
                str(state_dir),
                "--actor",
                "ops-cli",
                "--severity",
                "SEV-3",
                "--symptom",
                "CLI drill declaration test",
                "--harmed",
                "Drill test cohort",
                "--no-halt",
            ]
        )
        == 0
    )
    assert argus_verify.IncidentCommanderController is IncidentCommanderController
    assert argus_verify.IncidentQuarantineRegistry is IncidentQuarantineRegistry
    assert mlro_signer.key_id != comp_signer.key_id


def test_incident_response_validation_and_error_edge_branches(tmp_path: Path) -> None:
    """Cover fail-closed validation, tamper, and edge branches in incident_response.py & emergency_halt.py."""
    enclave = tmp_path / "edge_enclave"
    ctrl = IncidentCommanderController(state_dir=enclave)
    signer = Ed25519Signer.generate()

    with pytest.raises(IncidentError, match="Invalid incident_id"):
        ctrl.get_incident("../escape")
    with pytest.raises(KeyError, match="not found"):
        ctrl.get_incident("inc-missing-999")
    with pytest.raises(IncidentError, match="symptom_summary"):
        ctrl.declare_incident(
            declared_by="op",
            declared_role="proposer",
            severity="SEV-1",
            symptom_summary="short",
            harmed_population="Customers",
        )

    rec = ctrl.declare_incident(
        declared_by="op-1",
        declared_role="proposer",
        severity="SEV-2",
        symptom_summary="Edge validation test incident with sufficient detail",
        harmed_population="Test cohort",
        stop_mutations=False,
        signer=signer,
    )
    inc_id = rec["incident_id"]

    # Action completion validation & missing hypothesis error
    with pytest.raises(KeyError, match="Hypothesis"):
        ctrl.update_hypothesis(
            incident_id=inc_id,
            hypothesis_id="H999",
            status="FALSIFIED",
            updated_by="op-1",
            evidence_summary="Hypothesis does not exist in incident record.",
        )
    with pytest.raises(KeyError, match="Action"):
        ctrl.complete_action(
            incident_id=inc_id,
            action_id="ACT-999",
            actor_id="op-1",
            observed_outcome="Action does not exist in incident record.",
        )

    # Non-fix diagnostic action works with 0 hypotheses, and failed completion records FAILED
    _r, act_diag = ctrl.propose_action(
        incident_id=inc_id,
        actor_id="op-1",
        action_kind="DIAGNOSTIC_READ",
        description="Read-only inspection of SCITT log head and quarantine state",
        evidence_basis="Verify current state before proposing any change",
        worse_than_doing_nothing_check="Strictly read-only probe with zero mutation or harm risk.",
    )
    rec_after = ctrl.complete_action(
        incident_id=inc_id,
        action_id=act_diag,
        actor_id="op-1",
        observed_outcome="Diagnostic probe encountered transient timeout on standby.",
        succeeded=False,
    )
    assert rec_after["actions"][-1]["status"] == "ROLLED_BACK"

    # Item 1b remediation requires fincen_item_1b_xml_sha256
    with pytest.raises(IncidentError, match="fincen_item_1b_xml_sha256"):
        ctrl.record_person_remediation(
            incident_id=inc_id,
            bundle_id="b-1",
            disposition="CORRECTED_FINCEN_ITEM_1B",
            remediated_by="mlro-1",
            rationale="Attempted Item 1b record without SHA-256 hash of amended XML.",
        )

    # Tampered incident JSON on disk FAILS CLOSED on load!
    inc_file = enclave / "_incidents" / f"{inc_id}.json"
    tampered = json.loads(inc_file.read_text(encoding="utf-8"))
    tampered["symptom_summary"] = "attacker-tampered-symptom"
    inc_file.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(IncidentError, match="digest mismatch"):
        ctrl.get_incident(inc_id)


def test_blind_drill_regression_nested_bundles_par_readonly_freeze_and_full_ops_control_cli(
    tmp_path: Path,
) -> None:
    """Lock down every friction gap uncovered during the 3 a.m. blind-responder & compounding-fault drill."""
    enclave = tmp_path / "blind_reg_enclave"
    bundles_dir = enclave / "bundles"
    vault_dir = enclave / "vault"
    keys_dir = enclave / "keys"
    bundles_dir.mkdir(parents=True)
    vault_dir.mkdir(parents=True)
    keys_dir.mkdir(parents=True)

    comp = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-reg-log", log_signer, store=JsonlFileLogStore(enclave / "scitt_log.jsonl"))
    (keys_dir / "log_pub.pem").write_bytes(log_signer.public_key_pem())

    led, prop = _make_case(case_id="CASE-NESTED-01", subject_id="E-NESTED-1", subject_name="Nested Victim")
    b = compile_signed_bundle(
        prop,
        led,
        comp,
        institution=_institution_cfg(),
        transparency_log=tlog,
        compiled_at_utc="2026-12-21T03:15:00Z",
    )
    write_bundle_zip(b, bundles_dir / f"{b.bundle_id}.zip")

    # 1. Passing enclave root (NOT enclave/bundles) to compute_incident_blast_radius_par MUST find nested bundles/*.zip!
    par_from_root = compute_incident_blast_radius_par(
        incident_id="inc-nested-test",
        bundles_dir=enclave,
        harm_started_at_utc="2026-12-21T03:00:00Z",
        harm_stopped_at_utc="2026-12-21T03:30:00Z",
    )
    assert len(par_from_root.affected_records) == 1
    assert par_from_root.affected_records[0].bundle_id == b.bundle_id

    # 2. Full zero-Python ops_control.py CLI lifecycle including compounding torn SCITT tail recovery!
    assert (
        ops_control_main(
            [
                "incident-declare",
                "--state-dir",
                str(enclave),
                "--actor",
                "oncall-1",
                "--severity",
                "SEV-1",
                "--symptom",
                "Suspected erroneous freeze in 03:15 UTC batch",
                "--harmed",
                "E-NESTED-1",
                "--first-harm-utc",
                "2026-12-21T03:15:00Z",
            ]
        )
        == 0
    )
    ctrl = IncidentCommanderController(state_dir=enclave)
    inc = ctrl.list_incidents(active_only=True)[0]
    inc_id = str(inc["incident_id"])
    halt_id = str(inc["linked_halt_id"])
    assert inc["scitt_tree_size_at_declare"] == 1
    assert inc["first_harm_at_utc"] == "2026-12-21T03:15:00Z"

    # Read-only freeze check MUST NOT write .enclave_vault_kek!
    assert ops_control_main(["incident-check-freeze", "--state-dir", str(enclave)]) == 0
    assert not (vault_dir / ".enclave_vault_kek").exists()

    # PAR + quarantine via CLI auto-discovers enclave/bundles/*.zip
    assert (
        ops_control_main(
            [
                "incident-par",
                "--state-dir",
                str(enclave),
                "--incident-id",
                inc_id,
                "--start-utc",
                "2026-12-21T03:00:00Z",
                "--stop-utc",
                "2026-12-21T03:30:00Z",
                "--quarantine",
                "--actor",
                "oncall-1",
            ]
        )
        == 0
    )
    assert len(ctrl.quarantine_registry.active_entries(incident_id=inc_id)) == 1

    # Handover + 2 hypotheses + person remediation + 5318(g)(2)-safe notice via CLI
    assert (
        ops_control_main(
            [
                "incident-handover",
                "--state-dir",
                str(enclave),
                "--incident-id",
                inc_id,
                "--role",
                "mlro_authority",
                "--outgoing",
                "oncall-1",
                "--incoming",
                "mlro-1",
                "--confirm-incident-id",
                inc_id,
                "--confirm-status",
                "REMEDIATING_PAR",
                "--briefing",
                "Halt active and tainted bundle quarantined, transferring MLRO authority.",
            ]
        )
        == 0
    )
    for idx in (1, 2):
        assert (
            ops_control_main(
                [
                    "incident-hypothesis",
                    "--state-dir",
                    str(enclave),
                    "--incident-id",
                    inc_id,
                    "--actor",
                    "mlro-1",
                    "--statement",
                    f"Competing hypothesis #{idx} explaining erroneous subject attribution.",
                    "--falsifying-test",
                    f"Inspect cryptographic manifest and ledger digest check #{idx}.",
                ]
            )
            == 0
        )
    assert (
        ops_control_main(
            [
                "incident-remediate",
                "--state-dir",
                str(enclave),
                "--incident-id",
                inc_id,
                "--bundle-id",
                b.bundle_id,
                "--disposition",
                "RESTRICTION_LIFTED_AND_NOTIFIED",
                "--actor",
                "mlro-1",
                "--rationale",
                "Unfiled erroneous draft withdrawn and customer account restriction lifted.",
            ]
        )
        == 0
    )
    assert (
        ops_control_main(
            [
                "incident-notice",
                "--state-dir",
                str(enclave),
                "--incident-id",
                inc_id,
                "--audience",
                "AFFECTED_CUSTOMER_NOTICE",
                "--actor",
                "comms-1",
                "--known",
                "A technical processing error caused a temporary account restriction today.",
                "--unknown",
                "A final review of any fee adjustments remains underway.",
                "--remediation",
                "We lifted the restriction and restored full account access immediately.",
                "--next-update-utc",
                "2026-12-22T00:00:00Z",
                "--contact",
                "support@institution.example",
            ]
        )
        == 0
    )

    # Inject compounding 2nd fault (torn SCITT JSONL tail) and prove single-command auto-STH recovery!
    with (enclave / "scitt_log.jsonl").open("ab") as fh:
        fh.write(b'{"seq":999,"torn":"crash')
    assert (
        ops_control_main(
            [
                "incident-recover-scitt",
                "--state-dir",
                str(enclave),
                "--log-pub",
                str(keys_dir / "log_pub.pem"),
            ]
        )
        == 0
    )
    assert JsonlFileLogStore(enclave / "scitt_log.jsonl").verify_disk_integrity() == (True, None)

    # Single-command resume + 5-Gate Cold-Ember closeout via CLI
    assert (
        ops_control_main(
            [
                "incident-resume-and-close",
                "--state-dir",
                str(enclave),
                "--incident-id",
                inc_id,
                "--actor",
                "mlro-1",
                "--confirm-halt-id",
                halt_id,
                "--resume-reason",
                "All affected customers restored, SCITT recovered, and safeguards verified green.",
                "--retrigger-scenario",
                "Fresh process reload verified SCITT recovery and 9/9 safeguards.",
                "--retrigger-detail",
                "Post-restart reload held quarantine/remediation state with zero recurrence.",
                "--preventive-check",
                "SG-01, SG-11, SG-12, M365-M370",
                "--next-drill-utc",
                "2027-03-21T00:00:00Z",
                "--closeout-summary",
                "All 5 Cold-Ember gates verified cleanly via ops_control CLI.",
            ]
        )
        == 0
    )
    assert ctrl.get_incident(inc_id)["status"] == "CLOSED_COLD_EMBER"
    assert ctrl.emergency_halt.is_halted is False
    assert ctrl.quarantine_registry.is_evidence_frozen()[0] is False

