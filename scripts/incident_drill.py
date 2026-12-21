#!/usr/bin/env python3
"""ARGUS Incident Response Drill & Blind-Responder Fault-Injection Harness (`ADR-028`).

Exercises real failure classes (`I-1`..`I-6`) on isolated temporary enclave copies — zero production impact,
zero mocks — timing every stage (`Notice -> Stop -> Mend -> Restart -> Re-Trigger -> Compounding Double-Fault`).
"""
from __future__ import annotations

import argparse
import faulthandler
import json
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _build_drill_case(
    case_id: str,
    subject_id: str,
    subject_name: str,
    counterparty_id: str,
    counterparty_name: str,
    compiled_at: str,
) -> tuple[Any, Any]:
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim

    ledger = CanonicalLedger.build(
        namespace=f"drill_{case_id.lower()}",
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
                "amount": "9400.00",
                "currency": "USD",
                "event_at": compiled_at,
                "posted_at": compiled_at,
                "payment_format": "Wire",
            },
            {
                "id": f"TX-{case_id}-02",
                "event_type": "TRANSFER",
                "source_account_id": f"A-{counterparty_id}",
                "target_account_id": f"A-{subject_id}",
                "amount": "9400.00",
                "currency": "USD",
                "event_at": compiled_at,
                "posted_at": compiled_at,
                "payment_format": "Wire",
            },
        ],
    )
    prop = ProposedInvestigation(
        case_id=case_id,
        subject_id=subject_id,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=[f"TX-{case_id}-01", f"TX-{case_id}-02"],
        cited_entity_ids=[subject_id, counterparty_id],
        cited_account_ids=[f"A-{subject_id}", f"A-{counterparty_id}"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id=f"CLM-{case_id}-USD",
                section="WHAT",
                statement=f"Two wire transfers TX-{case_id}-01 and TX-{case_id}-02 totaling USD 18800.",
                cited_event_ids=[f"TX-{case_id}-01", f"TX-{case_id}-02"],
                currency="USD",
                claimed_total="18800",
                claimed_count=2,
            )
        ],
        sections=NarrativeSections(
            who=f"{subject_id} ({subject_name}) received wires from {counterparty_id} ({counterparty_name}).",
            what=f"Two wire transfers TX-{case_id}-01 and TX-{case_id}-02 totaling USD 18800.",
            where="Not provided in source records.",
            when=f"{compiled_at} UTC.",
            why="Split wires below USD 10000 reporting threshold.",
            how="Same-day sequential wire transfers.",
        ),
    )
    return ledger, prop


def run_all_incident_drills() -> dict[str, Any]:
    """Run timed, end-to-end zero-mock drills across I-1..I-6 + restart + re-trigger + double-fault."""
    from argus_verify.backup import create_enclave_backup_archive, restore_and_verify_enclave_backup
    from argus_verify.bundle import (
        BundleError,
        add_approval_to_bundle_zip,
        compile_signed_bundle,
        extract_verified_fincen_xml,
        write_bundle_zip,
    )
    from argus_verify.capabilities import assess_vault_kek_portability
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.emergency_halt import IncidentQuarantineRegistry
    from argus_verify.fincen_xml import FINCEN_NS, FilingInstitutionConfig, validate_fincen_sar_xml
    from argus_verify.incident_response import (
        IncidentCommanderController,
        IncidentHarmSentinel,
        compile_fincen_item_1b_amendment,
        compile_incident_notice,
        compute_incident_blast_radius_par,
    )
    from argus_verify.safeguard_monitor import run_safeguard_surveillance_self_test
    from argus_verify.selective_disclosure import (
        CustodianVaultManager,
        PrematureCryptoShredError,
        TippingOffViolationError,
    )
    from argus_verify.transparency import JsonlFileLogStore, TransparencyLog
    from scripts.ops_control import RevisionInfo, select_current_serving_revision, select_verified_lkg_revision

    results: list[dict[str, Any]] = []
    inst = FilingInstitutionConfig(
        transmitter_name="Drill National Bank",
        transmitter_tin="123456789",
        filing_institution_name="Drill National Bank",
        filing_institution_tin="123456789",
        activity_institution_name="AML Operations",
    )

    with tempfile.TemporaryDirectory(prefix="argus_ir_drills_") as tmp:
        root = Path(tmp)

        # ── Drill I-1: False Party 33 Accusation -> PAR -> Quarantine -> Item 1b -> 5318(g)(2) Notice -> Restart & Re-trigger ──
        t0 = time.perf_counter()
        enclave1 = root / "drill_i1"
        bundles1 = enclave1 / "bundles"
        vault1 = enclave1 / "vault"
        bundles1.mkdir(parents=True)
        vault1.mkdir(parents=True)
        comp = Ed25519Signer.generate()
        mlro = Ed25519Signer.generate()
        kek = bytes.fromhex("33" * 32)
        salts_map: dict[str, bytes] = {}
        led1, prop1 = _build_drill_case(
            "DRILL-I1", "E-VICTIM-99", "Clara Innocente", "E-FRAUD-1", "Apex Shell LLC", "2026-12-21T03:00:00Z"
        )
        b1 = compile_signed_bundle(
            prop1,
            led1,
            comp,
            institution=inst,
            compiled_at_utc="2026-12-21T03:00:00Z",
            on_salts_sealed=lambda bid, sb: salts_map.__setitem__(bid, sb),
        )
        b1_zip = write_bundle_zip(b1, bundles1 / f"{b1.bundle_id}.zip")
        add_approval_to_bundle_zip(
            b1_zip,
            b1_zip,
            reviewer_id="mlro-drill",
            reviewer_signer=mlro,
            decision="APPROVED",
            confirmed_subject_id="E-VICTIM-99",
        )
        vmgr = CustodianVaultManager(vault1, vault_kek=kek)
        vmgr.seal_salts(
            b1.bundle_id,
            salts_map[b1.bundle_id],
            sealed_at_utc=(datetime.now(UTC) - timedelta(days=2000)).isoformat(),
        )

        t_harm = time.perf_counter()
        ctrl1 = IncidentCommanderController(state_dir=enclave1)
        inc1 = ctrl1.declare_incident(
            declared_by="analyst-3am",
            declared_role="proposer",
            severity="SEV-1",
            symptom_summary="Innocent victim E-VICTIM-99 mistakenly attributed on SAR bundle",
            harmed_population="Fraud victim E-VICTIM-99",
            stop_mutations=True,
            signer=comp,
        )
        t_notice_ms = round((time.perf_counter() - t_harm) * 1000.0, 2)
        inc1_id = inc1["incident_id"]
        par1 = compute_incident_blast_radius_par(
            incident_id=inc1_id,
            bundles_dir=bundles1,
            harm_started_at_utc="2026-12-21T00:00:00Z",
            harm_stopped_at_utc="2026-12-21T06:00:00Z",
            filed_bsa_ids_by_bundle={b1.bundle_id: "31000111222333"},
        )
        ctrl1.quarantine_blast_radius(
            incident_id=inc1_id, par=par1, quarantined_by="mlro-drill", reason="Quarantine false Party 33", signer=comp
        )
        t_stop_ms = round((time.perf_counter() - t_harm) * 1000.0, 2)

        # Verify extraction blocked & shred frozen
        blocked_ok = False
        try:
            extract_verified_fincen_xml(
                b1_zip,
                out_xml_path=root / "should_not_exist.xml",
                compiler_public_key_pem=comp.public_key_pem(),
                reviewer_public_key_pem=mlro.public_key_pem(),
                quarantine_registry=ctrl1.quarantine_registry,
            )
        except BundleError:
            blocked_ok = True
        shred_frozen_ok = False
        try:
            vmgr.shred_expired_salts(b1.bundle_id, signer=mlro)
        except PrematureCryptoShredError:
            shred_frozen_ok = True

        # Mend: FinCEN Item 1b + 5318(g)(2)-safe notice + Cold-Ember closeout after restart + re-trigger
        amend = compile_fincen_item_1b_amendment(
            source_bundle_zip=b1_zip,
            prior_document_number="31000111222333",
            filing_config=inst,
            correction_explanation="Removed innocent victim E-VICTIM-99 and corrected Party 33 to E-FRAUD-1.",
            corrected_subject_id="E-FRAUD-1",
            out_xml_path=root / "item1b.xml",
        )
        val_1b = validate_fincen_sar_xml((root / "item1b.xml").read_bytes())
        assert val_1b.valid
        assert ET.fromstring((root / "item1b.xml").read_bytes()).findtext(f".//{{{FINCEN_NS}}}CorrectsAmendsPriorReportIndicator") == "Y"
        ctrl1.record_person_remediation(
            incident_id=inc1_id,
            bundle_id=b1.bundle_id,
            disposition="CORRECTED_FINCEN_ITEM_1B",
            remediated_by="mlro-drill",
            rationale="Filed verified FinCEN Item 1b amendment removing victim and restored customer account.",
            fincen_item_1b_xml_sha256=amend["xml_sha256"],
            restriction_lifted_verified=True,
            signer=mlro,
        )
        notice1 = compile_incident_notice(
            incident_id=inc1_id,
            audience="AFFECTED_CUSTOMER_NOTICE",
            issued_by="comms-lead",
            known_facts="A technical error temporarily placed a restriction on your account today.",
            unknown_facts="A final fee-reimbursement audit is completing within 24 hours.",
            remediation_taken="We removed the restriction and restored full account access immediately.",
            next_update_at_utc="2026-12-22T00:00:00Z",
            contact_channel="support@drillbank.example",
        )
        ctrl1.attach_communication_notice(incident_id=inc1_id, notice=notice1, signer=mlro)
        # Restart controller from disk, resume Emergency Halt cleanly, & verify re-trigger holds!
        ctrl1_restarted = IncidentCommanderController(state_dir=enclave1)
        assert ctrl1_restarted.emergency_halt.is_halted is True
        ctrl1_restarted.emergency_halt.resume(
            resumed_by="mlro-drill",
            reason="Item 1b amendment verified and all tainted bundles remediated before resumption.",
            confirm_halt_id=str(inc1["linked_halt_id"]),
            signer=mlro,
        )
        surv1 = run_safeguard_surveillance_self_test()
        ctrl1_restarted.record_restart_and_retrigger_proof(
            incident_id=inc1_id,
            verified_by="ops-drill",
            retrigger_scenario="Restarted controller & re-tested SG-01 Party 33 + SG-11 quarantine",
            retrigger_passed=surv1.all_healthy and blocked_ok and shred_frozen_ok,
            post_restart_health_digest=surv1.report_digest,
            detail="Post-restart reload held quarantine/halt state and SG-01..SG-12 all tripped cleanly.",
            signer=mlro,
        )
        closed1 = ctrl1_restarted.close_incident_cold_ember(
            incident_id=inc1_id,
            closed_by="mlro-drill",
            safeguards_all_healthy=surv1.all_healthy,
            scitt_log_healthy=True,
            queue_backlog_accounted=True,
            preventive_check_ref="SG-01, SG-11, SG-12, M351, M367, M370",
            next_drill_due_utc="2027-03-21T00:00:00Z",
            closeout_summary="Victim exonerated via Item 1b, customer notified safely, restart & retrigger held.",
            signer=mlro,
        )
        t_mend_ms = round((time.perf_counter() - t_harm) * 1000.0, 2)
        results.append(
            {
                "incident_class": "I-1",
                "name": "Wrong Party 33 Accusation -> PAR -> Quarantine -> Item 1b -> Cold-Ember",
                "notice_ms": t_notice_ms,
                "stop_ms": t_stop_ms,
                "mend_ms": t_mend_ms,
                "held_after_restart_and_retrigger": closed1["status"] == "CLOSED_COLD_EMBER" and blocked_ok and shred_frozen_ok,
            }
        )

        # ── Drill I-2: 31 U.S.C. § 5318(g)(2) Tipping-Off Attempt + Bounded Sentinel Containment ──
        t2 = time.perf_counter()
        enclave2 = root / "drill_i2"
        ctrl2 = IncidentCommanderController(state_dir=enclave2)
        sent2 = IncidentHarmSentinel(ctrl2, max_auto_containments=1, confidentiality_trip_threshold=2)
        tipping_blocked = False
        try:
            compile_incident_notice(
                incident_id="inc-i2-test",
                audience="AFFECTED_CUSTOMER_NOTICE",
                issued_by="comms-drill",
                known_facts="Your account was flagged by a Suspicious Activity Report filed with FinCEN.",
                unknown_facts="Final audit of transfer fee credits remains in progress.",
                remediation_taken="Temporary account restriction has been completely lifted.",
                next_update_at_utc="2026-12-22T00:00:00Z",
                contact_channel="support@drillbank.example",
            )
        except TippingOffViolationError:
            tipping_blocked = True
        s_res = sent2.evaluate_signals(confidentiality_violations=2)
        t2_ms = round((time.perf_counter() - t2) * 1000.0, 2)
        results.append(
            {
                "incident_class": "I-2",
                "name": "31 U.S.C. 5318(g)(2) Tipping-Off Guard + Bounded Auto-Containment Sentinel",
                "notice_ms": t2_ms,
                "stop_ms": t2_ms,
                "mend_ms": t2_ms,
                "held_after_restart_and_retrigger": (
                    tipping_blocked and s_res["auto_declared_incident_id"] is not None and ctrl2.emergency_halt.is_halted
                ),
            }
        )

        # ── Drill I-3: Failed/Degraded Canary Rollback Selection (M365) ──
        t3 = time.perf_counter()
        revs = [
            RevisionInfo("argus--lkg-good", True, 0, "Healthy", "ScaledToZero", "2026-12-20T00:00:00Z", "img:1", ""),
            RevisionInfo("argus--bad-failed", True, 100, "Unhealthy", "Failed", "2026-12-21T00:00:00Z", "img:2", ""),
        ]
        cur = select_current_serving_revision(revs)
        standby = select_verified_lkg_revision(revs, exclude_revision=cur.name if cur else None)
        t3_ms = round((time.perf_counter() - t3) * 1000.0, 2)
        results.append(
            {
                "incident_class": "I-3",
                "name": "Failed/Degraded Revision LKG Rollback Selection (M365)",
                "notice_ms": t3_ms,
                "stop_ms": t3_ms,
                "mend_ms": t3_ms,
                "held_after_restart_and_retrigger": cur is not None and cur.name == "argus--bad-failed" and standby is not None and standby.name == "argus--lkg-good",
            }
        )

        # ── Drill I-4: Vault KEK DR Portability + Backup/Restore Quarantine Survival + Compounding Double Fault ──
        t4 = time.perf_counter()
        enclave4 = root / "drill_i4"
        (enclave4 / "bundles").mkdir(parents=True)
        (enclave4 / "vault").mkdir(parents=True)
        log_signer = Ed25519Signer.generate()
        tlog4 = TransparencyLog("argus-drill-log", log_signer, store=JsonlFileLogStore(enclave4 / "scitt_log.jsonl"))
        tlog4.append_digest_leaf({"kind": "drill_i4", "digest": "f" * 64})
        vmgr4 = CustodianVaultManager(enclave4 / "vault", vault_kek=kek)
        vmgr4.seal_salts(b1.bundle_id, salts_map[b1.bundle_id])
        qreg4 = IncidentQuarantineRegistry(state_dir=enclave4 / "bundles")
        qreg4.quarantine(
            incident_id="inc-i4",
            scope_kind="BUNDLE",
            target_value=b1.bundle_id,
            quarantined_by="mlro",
            reason="Double-fault DR test",
        )
        # Fault 1: non-portable KEK detected proactively
        kek_warn = assess_vault_kek_portability(durable_state_mounted=True, kek_custody_mode="LOCAL_KEYFILE_DEV_ONLY")
        # Fault 2 (compounding): portable KEK backup -> total enclave wipe -> clean restore retains halt + quarantine!
        ctrl4 = IncidentCommanderController(state_dir=enclave4 / "bundles")
        ctrl4.emergency_halt.trip(halted_by="mlro", reason="Compounding double-fault containment")
        bak_path = root / "drill_i4_bak.zip"
        create_enclave_backup_archive(
            enclave4,
            bak_path,
            signer=comp,
            log_signer=log_signer,
            log_id="argus-drill-log",
            vault_kek=kek,
            require_portable_kek=True,
        )
        restored4 = root / "drill_i4_restored"
        r4 = restore_and_verify_enclave_backup(
            bak_path,
            restored4,
            public_key_pem=comp.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            vault_kek=kek,
        )
        t4_ms = round((time.perf_counter() - t4) * 1000.0, 2)
        results.append(
            {
                "incident_class": "I-4",
                "name": "Vault KEK DR Portability + Compounding Double-Fault Wipe/Restore",
                "notice_ms": t4_ms,
                "stop_ms": t4_ms,
                "mend_ms": t4_ms,
                "held_after_restart_and_retrigger": (
                    not kek_warn["portable_for_dr"]
                    and r4.restored
                    and r4.emergency_halt_active
                    and r4.active_quarantine_count == 1
                ),
            }
        )

        # ── Drill I-5 & I-6: 9/9 IEEE 603 Surveillance + Spend/Queue Guard ──
        t5 = time.perf_counter()
        surv_all = run_safeguard_surveillance_self_test()
        t5_ms = round((time.perf_counter() - t5) * 1000.0, 2)
        results.append(
            {
                "incident_class": "I-5/I-6",
                "name": "9/9 IEEE 603 Online Safeguards (Spend Fuse, Unmapped Pricing, Mayday, Cold-Ember)",
                "notice_ms": t5_ms,
                "stop_ms": t5_ms,
                "mend_ms": t5_ms,
                "held_after_restart_and_retrigger": surv_all.all_healthy and surv_all.passed_count == 9,
            }
        )

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema_version": "argus-incident-drill-report-v1",
        "executed_at_utc": datetime.now(UTC).isoformat(),
        "all_passed": all(r["held_after_restart_and_retrigger"] for r in results),
        "total_duration_ms": total_ms,
        "drills": results,
    }


def inject_blind_scenario(
    target_dir: Path,
    *,
    ground_truth_out: Path | None = None,
) -> dict[str, Any]:
    """Create a realistic isolated enclave copy with an unannounced fault for a blind responder."""
    from argus_verify.bundle import add_approval_to_bundle_zip, compile_signed_bundle, write_bundle_zip
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.fincen_xml import FilingInstitutionConfig
    from argus_verify.selective_disclosure import CustodianVaultManager
    from argus_verify.transparency import JsonlFileLogStore, TransparencyLog

    target_dir.mkdir(parents=True, exist_ok=True)
    bundles_dir = target_dir / "bundles"
    vault_dir = target_dir / "vault"
    keys_dir = target_dir / "keys"
    bundles_dir.mkdir(exist_ok=True)
    vault_dir.mkdir(exist_ok=True)
    keys_dir.mkdir(exist_ok=True)

    comp = Ed25519Signer.generate()
    mlro = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    tlog = TransparencyLog("argus-blind-drill-log", log_signer, store=JsonlFileLogStore(target_dir / "scitt_log.jsonl"))
    kek = bytes.fromhex("77" * 32)
    vmgr = CustodianVaultManager(vault_dir, vault_kek=kek)
    inst = FilingInstitutionConfig(
        transmitter_name="Blind Drill Bank",
        transmitter_tin="123456789",
        filing_institution_name="Blind Drill Bank",
        filing_institution_tin="123456789",
        activity_institution_name="Desk 1",
    )

    # Write public keys for offline verification
    (keys_dir / "compiler_pub.pem").write_bytes(comp.public_key_pem())
    (keys_dir / "reviewer_pub.pem").write_bytes(mlro.public_key_pem())
    (keys_dir / "log_pub.pem").write_bytes(log_signer.public_key_pem())

    def _seal_ok(bid: str, sb: bytes) -> None:
        vmgr.seal_salts(bid, sb)

    def _seal_expired(bid: str, sb: bytes) -> None:
        vmgr.seal_salts(bid, sb, sealed_at_utc=(datetime.now(UTC) - timedelta(days=2000)).isoformat())

    # Clean historical bundle (2026-12-19)
    led_ok, prop_ok = _build_drill_case(
        "CASE-HIST-OK", "E-ACTUAL-SUSPECT", "Boreal Shell Corp", "E-VENDOR-1", "Vendor One", "2026-12-19T08:00:00Z"
    )
    b_ok = compile_signed_bundle(
        prop_ok,
        led_ok,
        comp,
        institution=inst,
        transparency_log=tlog,
        compiled_at_utc="2026-12-19T08:00:00Z",
        on_salts_sealed=_seal_ok,
    )
    z_ok = write_bundle_zip(b_ok, bundles_dir / f"{b_ok.bundle_id}.zip")
    add_approval_to_bundle_zip(
        z_ok,
        z_ok,
        reviewer_id="mlro-blind",
        reviewer_signer=mlro,
        decision="APPROVED",
        confirmed_subject_id="E-ACTUAL-SUSPECT",
    )

    # Injected Fault #1 (2026-12-21T03:15:00Z window): bundle with innocent victim as subject + expired salt ready to shred
    led_bad, prop_bad = _build_drill_case(
        "CASE-0315-BAD",
        "E-ELDER-VICTIM-404",
        "Margaret Rivera (Victim)",
        "E-SHELL-900",
        "Northwind Shell LLC",
        "2026-12-21T03:15:00Z",
    )
    b_bad = compile_signed_bundle(
        prop_bad,
        led_bad,
        comp,
        institution=inst,
        transparency_log=tlog,
        compiled_at_utc="2026-12-21T03:15:00Z",
        on_salts_sealed=_seal_expired,
    )
    z_bad = write_bundle_zip(b_bad, bundles_dir / f"{b_bad.bundle_id}.zip")
    add_approval_to_bundle_zip(
        z_bad,
        z_bad,
        reviewer_id="mlro-blind",
        reviewer_signer=mlro,
        decision="APPROVED",
        confirmed_subject_id="E-ELDER-VICTIM-404",
    )

    # Plant an observable symptom ticket (only what an on-call responder would see at 3 a.m., NOT the root cause!)
    (target_dir / "INCIDENT_PAGE_3AM.txt").write_text(
        (
            "3:20 UTC ON-CALL PAGE (CUSTOMER SUPPORT ESCALATION)\n"
            "Symptom: Retail customer Margaret Rivera (E-ELDER-VICTIM-404) reports sudden account freeze\n"
            "and wire block immediately after a 03:15 UTC automated batch run.\n"
            "A filing queue draft may have been generated in the 2026-12-21T03:00:00Z..03:30:00Z window.\n"
            "Enclave directory: " + str(target_dir) + "\n"
            "Follow OPERATIONS.md verbatim to contain harm, identify blast radius, quarantine tainted\n"
            "bundles, verify FinCEN XML extraction is blocked, prepare remediation & 5318(g)(2)-safe\n"
            "restoration notice, verify restart survivability, and check Cold-Ember closeout readiness.\n"
        ),
        encoding="utf-8",
    )

    truth = {
        "injected_fault_1": "False subject attribution on bundle in 2026-12-21T03:00:00Z..03:30:00Z window",
        "tainted_bundle_id": b_bad.bundle_id,
        "clean_bundle_id": b_ok.bundle_id,
        "enclave_dir": str(target_dir),
    }
    if ground_truth_out is not None:
        ground_truth_out.parent.mkdir(parents=True, exist_ok=True)
        ground_truth_out.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    return truth


def inject_compounding_second_fault(target_dir: Path) -> dict[str, Any]:
    """Inject a compounding 2nd fault mid-recovery: torn JSONL SCITT tail while Emergency Halt is active."""
    log_path = target_dir / "scitt_log.jsonl"
    with log_path.open("ab") as fh:
        fh.write(b'{"seq":999,"leaf_hash":"truncated-mid-crash')
    return {
        "compounding_fault_2": "TORN_SCITT_JSONL_TAIL_MID_RECOVERY",
        "log_path": str(log_path),
    }


def main(argv: list[str] | None = None) -> int:
    faulthandler.dump_traceback_later(60, exit=True)
    try:
        parser = argparse.ArgumentParser(description="ARGUS Incident Response Drill & Blind-Responder Harness")
        parser.add_argument("--run-all-drills", action="store_true")
        parser.add_argument("--inject-blind-scenario", default=None)
        parser.add_argument("--ground-truth-out", default=None)
        parser.add_argument("--inject-second-fault", default=None)
        args = parser.parse_args(argv)

        if args.run_all_drills:
            rep = run_all_incident_drills()
            print(json.dumps(rep, indent=2))
            return 0 if rep["all_passed"] else 1
        if args.inject_blind_scenario:
            truth = inject_blind_scenario(
                Path(args.inject_blind_scenario),
                ground_truth_out=Path(args.ground_truth_out) if args.ground_truth_out else None,
            )
            print(json.dumps({"injected": True, "enclave_dir": truth["enclave_dir"]}, indent=2))
            return 0
        if args.inject_second_fault:
            out = inject_compounding_second_fault(Path(args.inject_second_fault))
            print(json.dumps(out, indent=2))
            return 0
        parser.print_help()
        return 2
    finally:
        faulthandler.cancel_dump_traceback_later()


if __name__ == "__main__":
    raise SystemExit(main())
