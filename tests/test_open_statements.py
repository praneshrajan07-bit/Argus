"""No verdict is green while a sentence in the draft is unproven, on any road from the draft to the filing."""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from argus_verify.bundle import (
    BundleError,
    VerificationFailedError,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    extract_verified_fincen_xml,
    resolve_typed_holes_and_reseal,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.claim_ir import compile_claim_ir_to_proposal
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.ir_types import AggregateMetricBinding, ClaimIR, StructuredExclusion, TypedHole
from argus_verify.ledger import CanonicalLedger
from argus_verify.open_statements import review_free_text
from argus_verify.proposer import (
    AnalystInterpretation,
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
)
from argus_verify.ui.view_model import derive_verdict_lattice
from argus_verify.verifier import VerificationPolicy, verify_investigation

ACCUSATION = "The customer is a convicted drug trafficker who launders cartel money through the bank."
EVIDENCE = "Conviction record 14-CR-201 is in the case file, page 12."


@pytest.fixture()
def ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="open_statements",
        entities=[{"id": "ENT-1", "entity_type": "BUSINESS", "name": "Apex Trading LLC", "country": "US"}, {"id": "ENT-2", "entity_type": "BUSINESS", "name": "Offshore Clearing Ltd", "country": "KY"}],
        accounts=[{"id": "ACCT-1", "account_type": "CHECKING", "currency": "USD"}, {"id": "ACCT-2", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[{"id": f"REL-{n}", "entity_id": f"ENT-{n}", "account_id": f"ACCT-{n}", "valid_from": "2020-01-01T00:00:00Z"} for n in (1, 2)],
        transactions=[
            {"id": f"TX-{n}", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2", "amount": "9500.00", "currency": "USD", "payment_format": "WIRE",
             "event_at": f"2026-06-15T{8 + n:02d}:00:00Z", "posted_at": f"2026-06-15T{8 + n:02d}:00:00Z"}
            for n in (1, 2, 3)
        ],
    )


def _written(why: str, **more: Any) -> ProposedInvestigation:
    """A draft in a person's own words."""
    return ProposedInvestigation(
        case_id="CASE-OPEN", subject_id="ENT-1", disposition="SAR_ESCALATION_DRAFT", classification="BSA_PRIVILEGED_SAR_DRAFT", typologies=["OTHER_SUSPICIOUS"], proposer_model="analyst",
        cited_event_ids=["TX-1", "TX-2", "TX-3"], cited_entity_ids=["ENT-1", "ENT-2"], cited_account_ids=["ACCT-1", "ACCT-2"],
        factual_claims=[SumByCurrencyClaim(claim_id="C-1", statement="Three wires totaling $28,500.", cited_event_ids=["TX-1", "TX-2", "TX-3"], currency="USD", claimed_total="28500", claimed_count=3)],
        sections=NarrativeSections(who="Apex Trading LLC (ENT-1) controlled ACCT-1.", what="Apex Trading LLC sent three wires totaling $28,500 to Offshore Clearing Ltd on June 15, 2026.",
                                   where="Source-recorded jurisdictions: KY, US.", when="2026-06-15.", why=why, how="Checked against the pinned ledger."), **more)


def _compiled(ledger: CanonicalLedger, note: str) -> ProposedInvestigation:
    """A draft compiled from typed bindings, with one free sentence on method."""
    ir = ClaimIR(case_id="CASE-OPEN", subject_id="ENT-1", methodology_note=note,
                 aggregates=(AggregateMetricBinding(binding_id="SUM", metric="SUM_BY_CURRENCY", event_ids=("TX-1", "TX-2", "TX-3"), currency="USD", section="WHAT"),))
    return compile_claim_ir_to_proposal(ir, ledger, disposition="SAR_ESCALATION_DRAFT", classification="BSA_PRIVILEGED_SAR_DRAFT", typologies=["OTHER_SUSPICIOUS"])[0]


def test_a_proven_draft_is_verified(ledger: CanonicalLedger) -> None:
    result = verify_investigation(_written("Each of the three wires was for $9,500."), ledger)
    assert (result.passed, result.outcome, result.open_statements) == (True, "VERIFIED", [])


@pytest.mark.parametrize("draft", ["written", "compiled", "interpretation", "exclusion"])
def test_an_accusation_is_open_wherever_it_stands(ledger: CanonicalLedger, draft: str) -> None:
    proposal = {
        "written": lambda: _written(ACCUSATION),
        "compiled": lambda: _compiled(ledger, ACCUSATION),
        "interpretation": lambda: _written("Checked against the pinned ledger.", interpretations=[AnalystInterpretation(interpretation_id="I-1", author_id="a", text=ACCUSATION)]),
        "exclusion": lambda: _written("Checked against the pinned ledger.").model_copy(update={"structured_exclusions": [
            StructuredExclusion(event_id="TX-3", reason_code="VERIFIED_PAYROLL_BATCH", rationale="Payroll for the drug trafficking crew")]}),
    }[draft]()
    opened = review_free_text(proposal, ledger).opened
    assert any("drug traffick" in s.text for s in opened)
    if draft != "exclusion":
        result = verify_investigation(proposal, ledger)
        assert result.outcome == "NEEDS_A_PERSON"
        assert result.to_dict()["outcome"] == "NEEDS_A_PERSON"


def test_text_the_records_contradict_fails(ledger: CanonicalLedger) -> None:
    result = verify_investigation(_written("Two wires were sent by Offshore Clearing Ltd to Apex Trading LLC."), ledger)
    assert result.outcome == "FAILED"
    assert "STATEMENT_CONTRADICTS_RECORDS" in {v.code for v in result.violations}


def test_text_that_nobody_read_is_not_verified(ledger: CanonicalLedger) -> None:
    result = verify_investigation(_written("Each of the three wires was for $9,500."), ledger, policy=VerificationPolicy(strict_narrative_audit=False))
    assert result.outcome == "NEEDS_A_PERSON"
    assert {s.reason for s in result.open_statements} == {"The text of this draft was not checked."}


def test_a_draft_cannot_answer_for_itself(ledger: CanonicalLedger) -> None:
    opened = review_free_text(_written(ACCUSATION), ledger).opened
    answered = [s.as_hole().resolve("chief@bank.example", EVIDENCE) for s in opened]
    draft = _written(ACCUSATION, typed_holes=answered)
    assert verify_investigation(draft, ledger).outcome == "NEEDS_A_PERSON"
    checked = VerificationPolicy(authenticated_mlro_reviewer_id="chief@bank.example")
    assert verify_investigation(draft, ledger, policy=checked).outcome == "VERIFIED"
    softened = [TypedHole(hole_id=h.hole_id, hole_kind="UNPROVEN_STATEMENT", section="WHY", summary="A harmless remark about the weather").resolve("chief@bank.example", EVIDENCE) for h in answered]
    assert verify_investigation(_written(ACCUSATION, typed_holes=softened), ledger, policy=checked).outcome == "NEEDS_A_PERSON"


@pytest.mark.parametrize("compiled", [False, True])
def test_from_the_seal_to_the_filing(ledger: CanonicalLedger, tmp_path: Path, compiled: bool) -> None:
    compiler, reviewer = Ed25519Signer.generate(), Ed25519Signer.generate()
    draft = _compiled(ledger, ACCUSATION) if compiled else _written(ACCUSATION)
    bundle = compile_signed_bundle(draft, ledger, compiler)
    holes = bundle.manifest["case"]["typed_holes"]
    assert [h["hole_kind"] for h in holes] == ["UNPROVEN_STATEMENT"]
    assert "drug trafficker" in holes[0]["summary"]
    assert bundle.fincen_xml_bytes is None  # nothing to file yet
    sealed = write_bundle_zip(bundle, tmp_path / "sealed.zip")
    report = verify_bundle_zip(sealed, compiler_public_key_pem=compiler.public_key_pem())
    assert report.verified is False
    assert derive_verdict_lattice(report, unresolved_typed_hole_count=1) == "MLRO_HOLE_OPEN"
    with pytest.raises(BundleError, match="unresolved MLRO TypedHole"):
        add_approval_to_bundle_zip(sealed, tmp_path / "approved.zip", "chief@bank.example", reviewer, compiler_public_key_pem=compiler.public_key_pem())
    with pytest.raises(BundleError):
        extract_verified_fincen_xml(sealed, compiler_public_key_pem=compiler.public_key_pem())
    answered = tmp_path / "answered.zip"
    resolve_typed_holes_and_reseal(sealed, answered, hole_resolutions={holes[0]["hole_id"]: EVIDENCE}, reviewer_id="chief@bank.example", reviewer_signer=reviewer, compiler_signer=compiler)
    final = verify_bundle_zip(answered, compiler_public_key_pem=compiler.public_key_pem(), reviewer_public_key_pem=reviewer.public_key_pem())
    assert final.verified is True, final.errors
    assert final.unproven_statement_count == 0
    assert derive_verdict_lattice(final, unresolved_typed_hole_count=0) == "VERIFIED_MLRO_APPROVED"
    without_key = verify_bundle_zip(answered, compiler_public_key_pem=compiler.public_key_pem())
    assert without_key.verified is False  # an answer counts only when the reviewer's signature was checked


def test_no_automatic_closing_with_an_open_sentence(ledger: CanonicalLedger) -> None:
    one = CanonicalLedger.build(namespace="one", entities=list(ledger.entities.values()), accounts=list(ledger.accounts.values()), relationships=list(ledger.relationships),
                                transactions=[{**ledger.transactions["TX-1"].model_dump(), "amount": "120.00"}])
    closing = _written("Routine business.").model_copy(update={"disposition": "AUTO_DISPOSITION_NO_SAR", "classification": "PRE_SAR_INVESTIGATION", "typologies": ["NO_SUSPICIOUS_PATTERN"], "cited_event_ids": ["TX-1"],
                                                               "factual_claims": [SumByCurrencyClaim(claim_id="C-1", statement="1 transfer totaling 120 USD.", cited_event_ids=["TX-1"], currency="USD", claimed_total="120", claimed_count=1)],
                                                               "sections": NarrativeSections(who="ENT-1.", what="1 transfer totaling 120 USD.", where="US.", when="2026-06-15.", why="Routine business.", how="Wire.")})
    assert verify_investigation(closing, one).outcome == "NEEDS_A_PERSON"
    with pytest.raises(VerificationFailedError) as stopped:
        compile_signed_bundle(closing, one, Ed25519Signer.generate())
    assert {v.code for v in stopped.value.result.violations} == {"UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL"}


@pytest.mark.parametrize(("why", "code", "says"), [("Each of the three wires was for $9,500.", 0, "VERIFIED"), (ACCUSATION, 3, "NEEDS A PERSON"), ("Four wires were sent to Offshore Clearing Ltd.", 1, "FAILED")])
def test_the_command_line_says_so_too(ledger: CanonicalLedger, tmp_path: Path, capsys: pytest.CaptureFixture[str], why: str, code: int, says: str) -> None:
    (tmp_path / "ledger.json").write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
    (tmp_path / "draft.json").write_text(_written(why).model_dump_json(), encoding="utf-8")
    assert cli_main(["verify", "--ledger", str(tmp_path / "ledger.json"), "--proposal", str(tmp_path / "draft.json"), "--format", "text"]) == code
    said = capsys.readouterr().out
    assert says in said
    assert ("VERIFIED (" in said) is (code == 0)


# ── Two checks read a draft. The one that reads whole sentences has the last word on what is proven. ──


def _mixed(cited: int = 5) -> tuple[CanonicalLedger, Callable[[str], ProposedInvestigation]]:
    """Three cash deposits, two wires out and, uncited when `cited` is 4, a fee."""
    rows = [("TX-1", "CASH_DEPOSIT", None, "9500.00"), ("TX-2", "CASH_DEPOSIT", None, "9400.00"), ("TX-3", "CASH_DEPOSIT", None, "9300.00"), ("TX-4", "TRANSFER", "ACCT-2", "20000.00"), ("TX-5", "TRANSFER", "ACCT-2", "8000.00")]
    ledger = CanonicalLedger.build(
        namespace="mixed",
        entities=[{"id": "ENT-1", "entity_type": "BUSINESS", "name": "Apex Trading LLC", "country": "US"}, {"id": "ENT-2", "entity_type": "BUSINESS", "name": "Offshore Clearing Ltd", "country": "KY"}],
        accounts=[{"id": "ACCT-1", "account_type": "CHECKING", "currency": "USD"}, {"id": "ACCT-2", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[{"id": f"REL-{n}", "entity_id": f"ENT-{n}", "account_id": f"ACCT-{n}", "valid_from": "2020-01-01T00:00:00Z"} for n in (1, 2)],
        transactions=[
            {"id": tx, "event_type": kind, **({"source_account_id": "ACCT-1", "target_account_id": other, "payment_format": "Wire"} if other else {"target_account_id": "ACCT-1"}),
             "amount": amount, "currency": "USD", "event_at": f"2026-06-15T{8 + n:02d}:00:00Z", "posted_at": f"2026-06-15T{8 + n:02d}:00:00Z"}
            for n, (tx, kind, other, amount) in enumerate(rows, 1)
        ],
    )
    ids = [r[0] for r in rows][:cited]

    def draft(why: str) -> ProposedInvestigation:
        total = str(sum(int(float(r[3])) for r in rows[:cited]))
        return ProposedInvestigation(
            case_id="CASE-MIXED", subject_id="ENT-1", disposition="SAR_ESCALATION_DRAFT", classification="BSA_PRIVILEGED_SAR_DRAFT", typologies=["STRUCTURING"], proposer_model="analyst",
            cited_event_ids=ids, cited_entity_ids=["ENT-1", "ENT-2"], cited_account_ids=["ACCT-1", "ACCT-2"],
            factual_claims=[SumByCurrencyClaim(claim_id="C-1", statement=f"{cited} transactions totaling ${total}.", cited_event_ids=ids, currency="USD", claimed_total=total, claimed_count=cited)],
            sections=NarrativeSections(who="Apex Trading LLC (ENT-1) controlled ACCT-1.", what=f"{cited} transactions totaling ${total}.", where="Source-recorded jurisdictions: KY, US.", when="2026-06-15.",
                                       why=why, how="Checked against the pinned ledger."),
        )
    return ledger, draft


@pytest.mark.parametrize("why", [
    "Three cash deposits totaled $28,200 and two wires totaled $28,000.",
    "The account received $28,200 in three cash deposits.",
    "Two wires totaling $28,000 went to Offshore Clearing Ltd in the Cayman Islands.",
])
def test_a_true_sentence_is_not_called_wrong_for_its_part_figures(why: str) -> None:
    """The older check knew only the grand total and the count of all: it called "three cash deposits" a miscount."""
    ledger, draft = _mixed()
    result = verify_investigation(draft(why), ledger)
    assert [v.code for v in result.violations] == [] and result.open_statements == []


@pytest.mark.parametrize("why", [
    "Four cash deposits totaled $28,200 and two wires totaled $28,000.",
    "The account received $29,200 in three cash deposits.",
    "Two wires totaling $28,000 went to Offshore Clearing Ltd in Panama.",
    "Offshore Clearing Ltd sent two wires totaling $28,000 to Apex Trading LLC.",
])
def test_the_same_sentence_with_one_fact_changed_still_fails(why: str) -> None:
    ledger, draft = _mixed()
    assert verify_investigation(draft(why), ledger).violations


def test_a_true_sentence_about_a_transaction_the_draft_does_not_cite_still_fails() -> None:
    """The reader of a draft has only its citations. What stands in the text has to stand there too."""
    ledger, draft = _mixed(cited=4)
    assert "NARRATIVE_UNVERIFIED_AMOUNT" in {v.code for v in verify_investigation(draft("One wire was for $8,000."), ledger).violations}


def test_what_is_hidden_in_a_sentence_is_never_waved_through() -> None:
    ledger, draft = _mixed()
    codes = {v.code for v in verify_investigation(draft("The account received $28,200 in three cash\u200b deposits. It went to Panama."), ledger).violations}
    assert "NARRATIVE_FABRICATED_GEOGRAPHY" in codes
