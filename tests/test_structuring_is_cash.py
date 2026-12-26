"""Structuring is splitting cash. A wire, a check or an ACH payment is never that, however its amount looks.

31 CFR 1010.100 defines structuring by "currency", and a currency transaction report is due for currency alone
(31 CFR 1010.311). A report that says "structuring" about wires accuses a customer of a crime the records do not show.
"""
from __future__ import annotations

from typing import Any, Literal

import pytest

from argus_verify.adapters.tms_intake import TMSIntakeError, ingest_external_tms_export
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    compile_claim_ir_to_proposal,
)
from argus_verify.completeness import typology_in_the_records
from argus_verify.ledger import CanonicalLedger, TransactionRecord, is_cash
from argus_verify.policy import (
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
    us_bsa_institutional_policy_pack,
)
from argus_verify.proposer import ProposedInvestigation
from argus_verify.smt_policy import is_smt_available, verify_proposal_with_policy_smt
from argus_verify.verifier import Violation, verify_investigation

Kind = Literal["cash", "wire", "unsaid"]


def _ledger(kind: Kind, amounts: tuple[str, ...] = ("9500.00", "9400.00", "9300.00")) -> CanonicalLedger:
    """The same amounts on the same day, once as cash over the counter, once by wire, once as deposits of an unsaid kind."""
    paid_in: dict[Kind, dict[str, Any]] = {
        "cash": {"event_type": "CASH_DEPOSIT", "target_account_id": "ACCT-1"},
        "wire": {"event_type": "TRANSFER", "source_account_id": "ACCT-2", "target_account_id": "ACCT-1", "payment_format": "Wire"},
        "unsaid": {"event_type": "CASH_DEPOSIT", "target_account_id": "ACCT-1", "payment_format": "unspecified"},
    }
    return CanonicalLedger.build(
        namespace=f"cash-{kind}",
        entities=[{"id": "ENT-1", "entity_type": "BUSINESS", "name": "Larkfield Produce LLC"}, {"id": "ENT-2", "entity_type": "BUSINESS", "name": "Osprey Metals Ltd"}],
        accounts=[{"id": "ACCT-1", "account_type": "CHECKING", "currency": "USD"}, {"id": "ACCT-2", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[{"id": f"R{i}", "entity_id": f"ENT-{i}", "account_id": f"ACCT-{i}", "valid_from": "2020-01-01T00:00:00Z"} for i in (1, 2)],
        transactions=[
            {"id": f"TX-{i}", "amount": amount, "currency": "USD", "event_at": f"2026-03-02T{9 + i:02d}:00:00Z", "posted_at": f"2026-03-02T{9 + i:02d}:00:00Z", **paid_in[kind]}
            for i, amount in enumerate(amounts, 1)
        ],
    )


def _draft(ledger: CanonicalLedger, disposition: Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR"], *typologies: str) -> ProposedInvestigation:
    ids = tuple(sorted(ledger.transactions))
    draft, _ = compile_claim_ir_to_proposal(
        ClaimIR(
            case_id="CASE-CASH", subject_id="ENT-1",
            event_legs=tuple(EventLegBinding(binding_id=f"L{i}", event_id=tx_id) for i, tx_id in enumerate(ids)),
            aggregates=(AggregateMetricBinding(binding_id="A1", metric="SUM_BY_CURRENCY", currency="USD", event_ids=ids),),
            ownerships=(TemporalOwnershipBinding(binding_id="O1", account_id="ACCT-1", entity_id="ENT-1", event_id=ids[0]),),
        ),
        ledger, disposition=disposition, typologies=list(typologies),
        classification="BSA_PRIVILEGED_SAR_DRAFT" if disposition == "SAR_ESCALATION_DRAFT" else "PRE_SAR_INVESTIGATION",
    )
    return draft


def _found(ledger: CanonicalLedger, disposition: Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR"], *typologies: str) -> dict[str, Violation]:
    return {v.code: v for v in verify_investigation(_draft(ledger, disposition, *typologies), ledger).violations}


@pytest.mark.parametrize(("event_type", "payment_format", "cash"), [
    ("CASH_DEPOSIT", None, True),
    ("CASH_DEPOSIT", "Cash", True),
    ("CASH_WITHDRAWAL", None, True),
    ("CASH_DEPOSIT", "Check", False),  # exports call a deposited check a deposit too
    ("CASH_DEPOSIT", "ACH", False),
    ("CASH_DEPOSIT", "unspecified", False),  # the export does not say, and ARGUS does not guess
    ("TRANSFER", "Cash", True),
    ("TRANSFER", " CASH ", True),
    ("TRANSFER", "Wire", False),
    ("TRANSFER", None, False),
])
def test_what_counts_as_cash(event_type: Literal["TRANSFER", "CASH_DEPOSIT", "CASH_WITHDRAWAL"], payment_format: str | None, cash: bool) -> None:
    tx = TransactionRecord(
        id="T", event_type=event_type, amount="9500", currency="USD", event_at="2026-03-02T10:00:00Z", posted_at="2026-03-02T10:00:00Z",
        source_account_id=None if event_type == "CASH_DEPOSIT" else "A", target_account_id=None if event_type == "CASH_WITHDRAWAL" else "B", payment_format=payment_format,
    )
    assert is_cash(tx) is cash


@pytest.mark.parametrize(("kind", "rule", "other"), [
    ("cash", "BSA-FLOOR-STRUCTURING", "BSA-REVIEW-TRANSFERS-UNDER-10000"),
    ("wire", "BSA-REVIEW-TRANSFERS-UNDER-10000", "BSA-FLOOR-STRUCTURING"),
    ("unsaid", "BSA-REVIEW-TRANSFERS-UNDER-10000", "BSA-FLOOR-STRUCTURING"),
])
def test_the_structuring_rule_counts_cash_and_wires_go_to_a_person(kind: Kind, rule: str, other: str) -> None:
    pack = us_bsa_institutional_policy_pack()
    ledger = _ledger(kind)
    metrics = extract_subject_policy_metrics(_draft(ledger, "SAR_ESCALATION_DRAFT", "OTHER_SUSPICIOUS"), ledger, pack)
    judged = evaluate_policy_pack_exact(pack, metrics)
    assert rule in judged.effective_triggered_ids
    assert other not in judged.effective_triggered_ids
    assert judged.escalation_required
    counted, not_counted = ("structuring", "near_threshold") if kind == "cash" else ("near_threshold", "structuring")
    assert metrics["USD"].metrics[f"rolling_48h_{counted}_count"] == 3
    assert metrics["USD"].metrics[f"rolling_48h_{not_counted}_count"] == 0


@pytest.mark.parametrize("label", ["STRUCTURING", "Smurfing", "SUB_THRESHOLD_STRUCTURING"])
def test_a_report_may_not_call_wires_structuring(label: str) -> None:
    refused = _found(_ledger("wire"), "SAR_ESCALATION_DRAFT", label)["STRUCTURING_WITHOUT_CASH"]
    assert label in refused.message
    assert "none of the 3 transactions it cites is recorded as cash" in refused.message
    assert "STRUCTURING_WITHOUT_CASH" in _found(_ledger("unsaid"), "SAR_ESCALATION_DRAFT", label)


def test_a_report_may_call_split_cash_structuring_and_wires_something_else() -> None:
    assert _found(_ledger("cash"), "SAR_ESCALATION_DRAFT", "STRUCTURING") == {}
    assert _found(_ledger("wire"), "SAR_ESCALATION_DRAFT", "OTHER_SUSPICIOUS") == {}


@pytest.mark.parametrize(("kind", "says"), [
    ("cash", "structuring cluster"),
    ("wire", "None of them is recorded as cash, so ARGUS does not call this structuring, but a person has to look at them"),
    ("unsaid", "None of them is recorded as cash, so ARGUS does not call this structuring, but a person has to look at them"),
])
def test_neither_can_be_closed_without_a_person(kind: Kind, says: str) -> None:
    """Counting cash alone must not open a way to clear the same amounts sent by wire."""
    found = _found(_ledger(kind), "AUTO_DISPOSITION_NO_SAR")
    assert says in found["COUNTERFACTUAL_FALSE_DISMISSAL"].message
    if kind != "cash":
        assert "structuring cluster" not in found["COUNTERFACTUAL_FALSE_DISMISSAL"].message


@pytest.mark.parametrize(("kind", "amounts", "name"), [
    ("cash", ("9500.00", "9400.00", "9300.00"), "STRUCTURING"),
    ("cash", ("50000.00",), "OTHER_SUSPICIOUS"),  # one large deposit is reported, not split
    ("cash", ("9500.00", "120.00", "80.00"), "OTHER_SUSPICIOUS"),
    ("wire", ("9500.00", "9400.00", "9300.00"), "OTHER_SUSPICIOUS"),
    ("unsaid", ("9500.00", "9400.00", "9300.00"), "OTHER_SUSPICIOUS"),
])
def test_argus_names_structuring_only_where_the_records_show_it(kind: Kind, amounts: tuple[str, ...], name: str) -> None:
    ledger = _ledger(kind, amounts)
    assert typology_in_the_records(list(ledger.transactions.values()), ledger) == name


# ── Importing cash from an export ──

_HEADER = "txn_id,sender_account_id,receiver_account_id,sender_entity_id,sender_name,receiver_entity_id,receiver_name,txn_amount,currency_code,txn_type,txn_status,payment_rail,txn_timestamp\n"


def _imported(*rows: str) -> list[TransactionRecord]:
    result = ingest_external_tms_export((_HEADER + "".join(f"{r}\n" for r in rows)).encode(), spec_or_preset="unit21", source_format="CSV", source_filename="export.csv")
    return [result.ledger.transactions[i] for i in sorted(result.ledger.transactions)]


def test_cash_over_the_counter_has_one_account() -> None:
    paid_in, taken_out = _imported(
        "T1,,ACCT-1,,,ENT-1,Larkfield Produce LLC,9500.00,USD,CASH_DEPOSIT,POSTED,Cash,2026-03-02T10:00:00Z",
        "T2,ACCT-1,,ENT-1,Larkfield Produce LLC,,,200.00,USD,CASH_WITHDRAWAL,POSTED,,2026-03-03T10:00:00Z",
    )
    assert (paid_in.event_type, paid_in.source_account_id, paid_in.target_account_id) == ("CASH_DEPOSIT", None, "ACCT-1")
    assert (taken_out.event_type, taken_out.source_account_id, taken_out.target_account_id) == ("CASH_WITHDRAWAL", "ACCT-1", None)
    assert is_cash(paid_in) and is_cash(taken_out)


def test_a_deposit_kept_in_the_senders_column_is_still_paid_in() -> None:
    (paid_in,) = _imported("T1,ACCT-1,,ENT-1,Larkfield Produce LLC,,,9500.00,USD,CASH_DEPOSIT,POSTED,Cash,2026-03-02T10:00:00Z")
    assert (paid_in.source_account_id, paid_in.target_account_id) == (None, "ACCT-1")


def test_a_bare_deposit_is_not_taken_for_cash() -> None:
    bare, said = _imported(
        "T1,,ACCT-1,,,ENT-1,Larkfield Produce LLC,9500.00,USD,DEPOSIT,POSTED,,2026-03-02T10:00:00Z",
        "T2,,ACCT-1,,,ENT-1,Larkfield Produce LLC,9400.00,USD,DEPOSIT,POSTED,Cash,2026-03-02T11:00:00Z",
    )
    assert bare.payment_format == "unspecified" and not is_cash(bare)
    assert is_cash(said)


def test_a_wire_still_needs_both_accounts() -> None:
    with pytest.raises(TMSIntakeError, match="must be non-empty"):
        _imported("T1,ACCT-1,,ENT-1,Larkfield Produce LLC,,,9500.00,USD,WIRE,POSTED,Fedwire,2026-03-02T10:00:00Z")


@pytest.mark.skipif(not is_smt_available(), reason="needs z3")
@pytest.mark.parametrize(("kind", "rule"), [("cash", "BSA-FLOOR-STRUCTURING"), ("wire", "BSA-REVIEW-TRANSFERS-UNDER-10000")])
def test_the_proof_engine_sees_the_same_pattern(kind: Kind, rule: str) -> None:
    ledger = _ledger(kind)
    result = verify_proposal_with_policy_smt(_draft(ledger, "SAR_ESCALATION_DRAFT", "OTHER_SUSPICIOUS"), ledger, us_bsa_institutional_policy_pack())
    assert rule in result.triggered_rule_ids
