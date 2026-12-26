"""The sentence check: what it confirms, what it contradicts, and what it leaves to a person."""
from __future__ import annotations

import random
import re
from collections import Counter
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest

from argus_verify.adapters.statement import read_statement
from argus_verify.ledger import CanonicalLedger
from argus_verify.report_check import TRIPPED, check_report, check_text
from argus_verify.report_grammar import Bits, Parser, left_over, tokenize
from argus_verify.report_records import Records
from argus_verify.report_text import StatementReader, plain

FIXTURES = Path(__file__).parent / "fixtures"
SETS = sorted(p.stem for p in (FIXTURES / "report_sentences").glob("*.csv"))
TRAPS = sorted(p.stem for p in (FIXTURES / "report_traps").glob("*.txt"))
OWN = sorted(p.stem for p in (FIXTURES / "report_own").glob("*.csv"))


def _labelled(name: str) -> tuple[CanonicalLedger, list[tuple[str, str]]]:
    folder = FIXTURES / ("report_own" if name.startswith("own") else "report_sentences")
    ledger = read_statement(folder / f"{name}.csv").ledger
    lines = (folder / f"{name}.txt").read_text(encoding="utf-8").splitlines()
    return ledger, [(line[0], line[2:].strip()) for line in lines if line[1:2] == "|"]


@pytest.fixture(scope="module")
def verdicts() -> dict[str, list[tuple[str, str, str]]]:
    """Every labelled sentence with its result: `set -> [(label, verdict, sentence)]`."""
    out: dict[str, list[tuple[str, str, str]]] = {}
    for name in SETS:
        ledger, sentences = _labelled(name)
        records = Records(ledger)
        out[name] = [(label, check_text(sentence, records).verdict, sentence) for label, sentence in sentences]
    return out


@pytest.mark.parametrize("name", SETS)
def test_no_labelled_sentence_is_marked_wrongly(verdicts: dict[str, list[tuple[str, str, str]]], name: str) -> None:
    """Never green for a sentence the records do not show, never red for one they do."""
    wrong = [f"{label} {verdict}: {sentence}" for label, verdict, sentence in verdicts[name] if (label != "T" and verdict == "MATCHES") or (label == "T" and verdict == "CONTRADICTS")]
    assert wrong == []


@pytest.mark.parametrize("name", OWN)
def test_no_sentence_of_our_own_is_marked_wrongly(name: str) -> None:
    """More exports and sentences, written while the checker was taught. They are not part of the bars below."""
    ledger, sentences = _labelled(name)
    records = Records(ledger)
    found = [(label, check_text(sentence, records), sentence) for label, sentence in sentences]
    assert [f"{label} {r.verdict}: {s}" for label, r, s in found if (label != "T" and r.verdict == "MATCHES") or (label == "T" and r.verdict == "CONTRADICTS")] == []
    assert not any(statement.reason == TRIPPED for _, r, _ in found for statement in r.statements)


@pytest.mark.parametrize("name", ["case1", "case16", "exam_b6", "exam_c3"])
def test_no_sentence_trips_the_checker(name: str) -> None:
    """Sentences about other accounts: whatever they get, reading them must not fail."""
    ledger, _ = _labelled(name)
    records = Records(ledger)
    foreign = [s for other in SETS[:: 3] if other != name for _, s in _labelled(other)[1]]
    assert [s for s in foreign if any(x.reason == TRIPPED for x in check_text(s, records).statements)] == []


@pytest.mark.parametrize("name", TRAPS)
def test_no_trap_is_marked_wrongly(name: str) -> None:
    """ "All of the cash", "the only wire", "then", "to individuals": small words that make a sentence false.

    Every one of these was read and passed over once: the figures agreed, and the word that was wrong counted for nothing.
    """
    ledger, _ = _labelled(name)
    records = Records(ledger)
    lines = (FIXTURES / "report_traps" / f"{name}.txt").read_text(encoding="utf-8").splitlines()
    found = [(line[0], check_text(line[2:], records).verdict, line[2:]) for line in lines]
    assert [f for f in found if (f[0] != "T" and f[1] == "MATCHES") or (f[0] == "T" and f[1] != "MATCHES")] == []


def test_a_word_nobody_compared_blocks_the_green_mark() -> None:
    """The last barrier: when a reading agrees but passes over a word, the sentence goes to a person."""
    ledger, _ = _labelled("case1")
    records = Records(ledger)
    text = "Seven cash deposits totaling $62,200.00 were made to the account."
    tokens = tokenize(text, 0, len(text), [f for f in StatementReader().read(text, 0, len(text), only_values=True) if f.kind != "RANGE"], records)
    parser = Parser(tokens, printed=records.printed, home_known=True, pronoun_safe=True, memo_words=records.memo_words)
    claims = next(parser.sentences())
    assert left_over(tokens, claims) == []
    dropped = replace(claims[0], scope=Bits())  # the same reading, had the grammar lost "to the account" ...
    without_total = replace(dropped, group=replace(dropped.group, bits=Bits()) if dropped.group else None)  # ... and the total
    assert "totaling" in [t.text for t in left_over(tokens, (without_total,))]


def test_most_labelled_sentences_are_settled(verdicts: dict[str, list[tuple[str, str, str]]]) -> None:
    """A checker that hands everything to a person is safe and useless."""
    seen = Counter((label, verdict) for found in verdicts.values() for label, verdict, _ in found)
    totals = Counter(label for found in verdicts.values() for label, _, _ in found)
    assert seen["T", "MATCHES"] >= 0.7 * totals["T"]
    assert seen["F", "CONTRADICTS"] >= 0.6 * totals["F"]


_LOOSE = re.compile(r"\b(?:less|under|below|exceed\w*|reached|larger|over|above|more|about|approximately|nearly|around|ranging|between|roughly|at least|at most|up to)\b", re.IGNORECASE)


@pytest.mark.parametrize("name", SETS)
def test_a_changed_amount_is_never_confirmed(verdicts: dict[str, list[tuple[str, str, str]]], name: str) -> None:
    """Add a dollar to any amount in a confirmed sentence, and the sentence is not confirmed any more."""
    ledger, _ = _labelled(name)
    records = Records(ledger)
    survivors: list[str] = []
    for label, verdict, sentence in verdicts[name]:
        if verdict != "MATCHES" or label != "T" or _LOOSE.search(sentence):
            continue
        for m in re.finditer(r"\$[\d,]+(?:\.\d\d)?", sentence):
            changed = f"{sentence[: m.start()]}${Decimal(m.group(0)[1:].replace(',', '')) + 1:,}{sentence[m.end() :]}"
            if check_text(changed, records).verdict == "MATCHES":
                survivors.append(changed)
    assert survivors == []


# ── FinCEN's own samples, with no records at all ──

FLAWED = {
    "2003_bank_model_1": ["RANGE_OUTSIDE_RANGE"],
    "2003_bank_model_2": ["AMOUNT_MISWRITTEN", "AMOUNT_MISWRITTEN"],
    "2003_bank_model_3": ["ACCOUNT_NUMBER_DIFFERS"],
    "2003_bank_model_4": ["ACCOUNT_NUMBER_DIFFERS"],
    "2003_casino_model_1": ["ACCOUNT_NUMBER_DIFFERS", "LIST_MISCOUNTED"],
    "current_elder_exploitation": ["TOTAL_IMPOSSIBLE"],
    "current_running_example": ["TOTAL_IMPOSSIBLE", "COUNT_DIFFERS"],
}


@pytest.mark.parametrize("path", sorted((FIXTURES / "fincen_samples").glob("*.txt")), ids=lambda p: p.stem)
def test_fincen_samples_need_no_records(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    result = check_report(text)
    found = [p.code for s in result.statements for p in s.problems]
    assert found == FLAWED.get(path.stem, [])
    assert result.compared_with_records is False
    assert "MATCHES" not in {s.status for s in result.statements}
    for statement in result.statements:
        assert text[statement.start : statement.end] == statement.text
        assert all(plain(text)[p.start : p.end].split() == p.said.split() or p.said for p in statement.problems)


# ── The first-time user's two files, exactly as they came ──


def test_newcomer_finds_all_three_mistakes() -> None:
    statement = read_statement(FIXTURES / "newcomer" / "statement.csv")
    result = check_report((FIXTURES / "newcomer" / "report.txt").read_text(encoding="utf-8"), statement.ledger, holder="Doe's Auto Sales", account_number="1234567")
    problems = {p.said: p for s in result.statements for p in s.problems}
    assert result.verdict == "CONTRADICTS"
    assert set(problems) == {"$9,300", "06/18", "seven cash deposits"}
    assert "Doe's Auto Sales" not in result.unknown_names
    assert "$9,800.00 (row 7)" in problems["$9,300"].found
    assert "June 13, 2003 (row 14)" in problems["06/18"].found
    assert "6 cash deposits in June 2003" in problems["seven cash deposits"].found


# ── A ledger with named parties and clock times ──


@pytest.fixture(scope="module")
def wires() -> Records:
    moments = [("400.00", "09:00:00"), ("600.00", "09:30:00"), ("9500.00", "10:15:00"), ("9500.00", "11:00:00"), ("9500.00", "12:00:00")]
    ledger = CanonicalLedger.build(
        namespace="wires",
        entities=[
            {"id": "ENT-APEX", "entity_type": "BUSINESS", "name": "Apex Trading LLC", "country": "US"},
            {"id": "ENT-OFFSHORE", "entity_type": "BUSINESS", "name": "Offshore Clearing Ltd", "country": "KY"},
        ],
        accounts=[{"id": "ACCT-APEX-01", "account_type": "CHECKING", "currency": "USD"}, {"id": "ACCT-OFFSHORE-01", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[
            {"id": "R1", "entity_id": "ENT-APEX", "account_id": "ACCT-APEX-01", "valid_from": "2020-01-01T00:00:00Z"},
            {"id": "R2", "entity_id": "ENT-OFFSHORE", "account_id": "ACCT-OFFSHORE-01", "valid_from": "2020-01-01T00:00:00Z"},
        ],
        transactions=[
            {"id": f"TX-{i}", "event_type": "TRANSFER", "source_account_id": "ACCT-APEX-01", "target_account_id": "ACCT-OFFSHORE-01", "amount": amount, "currency": "USD",
             "event_at": f"2026-06-15T{clock}Z", "posted_at": f"2026-06-15T{clock}Z", "payment_format": "WIRE"}
            for i, (amount, clock) in enumerate(moments, 1)
        ],
    )
    return Records(ledger, subject_id="ENT-APEX")


@pytest.mark.parametrize("sentence", [
    "On June 15, 2026, Apex Trading LLC sent five wires totaling $29,500 to Offshore Clearing Ltd.",
    "Three of the five wires were for $9,500 each.",
    "The three largest wires add up to $28,500.",
    "The first two wires, for $400 and $600, add up to $1,000.",
    "Between 9:00 and 12:00 UTC on June 15, 2026, the account sent $29,500 in five wires.",
    "The largest wire was $9,500 and the smallest was $400.",
    "The receiving account belongs to a company in the Cayman Islands.",
    "The five wires were sent within three hours on 15 June 2026.",
    "The first wire was sent at 09:00 UTC and the last at 12:00 UTC on 06/15/2026.",
    "All five payments were sent by wire.",
    "Apex Trading LLC is a US business; the recipient is a Cayman Islands business.",
    "About 97 percent of the money moved in three wires of $9,500.",
    "TX-3 was for $9,500.",
])
def test_true_sentences_about_named_parties(wires: Records, sentence: str) -> None:
    result = check_text(sentence, wires)
    assert [(s.status, s.reason) for s in result.statements] == [("MATCHES", "Agrees with your records.")]


@pytest.mark.parametrize(("sentence", "code"), [
    ("ACCT-OFFSHORE-01 sent USD 9500 to ACCT-APEX-01.", "DIRECTION_REVERSED"),
    ("Offshore Clearing Ltd sent $9,500 to Apex Trading LLC on June 15, 2026.", "DIRECTION_REVERSED"),
    ("All of the wires were sent before 8 a.m. UTC on June 15, 2026.", "TIME_DIFFERS"),
    ("The account sent twelve wires in one day.", "COUNT_DIFFERS"),
    ("The largest single wire was $600.", "AMOUNT_DIFFERS"),
    ("The wires averaged $9,500 each.", "AVERAGE_DIFFERS"),
    ("No wire exceeded $400.", "NOT_NONE"),
    ("The receiving account is held in Liechtenstein.", "PLACE_DIFFERS"),
    ("Offshore Clearing Ltd is located in Panama.", "PLACE_DIFFERS"),
    ("Five wires totaling $31,000 were sent to Offshore Clearing Ltd.", "TOTAL_DIFFERS"),
    ("Apex Trading LLC received three wires of $9,500 from Offshore Clearing Ltd.", "DIRECTION_REVERSED"),
])
def test_untrue_sentences_about_named_parties(wires: Records, sentence: str, code: str) -> None:
    result = check_text(sentence, wires)
    assert result.verdict == "CONTRADICTS"
    assert code in {p.code for s in result.statements for p in s.problems}


# ── A file that holds other people's transactions too ──


def _town(only: frozenset[str] | None = None) -> Records:
    """The customer sent one wire of $450. In the same file nine wires of $1,500 went between two other companies."""
    names = ["Harbor Lane Imports LLC", "Quill Trading Inc", "Osprey Metals Ltd", "Tarn Holdings LLC"]
    sent = [("A0", "A1", "450.00", 1), *(("A2", "A3", "1500.00", day) for day in range(2, 11))]
    ledger = CanonicalLedger.build(
        namespace="town",
        entities=[{"id": f"E{i}", "entity_type": "BUSINESS", "name": name} for i, name in enumerate(names)],
        accounts=[{"id": f"A{i}", "account_type": "CHECKING", "currency": "USD"} for i in range(4)],
        relationships=[{"id": f"R{i}", "entity_id": f"E{i}", "account_id": f"A{i}", "valid_from": "2020-01-01T00:00:00Z"} for i in range(4)],
        transactions=[
            {"id": f"T{day}", "event_type": "TRANSFER", "source_account_id": source, "target_account_id": target, "amount": amount, "currency": "USD",
             "event_at": f"2025-02-{day:02d}T10:00:00Z", "posted_at": f"2025-02-{day:02d}T10:00:00Z", "payment_format": "Wire"}
            for source, target, amount, day in sent
        ],
    )
    return Records(ledger, subject_id="E0", only=only)


@pytest.fixture(scope="module")
def town() -> Records:
    return _town()


@pytest.mark.parametrize(("sentence", "status"), [
    ("There was 1 transaction.", "MATCHES"),
    ("The customer sent one wire of $450.00 to Quill Trading Inc.", "MATCHES"),
    ("No cash was deposited.", "MATCHES"),
    # True of everybody's transactions together. Under a report about one customer that must never be green.
    ("There were 10 transactions.", "NEEDS_A_PERSON"),
    ("The 10 transactions total $13,950.00.", "NEEDS_A_PERSON"),
    ("The customer made 10 transactions.", "NEEDS_A_PERSON"),
    ("The largest transaction was $1,500.00.", "NEEDS_A_PERSON"),
    ("A wire of $1,500.00 was sent on February 2, 2025.", "NEEDS_A_PERSON"),
    ("Nine wires of $1,500.00 each were sent.", "CONTRADICTS"),
    ("Harbor Lane Imports LLC sent $13,950.00.", "CONTRADICTS"),
    ("10 wires were sent, one of them to Quill Trading Inc.", "CONTRADICTS"),
    # A sentence that names the others itself is judged on what they did.
    ("Osprey Metals Ltd sent nine wires of $1,500.00 each to Tarn Holdings LLC.", "MATCHES"),
    ("Osprey Metals Ltd sent eight wires of $1,500.00 each to Tarn Holdings LLC.", "CONTRADICTS"),
])
def test_other_peoples_transactions_are_not_the_customers(town: Records, sentence: str, status: str) -> None:
    result = check_text(sentence, town)
    assert [s.status for s in result.statements] == [status], result.statements[0].reason
    assert result.record_count == 1


@pytest.mark.parametrize(("sentence", "status"), [
    # A draft lists the transactions it is about. A sentence that does not say whose they are speaks of those.
    ("Three wires totaling $3,450.00.", "MATCHES"),
    ("Transfers totaling USD 3450 across 3 transactions.", "MATCHES"),
    ("Three wires totaling $3,900.00.", "CONTRADICTS"),
    # One that says they are the customer's has to be true of the customer.
    ("The customer sent three wires totaling $3,450.00.", "CONTRADICTS"),
    ("Harbor Lane Imports LLC sent $3,450.00 in three wires.", "CONTRADICTS"),
    ("He made 3 transactions totaling $3,450.00.", "NEEDS_A_PERSON"),
    ("The account shows 3 wires totaling $3,450.00.", "NEEDS_A_PERSON"),
    ("The customer's 3 wires total $3,450.00.", "NEEDS_A_PERSON"),
])
def test_a_draft_speaks_of_the_transactions_it_lists(sentence: str, status: str) -> None:
    result = check_text(sentence, _town(frozenset({"T1", "T2", "T3"})), by_figures_only=True)
    assert [s.status for s in result.statements] == [status], result.statements[0].reason


@pytest.mark.parametrize("sentence", [
    "The customer is a convicted drug trafficker who launders cartel money through the bank.",
    "The wires were sent by Boreal Holdings, an unrelated company.",
    "John Smith, the owner of Apex Trading LLC, personally ordered every wire.",
    "Offshore Clearing Ltd is the subject and Apex Trading LLC is the victim.",
    "The funds were converted to Bitcoin and withdrawn.",
    "The customer refused to explain the wires when the branch manager called.",
    "A prior SAR was filed on this customer in 2024.",
    "Apex Trading LLC attempted to send five wires totaling $29,500 to Offshore Clearing Ltd.",
    "Five suspicious wires totaling $29,500 were sent to Offshore Clearing Ltd.",
    "Only five wires totaling $29,500 were legitimate.",
    "\u201cFive wires totaling $29,500 were sent to Offshore Clearing Ltd.\u201d",
])
def test_what_records_cannot_show_goes_to_a_person(wires: Records, sentence: str) -> None:
    assert check_text(sentence, wires).verdict == "NEEDS_A_PERSON"


@pytest.mark.parametrize(("sentence", "verdict"), [
    ("The largest outgoing wire, in the amount of $23,500.00, left the account on February 14, 2019.", "MATCHES"),
    ("The smallest outgoing wire, in the amount of $23,500.00, left the account on February 14, 2019.", "CONTRADICTS"),
    ("The smallest outgoing wire of $23,500.00 left the account on February 14, 2019.", "CONTRADICTS"),
    ("The first outgoing wire, in the amount of $23,500.00, left the account on February 14, 2019.", "NEEDS_A_PERSON"),
])
def test_an_amount_describes_the_largest_and_does_not_choose_it(sentence: str, verdict: str) -> None:
    """The smallest of the $23,500 wires is always $23,500, so choosing by the amount would confirm anything."""
    ledger, _ = _labelled("exam_c1")
    assert check_text(sentence, Records(ledger)).verdict == verdict


@pytest.mark.parametrize(("sentence", "verdict"), [
    ("The smallest of the seven incoming Zelle transfers, $900.00, was sent by Gideon Pfaltz.", "MATCHES"),
    ("The smallest of the eight incoming Zelle transfers, $900.00, was sent by Gideon Pfaltz.", "CONTRADICTS"),
    ("The smallest of the three incoming Zelle transfers, $900.00, was sent by Gideon Pfaltz.", "CONTRADICTS"),
])
def test_the_count_beside_a_largest_or_smallest_is_checked(sentence: str, verdict: str) -> None:
    ledger, _ = _labelled("exam_c2")
    assert check_text(sentence, Records(ledger)).verdict == verdict


@pytest.mark.parametrize(("name", "sentence", "confirmed"), [
    ("case17", "Each of the four incoming wires was followed, on the very next day, by at least one outgoing wire.", True),
    ("case17", "Each of the four incoming wires was followed, on the very next day, by at least two outgoing wires.", False),
    ("exam_c2", "The first ATM withdrawal, for $800.00, took place on 06/03/2023, one day after the first two Zelle credits arrived.", True),
    ("exam_c2", "The first ATM withdrawal, for $800.00, took place on 06/03/2023, one day after the first three Zelle credits arrived.", False),
])
def test_a_number_inside_a_time_or_a_sequence_counts(name: str, sentence: str, confirmed: bool) -> None:
    ledger, _ = _labelled(name)
    assert (check_text(sentence, Records(ledger)).verdict == "MATCHES") is confirmed


@pytest.mark.parametrize(("name", "true", "twin"), [
    ("own8", "The customer sent three Zelle payments and one wire, for a total of $12,800.00.", "The customer sent three Zelle payments and one wire, for a total of $4,500.00."),
    ("own8", "The customer sent one wire and three Zelle payments totaling $8,300.00.", "The customer sent one wire and three Zelle payments, totaling $8,300.00."),
    ("own8", "Priya Holm, Dario Wintle and Ivo Castellan each sent two Zelle payments.", "Priya Holm, Dario Wintle and Cora Messner each sent two Zelle payments."),
    ("own8", "Of the six incoming Zelle payments, two came from Ivo Castellan.", "Of the six incoming Zelle payments, three came from Ivo Castellan."),
    ("own8", "Cora Messner received $2,500.00, $3,000.00 and $2,800.00 on February 5, 12 and 25, respectively.", "Cora Messner received $2,500.00, $2,800.00 and $3,000.00 on February 5, 12 and 25, respectively."),
    ("own7", "Apart from the cash deposits, the account received two ACH credits, one Zelle payment and one wire.", "Apart from the cash withdrawals, the account received two ACH credits, one Zelle payment and one wire."),
    ("own7", "Apart from the cash deposits, the account received two ACH credits, one Zelle payment and one wire.", "Apart from the check deposits, the account received two ACH credits, one Zelle payment and one wire."),
    ("own7", "Excluding the wire fees, 15 transactions posted to the account.", "Excluding crypto purchases, 18 transactions posted to the account."),
    ("case2", "On November 16, 2022, the account ending in 4417 received an $18,500.00 wire from Rosalind Fenwick.",
              "On November 16, 2022, the account ending in 4417 sent an $18,500.00 wire from Rosalind Fenwick."),
    ("own7", "The account was left with less than $3,000.00 after each outgoing wire.", "The account was left with less than $2,500.00 after each outgoing wire."),
    ("own7", "Five cash deposits totaling $47,150.00 were followed by three outgoing wires totaling $64,500.00.", "Five cash deposits totaling $47,150.00 were followed by four outgoing wires totaling $64,500.00."),
    ("own7", "Total deposits during May 2025 were $66,860.80, of which $47,150.00 was in cash.", "Total deposits during May 2025 were $66,860.80, of which $48,150.00 was in cash."),
    ("own9", "Between August 1 and September 5, 2024, the account received three incoming wires totaling $485,000.00 and sent five outgoing wires totaling $473,000.00.",
             "Between August 1 and September 4, 2024, the account received three incoming wires totaling $485,000.00 and sent five outgoing wires totaling $473,000.00."),
    ("own9", "The company received $60,000.00 from Breckon Trade LLC on September 4 and wired $57,500.00 to Pelagia Shipping SA the next day.",
             "The company received $60,000.00 from Breckon Trade LLC on September 4 and wired $57,500.00 to Pelagia Shipping SA the same day."),
    ("own9", "Approximately 97.5% of the funds received by wire were wired out.", "Approximately 97.5% of the funds sent by wire were wired out."),
    ("own9", "Wires to Panama totaled $269,500.00.", "Wires to Panama totaled $473,000.00."),
    ("own9", "The wire with reference 40155 was for $120,000.00.", "The wire with reference 40118 was for $120,000.00."),
    ("own4", "Within two days of the August 12 and August 13 deposits, $17,200.00 was wired out.", "Within two days of the August 12 and August 20 deposits, $17,200.00 was wired out."),
    ("own10", "The customer transferred a total of $37,000.00 from savings account 4417 in two transfers.", "The customer sent $9,800.00 by wire from Garnet Escrow Services LLC."),
    ("own10", "The cash withdrawals increased from $4,000.00 to $4,500.00 to $6,000.00.", "The cash withdrawals increased from $4,500.00 to $4,000.00 to $6,000.00."),
    ("own10", "No wires were sent to anyone other than Garnet Escrow Services LLC.", "No wires were sent to anyone other than Marlon Devitt."),
    ("own10", "Each wire was larger than the one before.", "Each wire was smaller than the one before."),
    ("exam_e2", "Two of the three wires came from Marguerite Ellsfield and totaled $56,050.00.", "Two of the three wires came from Marguerite Ellsfield and totaled $74,550.00."),
    ("exam_e2", "No further payroll credits appear after September 13, 2022.", "No further payroll credits appear after September 12, 2022."),
    ("exam_e2", 'The memo on the September 9, 2022 wire from Marguerite Ellsfield reads "INVESTMENT".', 'The memo on the August 19, 2022 wire from Marguerite Ellsfield reads "INVESTMENT".'),
    ("exam_e2", "Fourteen of the 26 transactions were debits.", "Fourteen of the 26 transactions were credits."),
    ("exam_e2", "On August 22 and August 23, 2022, a total of $16,500.00 was withdrawn in cash.", "On August 22 and August 23, 2022, a total of $17,500.00 was withdrawn in cash."),
    ("exam_e3", "The lowest balance of the period, negative $3,338.74, was recorded on February 8, 2024.", "The lowest balance of the period, $3,338.74, was recorded on February 8, 2024."),
    ("exam_f4", "Fennimore took $400.00 out of an ATM at the Maple Street branch on March 25, 2019.", "Fennimore took $400.00 out of an ATM at the Eastgate branch on March 25, 2019."),
    ("exam_f5", "On July 26, 2024, Halina Dove and Jarrett Umber each sent Achterberg $650.00.", "On July 26, 2024, Halina Dove and Colette Marsh each sent Achterberg $650.00."),
    ("exam_f5", "On July 12, 2024, three people sent Achterberg a combined $2,000.00.", "On July 12, 2024, two people sent Achterberg a combined $2,000.00."),
    ("exam_f5", "The last activity in the export is a $425.00 payment to Idris Pemberton on August 15, 2024.", "The last activity in the export is a $200.00 payment to Tobiah Renwick on August 9, 2024."),
    ("exam_f6", "The company sent $63,800.00 to Orrin Pacific Ltd on March 15, 2022, the day after Solvane Trading FZE wired in $64,400.00.",
                "The company sent $63,800.00 to Orrin Pacific Ltd on March 15, 2022, the day before Solvane Trading FZE wired in $64,400.00."),
    ("exam_f6", "Belisar Shipping SA in Panama was sent three wires amounting to $81,000.00.", "Belisar Shipping SA in Hong Kong was sent three wires amounting to $81,000.00."),
    ("exam_f6", "All eight outgoing wires went to recipients in Hong Kong or Panama.", "All eight outgoing wires went to recipients in Hong Kong or Cyprus."),
    ("exam_f6", "Orrin Pacific Ltd was the largest recipient of funds, collecting $233,700.00 in five wires.", "Orrin Pacific Ltd was the largest recipient of funds, collecting $233,700.00 in six wires."),
    ("own11", "Transfers to Bitvale Exchange ranged from 6,500.00 to 15,000.00.", "Transfers to Bitvale Exchange ranged from 6,500.00 to 15,100.00."),
    ("own11", "Each payment from Sandrel Imports Ltd was followed the next day by a transfer to Bitvale Exchange.", "Each payment from Sandrel Imports Ltd was followed the same day by a transfer to Bitvale Exchange."),
])
def test_a_true_sentence_is_confirmed_and_its_twin_is_not(name: str, true: str, twin: str) -> None:
    """The two differ in one fact. A form the checker learns has to tell them apart."""
    records = Records(_labelled(name)[0])
    assert check_text(true, records).verdict == "MATCHES"
    assert check_text(twin, records).verdict != "MATCHES"


def test_figures_without_a_sign_are_money_only_when_the_file_has_one_currency() -> None:
    def amounts(text: str, currency: str) -> list[str]:
        return [str(f.amount) for f in StatementReader(currency=currency).read(text, 0, len(text)) if f.kind == "MONEY"]

    assert amounts("paid 7,850.00 and 950.00 on September 1 and 3,900.00 later", "GBP") == ["7850.00", "950.00", "3900.00"]
    assert amounts("paid 7,850.00", "") == []
    for signed in ("USD 303588.57", "303,588.57 USD", "$303,588.57", "303588.57 dollars"):  # the currency belongs to the amount
        facts = [f for f in StatementReader(currency="GBP").read(signed, 0, len(signed)) if f.kind == "MONEY"]
        assert [(f.start, f.end, f.currency) for f in facts] == [(0, len(signed), "USD")]
    assert amounts("about 84.25 percent, 12.50%, at 10.30 a.m., 7,850", "GBP") == []


EXAMPLE = Path(__file__).parents[1] / "web" / "example"  # what the public page opens with


@pytest.mark.parametrize(("true", "twin"), [
    ("Mr. Smith made 28 cash deposits totaling $263,450.", "Mr. Smith made 27 cash deposits totaling $263,450."),
    ("Mr. Smith wired funds to offshore accounts.", "Mr. Smith wired $300,000 to offshore accounts."),
    ("He initiated 5 wire transfers totaling $145,000 to accounts at XYZ Bank in the Cayman Islands, account holder 'ABC Enterprises Ltd.'",
     "He initiated 5 wire transfers totaling $145,000 to accounts at XYZ Bank in the Cayman Islands, account holder 'Global Trust Company.'"),
    ("International Finance Bank, Nassau, Bahamas (3 wires, $75,000)", "International Finance Bank, Nassau, Panama (3 wires, $75,000)"),
    ("International Finance Bank, Nassau, Bahamas (3 wires, $75,000)", "International Finance Bank, Georgetown, Bahamas (3 wires, $75,000)"),
    ("International Finance Bank, Nassau, Bahamas (3 wires, $75,000)", "International Finance Bank, Nassau, Bahamas (3 wires, $85,000)"),
    ("Downtown Branch: 9 deposits", "Downtown Branch: 8 deposits"),
    ("Wire transfers were sent to:", "Checks were sent to:"),
])
def test_forms_of_fincens_own_sample(true: str, twin: str) -> None:
    records = Records(read_statement(EXAMPLE / "statement.csv").ledger)
    assert check_text(true, records).verdict == "MATCHES"
    assert check_text(twin, records).verdict != "MATCHES"


def test_an_address_in_brackets_leaves_the_rest_to_be_compared() -> None:
    records = Records(read_statement(EXAMPLE / "statement.csv").ledger)
    right, wrong = (check_text(f"Westside Branch (456 Oak Ave, Westtown, ST): {n} deposits", records).statements[0] for n in (6, 7))
    assert (right.status, wrong.status) == ("NEEDS_A_PERSON", "CONTRADICTS")  # nobody compared the address, so it is never green
    assert "Oak Ave" in right.reason and right.confirmed


def test_the_example_on_the_public_page_shows_each_mistake_once() -> None:
    """FinCEN's sample miscounts April's deposits, and sends all nine wires to one bank. The list of wires itself is right."""
    result = check_report((EXAMPLE / "report.txt").read_text(encoding="utf-8"), read_statement(EXAMPLE / "statement.csv").ledger)
    assert [s.number for s in result.statements if s.status == "CONTRADICTS"] == [1, 5, 9]
    assert [s.number for s in result.statements if s.status == "MATCHES"] == [7, 8, 10, 11, 12, 13]


def test_what_was_judged_before_is_judged_the_same_way() -> None:
    """Typing changes one sentence, and the others are not judged again. Nobody may see a difference."""
    for name in ("case6", "exam_b6", "own9", "exam_f5"):
        ledger, sentences = _labelled(name)
        kept = Records(ledger)
        text = " ".join(s for _, s in sentences)
        dice = random.Random(5)
        for _ in range(6):
            at = dice.randrange(len(text))
            text = dice.choice((text[:at] + dice.choice("0123456789 ,.") + text[at + 1 :], text[at:] + " " + text[:at], "On June 3, 2021, " + text, text.replace(".", ".\n- ", 1), text[: at + 40]))
            assert check_text(text, kept) == check_text(text, Records(ledger))
        assert kept.judged


def test_an_edit_costs_one_sentence() -> None:
    ledger, sentences = _labelled("exam_b6")
    records = Records(ledger)
    text = " ".join(s for _, s in sentences)
    check_text(text, records)
    before = len(records.judged)
    check_text(text + " No wires were sent.", records)
    assert len(records.judged) == before + 1


def test_the_same_words_in_another_year_are_judged_anew() -> None:
    records = Records(read_statement("Date,Description,Amount\n2023-06-03,CASH DEPOSIT,500\n2024-06-03,CASH DEPOSIT,700\n").ledger)
    first, second = (check_text(f"The review covers {year}.\n\nOn June 3, $500 in cash was deposited.", records).statements[1].status for year in ("January 2, 2023", "January 2, 2024"))
    assert (first, second) == ("MATCHES", "CONTRADICTS")


SIX = "06/03 $9,800; 06/04 $9,800; 06/09 $9,300; 06/10 $9,800; 06/11 $9,800; and 06/12 $9,800."
SIX_IN_JUNE = f"Structured cash deposits conducted in June 2003 were as follows: {SIX}"


@pytest.mark.parametrize("report", [
    f"{SIX_IN_JUNE} In total, seven cash deposits were made in June 2003.",
    f"Cash deposits in June 2003 were as follows: {SIX} In total, seven cash deposits were made in June 2003, totaling $58,300.",
    f"The cash deposits were as follows: {SIX} In total, seven cash deposits were made.",
    "Cash deposits in June 2003 were as follows:\n- 06/03 $9,800\n- 06/04 $9,800\n- 06/09 $9,300\n- 06/10 cash deposit of $9,800\n\nIn all, five cash deposits were made in June 2003.",
    "Cash deposits in June 2003 were as follows: $9,800 on June 3; $9,800 on June 4; and $9,300 on June 9. In total, four cash deposits were made in June 2003.",
])
def test_six_are_listed_and_seven_are_counted(report: str) -> None:
    last = check_text(report, None).statements[-1]
    assert last.status == "CONTRADICTS" and [p.code for p in last.problems] == ["LISTED_OTHERWISE"]


@pytest.mark.parametrize("report", [
    f"{SIX_IN_JUNE} In total, six cash deposits were made in June 2003.",
    # The list is narrower than the count.
    *(f"{which} in June 2003 were as follows: {SIX} In total, seven cash deposits were made in June 2003." for which in ("Cash deposits at Elmwood", "Suspicious cash deposits", "Large cash deposits", "Cash deposits over $9,000")),
    f"Deposits of cash in June 2003 were as follows: {SIX} In total, seven deposits were made in June 2003.",
    f"Cash deposits in June 2003 included the following: {SIX} In total, seven cash deposits were made in June 2003.",
    "Cash deposits in June 2003 were as follows: 06/03 $9,800; 06/04 two deposits of $9,800; 06/09 $9,300. In total, four cash deposits were made in June 2003.",
    f"Cash deposits in June 2003 were as follows: {SIX} Cash deposits in June 2003 were as follows: 06/20 $9,000; 06/21 $9,000. In total, eight cash deposits were made in June 2003.",
    # The count is about something else, or not exact.
    *(f"{SIX_IN_JUNE} {count}" for count in (
        "In total, seven cash deposits were made in July 2003.", "In total, seven cash deposits were made in June and July 2003.", "In total, seven cash deposits were made.", "Another seven cash deposits were made in June 2003.",
        "At least seven cash deposits were made in June 2003.", "More than five cash deposits were made in June 2003.", "About seven cash deposits were made in June 2003.", "Seven cash deposits were made at Elmwood in June 2003.",
        "In total, seven check deposits were made in June 2003.", "John Doe's brother made seven cash deposits in June 2003.", "Seven cash deposits of $9,800 were made in June 2003.",
    )),
])
def test_a_list_and_a_count_that_can_both_be_true(report: str) -> None:
    assert not any(s.problems for s in check_text(report, None).statements)


def test_the_records_decide_how_many_there_were() -> None:
    """With records, the reason comes from them. When they show seven, the count is right and the list left one out."""
    days = {3: 9800, 4: 9800, 9: 9300, 10: 9800, 11: 9800, 12: 9800}
    said = f"{SIX_IN_JUNE} In total, seven cash deposits were made in June 2003."

    def account(more: dict[int, int], month: int = 6) -> Records:
        rows = "\n".join(f"2003-{month:02}-{day:02},CASH DEPOSIT,{amount}.00" for day, amount in sorted((days | more).items()))
        return Records(read_statement(f"Date,Description,Deposits\n2003-{month:02}-01,CASH WITHDRAWAL,0.00\n{rows}\n2003-{month:02}-30,CHECK DEPOSIT,50.00\n").ledger)

    six = check_text(said, account({})).statements[-1]
    assert six.status == "CONTRADICTS" and [p.code for p in six.problems] == ["COUNT_DIFFERS"]
    assert check_text(said, account({20: 9000})).statements[-1].status == "MATCHES"
    other = check_text(said, account({}, month=9)).statements[-1]  # records of another month cannot settle it, and the report still contradicts itself
    assert other.status == "CONTRADICTS" and [p.code for p in other.problems] == ["LISTED_OTHERWISE"]
