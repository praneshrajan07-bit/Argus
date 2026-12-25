"""A sentence means what it means after the one before it."""
from __future__ import annotations

from pathlib import Path

import pytest

from argus_verify.report_check import Statement, check_text
from argus_verify.report_files import read_records
from argus_verify.report_records import Records

RECORDS = Records(read_records(Path("web/example/statement.csv").read_bytes()).ledger)
ALL = "Mr. Smith made 28 cash deposits."  # $263,450 of $532,035.77 in all
MARCH = "In March 2024, there were 10 cash deposits."  # $93,750


def last(text: str) -> Statement:
    return check_text(text, RECORDS).statements[-1]


@pytest.mark.parametrize("follows", ["These transactions totaled {}.", "The transactions totaled {}.", "The total amount was {}.", "The total dollar amount was {}.", "Such transactions totaled {}."])
def test_the_total_is_that_of_the_deposits_just_named(follows: str) -> None:
    assert last(f"{ALL} {follows.format('$263,450')}").status == "MATCHES"
    everything = last(f"{ALL} {follows.format('$532,035.77')}")
    assert everything.status == "NEEDS_A_PERSON"
    assert "true of the whole account, but not of the transactions the report has just spoken of" in everything.reason
    assert last(f"{ALL} {follows.format('$263,540')}").status == "CONTRADICTS"


@pytest.mark.parametrize("gap", [" ", "\n\n", " The customer is a student. "])
def test_a_smaller_set_named_before_decides(gap: str) -> None:
    assert last(f"{MARCH}{gap}The cash deposits totaled $93,750.").status == "MATCHES"
    assert last(f"{MARCH}{gap}The cash deposits totaled $263,450.").status == "NEEDS_A_PERSON"
    assert last(f"{MARCH}{gap}The cash deposits totaled $93,570.").status == "CONTRADICTS"


def test_a_period_named_before_covers_an_undated_sentence() -> None:
    assert last("The review covered March 2024. There were 10 cash deposits.").status == "MATCHES"
    assert last("The review covered March 2024. There were 28 cash deposits.").status == "NEEDS_A_PERSON"
    assert last("The review covered March 2024. There were 11 cash deposits.").status == "CONTRADICTS"
    assert last("The review covered March 2024. Overall, there were 28 cash deposits.").status == "MATCHES"


def test_an_amount_of_nothing_in_particular_gets_no_mark() -> None:
    for amount in ("$532,035.77", "$263,450"):
        assert last(f"The total amount was {amount}.").status == "NEEDS_A_PERSON"


def test_an_open_sentence_before_leaves_it_open() -> None:
    """The words that could not be read may have made the set smaller."""
    before = "In March 2024 cash deposits were made by a nephew of the customer."
    assert last(f"{before} These cash deposits totaled $93,750.").status == "NEEDS_A_PERSON"
    assert last(f"{before} These cash deposits totaled $40,000.").status == "NEEDS_A_PERSON"
    assert last("In March 2024 frequent cash deposits were made. These cash deposits totaled $93,750.").status == "MATCHES"  # "frequent" takes none away


def test_single_events_told_one_after_the_other_make_a_set() -> None:
    two = "On February 1, 2024, there was a cash deposit of $8,900. On February 5, 2024, there was a cash deposit of $9,200."
    assert check_text(two, RECORDS).verdict == "MATCHES"
    assert last(f"{two} These deposits totaled $18,100.").status == "MATCHES"
    assert last(f"{two} These deposits totaled $18,200.").status == "CONTRADICTS"
    assert last(f"{two} These deposits totaled $276,900.").status == "NEEDS_A_PERSON"  # that is every deposit on file


def test_a_company_name_ends_a_sentence_before_a_count() -> None:
    text = "Two wires went to Orchid Bay Trading Co. 28 cash deposits were made. The check was paid to Kestrel Co. Three wires were sent."
    assert [s.text for s in check_text(text, RECORDS).statements] == ["Two wires went to Orchid Bay Trading Co.", "28 cash deposits were made.", "The check was paid to Kestrel Co.", "Three wires were sent."]
    assert len(check_text("The account of Kestrel Co. 2 Mill Road was opened in 2020.", RECORDS).statements) == 1


SUMMARY = """Between February 1, 2024 and April 30, 2024, Mr. Smith made frequent cash deposits:

- Total deposits: {}

- Total amount: {}

- Average deposit: {}

- Range: {}
"""


def test_a_summary_as_fincen_writes_it() -> None:
    right = check_text(SUMMARY.format("28 cash deposits", "$263,450", "$9,409", "$8,500 - $9,900"), RECORDS)
    assert [s.status for s in right.statements[1:]] == ["MATCHES"] * 4
    wrong = check_text(SUMMARY.format("27 cash deposits", "$263,540", "$9,309", "$8,600 - $9,900"), RECORDS)
    assert [s.status for s in wrong.statements[1:]] == ["CONTRADICTS"] * 4
    of_everything = check_text(SUMMARY.format("31", "$532,035.77", "$12,667.52", "$51.60 - $35,000"), RECORDS)
    assert "MATCHES" not in [s.status for s in of_everything.statements[1:]]


@pytest.mark.parametrize(("line", "right", "wrong"), [
    ("Total cash deposits: {}", "28", "27"), ("Total cash deposits: {}", "$263,450", "$263,540"), ("Number of wires: {}", "9", "10"), ("Average cash deposit: {}", "$9,409", "$9,309"),
    ("Cash deposit range: {}", "$8,500 - $9,900", "$8,500 - $9,800"), ("OUTGOING WIRES (Total: {})", "$255,000", "$256,000"), ("Wires to XYZ Bank: {}", "$145,000", "$146,000"),
    ("Outgoing wires: 9, totaling {}", "$255,000", "$265,000"), ("Outgoing wires: {}, totaling $255,000", "9", "8"),
])
def test_lines_of_a_summary(line: str, right: str, wrong: str) -> None:
    assert last(line.format(right)).status == "MATCHES"
    assert last(line.format(wrong)).status == "CONTRADICTS"


def test_the_ten_days_from_and_to_must_be_ten() -> None:
    """Found by changing one date: June 2 through June 12 are eleven days."""
    said = "9 cash deposits were made in the {} days from February 1, 2024 through February 28, 2024."
    assert last(said.format(28)).status == "MATCHES"
    assert last(said.format(30)).status != "MATCHES"
    assert last("Over the 13-week period, Mr. Smith made 28 cash deposits.").status == "MATCHES"
    assert last("Over the 5-week period, Mr. Smith made 28 cash deposits.").status == "CONTRADICTS"


def test_a_tie_for_the_largest_is_not_added_up() -> None:
    """Three deposits of $9,900 tie. "The largest cash deposit was $29,700." was green; random accounts found it."""
    for says in ("was {}", "totaled {}", "was in the amount of {}", "amounted to {}"):
        assert last(f"The largest cash deposit {says.format('$9,900')}.").status == "MATCHES"
        assert last(f"The largest cash deposit {says.format('$29,700')}.").status == "CONTRADICTS"
    assert last("The three largest cash deposits totaled $29,700.").status == "MATCHES"


def test_at_least_one_need_not_be_all() -> None:
    assert last("At least one cash deposit was over $9,000.").status == "MATCHES"
    assert last("More than one cash deposit was over $9,000.").status == "MATCHES"
    assert last("At least one cash deposit was over $9,900.").status == "CONTRADICTS"
    assert last("At least five cash deposits were over $9,800.").status == "CONTRADICTS"
