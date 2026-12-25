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


TWO = "On February 1, 2024, there was a cash deposit of $8,900. On February 5, 2024, there was a cash deposit of $9,200."


@pytest.mark.parametrize(("follows", "right", "wrong"), [
    ("They totaled {}.", "$18,100", "$18,200"), ("Together they came to {}.", "$18,100", "$263,450"), ("Combined, they came to {}.", "$18,100", "$18,200"), ("The largest was {}.", "$9,200", "$9,900"),
    ("The first was for {}.", "$8,900", "$9,200"), ("The first was for $8,900 and the second for {}.", "$9,200", "$9,300"), ("The first cash deposit was for $8,900 and the second for {}.", "$9,200", "$9,300"),
    ("The last of them, on February 5, 2024, was for {}.", "$9,200", "$9,300"), ("Both were under {}.", "$9,300", "$9,000"), ("Each of them was for less than {}.", "$9,300", "$9,000"),
    ("The larger of the two was for {}.", "$9,200", "$8,900"), ("Seven days later, {} was deposited in cash.", "$9,100", "$9,900"), ("On the day after the first deposit, {} was withdrawn.", "", "$9,900"),
])
def test_words_that_stand_for_what_was_said_before(follows: str, right: str, wrong: str) -> None:
    if right:
        assert last(f"{TWO} {follows.format(right)}").status == "MATCHES"
    assert last(f"{TWO} {follows.format(wrong)}").status != "MATCHES"


def test_a_wrong_sentence_about_the_right_deposits_still_names_them() -> None:
    assert [s.status for s in check_text(f"{TWO} They totaled $18,200. The largest was $9,800. The largest was $9,200.", RECORDS).statements[2:]] == ["CONTRADICTS", "CONTRADICTS", "MATCHES"]


@pytest.mark.parametrize("compares", ["These were the only cash deposits.", "They were the largest cash deposits on the account.", "These cash deposits made up 7 percent of all cash deposits.", "They were the first cash deposits on the account."])
def test_what_is_compared_with_the_rest_is_never_judged_on_itself(compares: str) -> None:
    assert last(f"{TWO} {compares}").status == "NEEDS_A_PERSON"


def test_the_company_may_be_the_one_just_named() -> None:
    assert last("Nine wires were sent, three of them to International Finance Bank. The company received $75,000 from the account.").status == "NEEDS_A_PERSON"


def test_a_tie_for_the_largest_at_two_branches_is_open() -> None:
    """Three deposits of $9,900, two of them at Downtown."""
    tied = {r.place for r in RECORDS.rows if r.kind == "cash_deposit" and r.amount == 9900}
    assert len(tied) > 1
    assert last("The largest cash deposit was made at the Downtown branch.").status == "NEEDS_A_PERSON"


def test_the_only_one_is_the_only_one() -> None:
    """Two wires were over $30,000. "The only wire over $30,000 was sent to Global Trust Company." was green."""
    assert last("The only wire over $31,000 was sent to Global Trust Company.").status == "MATCHES"
    assert last("The only wire of more than $30,000 was sent to Global Trust Company.").status == "CONTRADICTS"
    assert last("The only wire over $30,000 was sent on April 5, 2024.").status == "CONTRADICTS"
    assert last("The only wire was sent to Global Trust Company.").status == "CONTRADICTS"
    assert last("From April 1 to April 10, 2024, the only wire was sent to Global Trust Company.").status == "MATCHES"


def test_a_combined_sum_is_that_of_both_clauses() -> None:
    assert last(f"{TWO} The first was for $8,900 and the second for $9,200, a combined $18,100.").status == "MATCHES"
    assert last(f"{TWO} The first was for $8,900 and the second for $9,200, a combined $18,200.").status == "CONTRADICTS"
    assert last("Cash deposits totaled $263,450 and wires totaled $255,000, a combined $518,540.").status == "CONTRADICTS"


def test_a_difference_is_that_of_the_two_sums() -> None:
    sums = "Cash deposits totaled $263,450 and wires totaled $255,000, a difference of {}."
    assert last(sums.format("$8,450")).status == "MATCHES"
    assert last(sums.format("$8,540")).status == "CONTRADICTS"


def test_a_further_four_are_four() -> None:
    """ "While in April the customer made a further four cash deposits" was green with three. It only asked for one more."""
    said = "In February 2024, Mr. Smith made 9 cash deposits, while in March 2024 he made a further {} cash deposits."
    assert last(said.format("10")).status == "MATCHES"
    assert last(said.format("eleven")).status == "CONTRADICTS"
    assert last(said.format("four")).status == "CONTRADICTS"


@pytest.mark.parametrize("opening", ["On February 13, 2024, one day after a $9,100 cash deposit,", "One day after a $9,100 cash deposit,", "One day after a cash deposit of $9,100,", "One day after a $9,100 cash deposit", "Following a $9,100 cash deposit on February 12, 2024,"])
def test_the_verb_after_an_opening_is_not_swallowed(opening: str) -> None:
    """$27,000 went out the day after. "..., the customer received a $27,000 wire" was green, as if it spoke of "a deposit the customer received"."""
    assert last(f"{opening} the customer sent a $27,000 wire.").status == "MATCHES"
    for wrong in ("received a $27,000 wire.", "received $27,000 by wire.", "received a $27,000 wire from XYZ Bank.", "received by wire $27,000."):
        assert last(f"{opening} the customer {wrong}").status != "MATCHES"


def test_a_reading_that_cannot_be_meant_excuses_nothing() -> None:
    """ "The nine wires" was also read as "those nine", of which nothing had been said. So no wrong total of theirs was ever red."""
    for says, right, wrong in (("totaled {}", "$255,000", "$256,000"), ("averaged {}", "$28,333.33", "$29,333.33"), ("ranged from $24,000 to {}", "$35,000", "$36,000")):
        assert last(f"The nine wires {says.format(right)}.").status == "MATCHES"
        assert last(f"The nine wires {says.format(wrong)}.").status == "CONTRADICTS"
    assert last("Those nine totaled $256,000.").status == "NEEDS_A_PERSON"


def test_what_two_named_deposits_brought_in_is_their_sum() -> None:
    said = "The $8,900 deposited on February 1, 2024 and the $9,200 deposited on February 5, 2024 brought {} into the account."
    assert last(said.format("$18,100")).status == "MATCHES"
    assert last(said.format("$18,200")).status == "CONTRADICTS"


def test_respectively_is_never_wrong_only_because_it_was_not_understood() -> None:
    said = "Cash deposits of $8,900 and $9,200 were made on February {} and February {}, 2024, respectively."
    assert last(said.format(1, 5)).status != "CONTRADICTS"
    assert last(said.format(5, 1)).status != "MATCHES"


def test_a_plain_country_column_is_that_of_the_other_side() -> None:
    raw = b"Date,Type,Counterparty,Country,DR/CR,Amount\n2021-07-06,WIRE,Drovane Motors GmbH,DE,CR,48500.00\n2021-07-28,WIRE,Quillon Holdings Ltd,HK,DR,34000.00\n"
    records = Records(read_records(raw).ledger)
    for sentence, status in (("Drovane Motors GmbH of Germany sent $48,500.", "MATCHES"), ("One wire was sent to Hong Kong.", "MATCHES"), ("One wire was sent to Germany.", "CONTRADICTS"), ("One wire was received from Germany.", "MATCHES")):
        assert check_text(sentence, records).verdict == status, sentence
