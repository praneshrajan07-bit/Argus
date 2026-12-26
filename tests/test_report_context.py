"""A sentence means what it means after the one before it."""
from __future__ import annotations

from pathlib import Path

import pytest

from argus_verify.report_check import Statement, check_text
from argus_verify.report_files import read_records
from argus_verify.report_records import Records
from scripts.score_report_check import score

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
    of_march = last("The review covered March 2024. There were 10 cash deposits.")  # it was green once, by the rule that made the seven sentences below green
    assert of_march.status == "NEEDS_A_PERSON" and "true of the dates the report has just spoken of, but not of the whole account" in of_march.reason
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


def test_every_one_of_these_points_back() -> None:
    raw = b"Date,Description,Withdrawals,Deposits\n2024-01-02,CASH DEPOSIT ELM BR,,9000.00\n2024-01-03,WIRE IN KESTREL ROW LLC,,41000.00\n2024-01-04,CASH DEPOSIT ELM BR,,9500.00\n2024-02-04,CASH DEPOSIT ELM BR,,12000.00\n"
    records = Records(read_records(raw).ledger)
    before = "In January 2024, two cash deposits were made."
    for says, status in (("Every one of these deposits was below $10,000.", "MATCHES"), ("Each of these deposits was below $9,200.", "CONTRADICTS"), ("None of these deposits exceeded $10,000.", "MATCHES")):
        assert check_text(f"{before} {says}", records).statements[-1].status == status, says


def test_the_three_are_the_three_just_named() -> None:
    before = "Three wires were sent to International Finance Bank."  # $75,000
    for says in ("The three wires totaled {}.", "Taken together, the three wires came to {}.", "Those three wires totaled {}.", "These three wires totaled {}."):
        assert last(f"{before} {says.format('$75,000')}").status == "MATCHES"
        assert last(f"{before} {says.format('$76,000')}").status == "CONTRADICTS"
    assert last(f"{before} The two wires totaled $51,000.").status == "NEEDS_A_PERSON"


def test_one_here_and_the_other_there() -> None:
    said = "Two cash deposits were made from February 1 to February 5, 2024, one for $8,900 and the other for {}."
    assert last(said.format("$9,200")).status == "MATCHES"
    assert last(said.format("$9,300")).status == "CONTRADICTS"


def test_the_first_two_and_the_last_one() -> None:
    before = "Three wires were sent to International Finance Bank."  # 25,000, 26,000, 24,000
    assert last(f"{before} The first two were for more than $24,500.").status == "MATCHES"
    assert last(f"{before} The last one was for $24,000.").status == "MATCHES"
    assert last(f"{before} The last one was for $26,000.").status != "MATCHES"
    assert last(f"{before} The two largest were for more than $25,500.").status != "MATCHES"


@pytest.mark.parametrize("says", [
    "The customer sent only one wire.", "In total the customer wired $27,000.", "In total, $27,000 was wired out.", "The customer made only one wire transfer to XYZ Bank.", "The total of all wires was $27,000.", "All wires totaled $27,000.",
    "There was only one wire.", "Wires totaled $27,000.", "There were no cash deposits.", "The only transaction was a wire of $27,000.",
])
def test_the_day_named_before_never_makes_a_sentence_about_the_account_green(says: str) -> None:
    """Found by a newcomer with their own report: after a sentence about one day, seven false sentences about the account were green."""
    assert last(f"On February 13, 2024, a wire of $27,000 was sent to XYZ Bank. {says}").status != "MATCHES"


def test_in_total_is_never_one_payment() -> None:
    assert last("In total the customer wired $145,000 to XYZ Bank.").status == "MATCHES"
    one = last("In total the customer wired $27,000 to XYZ Bank.")
    assert one.status == "CONTRADICTS" and "adding up to $145,000.00" in one.reason


def test_a_round_share_needs_every_meaning_of_the_word() -> None:
    """Of what this bank calls deposits, all are cash. Of all that came in, cash is two thirds."""
    raw = b"Date,Description,Withdrawals,Deposits\n2024-01-02,CASH DEPOSIT ELM BR,,8000.00\n2024-01-03,ACH CREDIT KESTREL ROW LLC,,4000.00\n2024-01-04,CHECK 101,500.00,\n"
    records = Records(read_records(raw).ledger)
    for sentence, status in (("More than 60 percent of all deposits were cash.", "MATCHES"), ("More than 90 percent of all deposits were cash.", "NEEDS_A_PERSON"), ("100 percent of all deposits were cash.", "NEEDS_A_PERSON")):
        assert check_text(sentence, records).verdict == status, sentence


def test_the_two_of_nine_are_not_wrong_for_want_of_incoming_ones() -> None:
    """Nine wires went out and none came in. "The two wires totaled $51,000" was red, because there were no incoming ones."""
    assert last("The two wires totaled $51,000.").status == "NEEDS_A_PERSON"


def test_a_day_named_before_does_not_hold_back_what_is_said_of_the_account() -> None:
    day = "On February 13, 2024, a wire of $27,000 was sent to XYZ Bank."
    for says in ("There were 28 cash deposits.", "Cash deposits totaled $263,450.", "Three of the wires were sent to International Finance Bank.", "Every cash deposit was below the $10,000 reporting threshold."):
        assert last(f"{day} {says}").status == "MATCHES"
    assert last("On February 14, 2024, the customer came to the bank. $9,200 was deposited in cash.").status == "NEEDS_A_PERSON"  # that was on February 5


def test_a_sentence_with_a_day_of_its_own_is_not_about_the_days_before() -> None:
    assert last(f"{TWO} The smallest cash deposit was $8,500 on February 8, 2024.").status == "MATCHES"


def test_only_the_real_threshold_is_known() -> None:
    assert last("Every cash deposit was below the $10,000 currency transaction reporting threshold.").status == "MATCHES"
    assert last("Every cash deposit was below the $12,000 reporting threshold.").status == "NEEDS_A_PERSON"


def test_as_many_branches_as_are_named() -> None:
    raw = b"Date,Description,Withdrawals,Deposits\n2024-01-02,CASH DEPOSIT EASTGATE BR,,8000.00\n2024-01-03,CASH DEPOSIT MILLBROOK BR,,4000.00\n2024-01-04,CASH DEPOSIT QUARRY ROAD BR,,900.00\n"
    records = Records(read_records(raw).ledger)
    said = "Three cash deposits were made. They were made at {} different branches: {}."
    for number, names, status in (("three", "Eastgate, Millbrook and Quarry Road", "MATCHES"), ("two", "Eastgate, Millbrook and Quarry Road", "CONTRADICTS"), ("two", "Eastgate and Millbrook", "CONTRADICTS")):
        assert check_text(said.format(number, names), records).statements[-1].status == status, names


def test_only_three_days_after_are_three() -> None:
    """The wire went out one day after the deposit. "Only three days after" was green, as if it said "at most"."""
    said = "On February 13, 2024, {} after a $9,100 cash deposit, a wire of $27,000 was sent."
    for words, status in (("only one day", "MATCHES"), ("just one day", "MATCHES"), ("one day", "MATCHES"), ("less than three days", "MATCHES"), ("only three days", "CONTRADICTS"), ("just two days", "CONTRADICTS")):
        assert last(said.format(words)).status == status, words


def test_the_date_in_an_opening_belongs_to_what_the_opening_tells() -> None:
    said = "One day after depositing $9,100 in cash on February {}, 2024, the customer wired $27,000 to XYZ Bank."
    assert last(said.format(12)).status == "MATCHES"
    assert last(said.format(13)).status != "MATCHES"


@pytest.mark.parametrize("name", sorted(p.stem for p in Path("tests/fixtures/report_paragraphs").glob("*.csv")))
def test_no_paragraph_is_marked_wrongly(name: str) -> None:
    """Never green for what a reader would call false in its paragraph, never red for what is true there."""
    folder = Path("tests/fixtures/report_paragraphs")
    assert score(folder / f"{name}.csv", folder / f"{name}.txt")[2] == []


def test_never_more_than_is_said_of_every_one() -> None:
    for sentence, status in (("The customer never wired more than $35,000.", "MATCHES"), ("The customer never wired more than $31,000.", "CONTRADICTS"), ("The customer never deposited more than $9,900 in cash.", "MATCHES"), ("The customer never deposited more than $9,800 in cash.", "CONTRADICTS")):
        assert last(sentence).status == status, sentence


BANK = Records(read_records(b"""Date,Description,Counterparty,Withdrawals,Deposits
2024-01-02,WIRE IN,Castlebray Holdings Ltd,,48000.00
2024-01-05,CASH DEPOSIT ELM BR,,,9000.00
2024-01-09,WIRE IN,Ostrova Marine GmbH,,61000.00
2024-01-11,WIRE OUT,Vespera Motors,30000.00,
2024-01-12,WIRE OUT,Vespera Motors,20000.00,
2024-01-19,WIRE OUT,Dellwood Imports Inc,17000.00,
2024-01-23,WIRE IN,Castlebray Holdings Ltd,,41000.00
""").ledger)


@pytest.mark.parametrize(("sentence", "status"), [
    ("The only credit that did not arrive by wire was for $9,000.", "MATCHES"), ("The only credit that was not a wire was a cash deposit of $9,000 on January 5, 2024.", "MATCHES"), ("The only credit that did not arrive by wire was for $9,100.", "CONTRADICTS"),
    ("The only outgoing wire that did not go to Vespera Motors was sent to Dellwood Imports Inc.", "MATCHES"), ("The only outgoing wire that did not go to Vespera Motors was for $20,000.", "CONTRADICTS"), ("The only outgoing wire that did not go to Dellwood Imports Inc was for $30,000.", "CONTRADICTS"),
    ("The incoming wires came from two companies: Castlebray Holdings Ltd and Ostrova Marine GmbH.", "MATCHES"), ("The incoming wires were sent by Castlebray Holdings Ltd and Ostrova Marine GmbH.", "MATCHES"), ("The incoming wires were sent by Castlebray Holdings Ltd.", "CONTRADICTS"),
    ("The incoming wires came from three companies: Castlebray Holdings Ltd and Ostrova Marine GmbH.", "CONTRADICTS"),
    ("Vespera Motors accounted for about 75 percent of all outgoing wires.", "MATCHES"), ("Vespera Motors accounted for about 60 percent of the dollar value of all outgoing wires.", "CONTRADICTS"),
])
def test_everyday_forms_that_came_up_in_several_exams(sentence: str, status: str) -> None:
    assert check_text(sentence, BANK).verdict == status


APP = Records(read_records(b"""ID,Datetime,Type,Status,Note,From,To,Amount (total),Amount (fee),Funding Source,Destination
1,2023-06-03T09:14:22,Payment,Complete,room,Corinne Vance,Tobiah Renwick,+ $450.00,,,Pocketline balance
2,2023-06-04T18:02:51,Standard Transfer,Complete,,Tobiah Renwick,,"- $1,050.00",,Pocketline balance,Fernhollow Credit Union *3306
3,2023-06-05T10:21:33,Payment,Complete,month,Priya Lowe,Tobiah Renwick,+ $875.00,,,Pocketline balance
4,2023-06-07T10:58:47,Instant Transfer,Complete,,Tobiah Renwick,,"- $1,700.00",$25.50,Pocketline balance,Saltmarsh Bank *7741
5,2023-06-08T10:58:47,Payment,Complete,help,Tobiah Renwick,Marisela Quint,- $300.00,,Pocketline balance,
""").ledger)


@pytest.mark.parametrize(("sentence", "status"), [
    ("Renwick made two bank transfers totaling $2,750.00.", "MATCHES"), ("Two bank transfers totaled $2,850.00.", "CONTRADICTS"), ("There were three bank transfers.", "CONTRADICTS"),
    ("Debits were more than twice the credits.", "MATCHES"), ("Debits were more than three times the credits.", "CONTRADICTS"), ("Bank transfers came to more than twice the amount of the credits.", "MATCHES"),
    ("Credits came to $1,325.00 and debits to $3,050.00.", "MATCHES"), ("Credits came to $1,325.00 and debits to $3,150.00.", "CONTRADICTS"),
])
def test_a_payment_app(sentence: str, status: str) -> None:
    assert check_text(sentence, APP).verdict == status


def test_the_bank_of_a_transfer_is_not_the_apps_own_balance() -> None:
    receivers = {str(APP.party_of(r, "to")).removeprefix("party:P-") for r in APP.rows if r.inflow is False}
    assert receivers == {"Fernhollow Credit Union *3306", "Saltmarsh Bank *7741", "Marisela Quint"}


def test_nobody_is_a_source_of_outgoing_funds() -> None:
    assert check_text("Castlebray Holdings Ltd was the largest source of incoming funds.", BANK).verdict == "MATCHES"
    assert check_text("Castlebray Holdings Ltd was the largest source of outgoing funds.", BANK).verdict == "NEEDS_A_PERSON"


@pytest.mark.parametrize(("follows", "status"), [
    ("The larger one was for $9,200.", "MATCHES"), ("The larger one was for $8,900.", "CONTRADICTS"), ("The smaller, for $8,900, was made on February 1, 2024.", "MATCHES"), ("The later one was for $9,200.", "MATCHES"),
    ("The later one was for $8,900.", "CONTRADICTS"),
])
def test_the_larger_and_the_later_of_two(follows: str, status: str) -> None:
    assert last(f"{TWO} {follows}").status == status


def test_some_of_them_went_here_and_one_there() -> None:
    before = "Three wires went out in January 2024."
    for says, status in (("Two went to Vespera Motors and one to Dellwood Imports Inc.", "MATCHES"), ("One went to Vespera Motors.", "NEEDS_A_PERSON"), ("Two went to Dellwood Imports Inc and one to Vespera Motors.", "CONTRADICTS")):
        assert check_text(f"{before} {says}", BANK).statements[-1].status in (status, "NEEDS_A_PERSON"), says


def test_a_street_ends_a_sentence() -> None:
    assert len(check_text("He withdrew $400 at Linden Ave. The customer made three withdrawals.", RECORDS).statements) == 2
    assert len(check_text("The branch at 12 Linden Ave. in Elmhurst was used.", RECORDS).statements) == 1


def test_the_review_period_as_a_whole() -> None:
    for lead in ("Over the review period as a whole,", "For the entire review period,", "Over the full review period,"):
        assert last(f"{lead} there were 28 cash deposits.").status == "MATCHES"
        assert last(f"{lead} there were 27 cash deposits.").status == "CONTRADICTS"


def test_a_cash_deposit_from_the_customer_came_in() -> None:
    assert last("The Downtown branch took in 28 cash deposits from the customer.").status == "CONTRADICTS"
    assert last("The bank took in 28 cash deposits from the customer.").status != "CONTRADICTS"
    assert last("There were 28 cash deposits from the customer.").status == "MATCHES"
