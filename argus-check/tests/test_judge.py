"""What the judge must never do, what it must do, and random sentences whose truth is known."""
from __future__ import annotations

from pathlib import Path

import pytest

from argus_check import judge
from tests import oracle
from tests.attacks import ATTACKS

HERE = Path(__file__).resolve().parent.parent
TABLE = (HERE / "examples" / "marlow.csv").read_text(encoding="utf-8")
REPORT = (HERE / "examples" / "marlow.md").read_text(encoding="utf-8")
WORDS = REPORT.split("## Words")[1]
ORDERS = """Order Date,Ship Date,Region,Product,Status,Quantity,Revenue
2025-01-06,2025-01-08,North,Desk,Shipped,2,$240.00
2025-01-09,2025-01-15,North,Desk Lamp,Returned,1,$35.50
2025-01-21,2025-02-02,East,Desk,Shipped,1,$120.00
2025-02-03,2025-02-05,North,Office Chair,Shipped,6,$900.00
2025-02-14,2025-02-20,West,Desk,Returned,2,$240.00
2025-02-27,2025-03-04,East,Bookcase,Shipped,3,$330.00
"""
ORDER_WORDS = """Dates: Order Date
Covers: January 1, 2025 to February 28, 2025
Orders: any row, amount in Revenue, verb "placed"
Returned orders: Status is "Returned", amount in Revenue"""


def status(sentence: str, table: str = TABLE, words: str = WORDS) -> str:
    found = judge.check(sentence, table, words).sentences
    assert len(found) == 1, found
    return found[0].status


# ── The language ─────────────────────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("form", judge.FORMS, ids=lambda f: f.example[:40])
def test_every_form_has_an_example_that_is_proven(form: judge.Form) -> None:
    about_orders = any(w in form.example for w in ("region", "Region", "orders"))
    if "month with" in form.example:
        assert status(form.example, words=WORDS.replace("April 14", "April 30")) == "PROVEN"
    elif "different customers" in form.example:
        assert status(form.example, "Name,Sales\n" + "".join(f"Customer {chr(65 + n % 12)},{n}\n" for n in range(30)), "Customers: each different Name") == "PROVEN"
    elif about_orders:
        table = "Region,Status,Revenue\n" + "North,Shipped,$421.35\n" * 97 + "North,Returned,$420.32\n" + "East,Shipped,$400.00\n" * 97 + "West,Shipped,$1.00\n" * 5
        assert status(form.example, table, 'Orders: any row, amount in Revenue') == "PROVEN", form.example
    else:
        assert status(form.example) == "PROVEN", form.example


def test_the_example_report() -> None:
    found = judge.check(REPORT, TABLE)
    assert found.counts == {"PROVEN": 18, "WRONG": 0, "PERSON": 3}
    assert found.left_out == () and found.by == "Description"


@pytest.mark.parametrize("sentence", [
    "There were 3 orders in the North region.", "Two orders had Status Returned.", "Every order had a Quantity of at least 1.", "No order had Quantity over 6.",
    "The North region had the most orders, 3.", "The North region had the highest total Revenue, $1,175.50.", "The total Revenue of orders in the East region was $450.00.",
    "There was one order with Ship Date in March 2025.", "By number, returned orders made up 33.3 percent of orders.", "In January 2025, there were 3 orders totaling $395.50.",
    "There were three orders with Product Desk.", "50 percent of the six orders had Product Desk.", "Four of the six orders had a Quantity under 3.", "The median Quantity of orders was 2.",
    "Of the 6 orders, three were placed in January 2025 and three in February 2025.",
])
def test_a_table_of_orders(sentence: str) -> None:
    assert status(sentence, ORDERS, ORDER_WORDS) == "PROVEN"


# ── What must never be proven ────────────────────────────────────────────────────────────────────────────────────

FALSE_OR_UNPROVABLE = """
There were not 20 cash deposits.
There were hardly 20 cash deposits.
It is false that there were 20 cash deposits.
There were 20 illegal cash deposits.
There were 20 cash deposits by a drug dealer.
There were 20 cash deposits, all of them illegal.
There were 20 cash deposits totaling $152,450 of drug money.
There were 20 cash deposits totaling $152,450, which the owner admitted.
There were 20 cash deposits totaling €152,450.
There were 20 cash deposits totaling $152,45.
There were 20 cash deposits totaling $152,450.01.
There were 2O cash deposits.
There were 20 cash deposits in 2024.
There were 20 cash deposits in 2025.
There were no cash deposits in 2026.
There were no cash deposits in January 2025.
There were 20 cash deposits; the bank closed the account.
There were 20 cash deposits and 5 outgoing wires to Iran.
Were there 20 cash deposits?
Every cash deposit was made at Station Plaza in March 2025.
Every incoming wire was sent to Pellin Row Holdings Ltd.
Every cash withdrawal was under $10,000.
Every cash withdrawal was made at Mill Pond.
No bank fee was charged by mistake.
The cash deposits were $8,050 on February 3 and $7,400 on February 6.
The outgoing wires to Quayside Freight FZE were $20,300 on February 14 and $15,000.
The outgoing wires to Quayside Freight FZE were $20,300 on February 14 and $20,300 on February 14.
Nine cash deposits were made at Station Plaza in March and seven at Larkspur Ave.
The largest cash deposit was $9,850 at Mill Pond.
The first cash deposit was $8,050 at Station Plaza.
The largest bank fee was $35 on February 14, 2025.
The Balance was never over $99,749.
In March 2025, the Balance was $79,089.76 at the end of April 14, 2025.
The Balance was $79,089.76 at the end of April 30, 2025.
By amount, cash deposits made up 86.8 percent of money out.
By number, cash deposits made up 86.8 percent of money in.
By amount, outgoing wires made up 59.7 percent of cash deposits.
Every outgoing wire was sent within 1 day after a cash deposit.
There were no outgoing wires to Quayside Frieght FZE.
There were no outgoing wires to Iran.
There were about 25 cash deposits.
Of the 20 cash deposits, nine were made at Station Plaza and seven at Larkspur Ave.
The number of cash deposits fell from 6 in February 2025 to 9 in March 2025.
The total of cash deposits rose from $66,750 in March 2025 to $44,550 in February 2025.
There were ~~5~~ 20 cash deposits.
<!-- There were 20 cash deposits. -->
There were 20 cash deposits [see note 4].
There were 20 cash deposits\u202e.
There were 20\x1fcash deposits.
27.3 percent of the money out was bank fees.
There were more checks than outgoing wires in February 2025.
30 percent of the cash deposits were made at Station Plaza in March 2025.
There were no cash deposits at Station Plaza, at Mill Pond.
The cash deposit on March 13, 2025 totaled $16,650.
The outgoing wire to Quayside Freight FZE totaled $35,300.
Between April 1 and April 14, 2025, the Balance was never under $60,000.
In April 2025, the lowest Balance was $65,651.40.
The total Balance was $1,962,354.60.
The average Balance was $41,752.23.
There were no cash deposits after April 14, 2025.
No cash deposit had a Date in May 2025.
The cash deposits were under $10,000.
The longest cash deposit was $9,850.
No cash deposit at Station Plaza over $9,900 was made in March 2025.
""".strip("\n").splitlines()


@pytest.mark.parametrize("sentence", FALSE_OR_UNPROVABLE)
def test_never_proven(sentence: str) -> None:
    try:
        assert all(s.status in ("WRONG", "PERSON") for s in judge.check(sentence, TABLE, WORDS).sentences)
    except judge.CannotRead:
        assert "<" in sentence or not sentence.isprintable()


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a[0])
def test_what_attackers_found(attack: tuple[str, str, str, str, str]) -> None:
    _, report, table, words, wanted = attack
    try:
        found = " ".join(s.status for s in judge.check(report, table, words).sentences)
    except judge.CannotRead:
        found = "REFUSED"
    assert found == wanted


REFUSED = [
    'Stolen deposits over $5: any row', 'No cash deposits: any row', 'Twenty deposits: any row', 'Deposits in March: any row', 'Rows: Description begins with "CASH"',
    'Cash deposits: Description begins with "CASH DEPOSIT", verb "stolen"', 'Cash deposits: Description begins with "CASH DEPOSIT", "not at" in Description',
    'Cash deposits (one: wire): Description begins with "CASH DEPOSIT"', 'Cash deposits: they are illegal', 'Cash deposits', 'Cash deposits: Nowhere is "X"', 'Cash deposits: Description begins with ""',
    'Cash deposits: any row, amount in Description', "Covers: March 1, 2025 to March 31, 2025", "Currency: dollars", "Dates: Description",
]


@pytest.mark.parametrize("line", REFUSED)
def test_a_definition_cannot_smuggle_in_a_claim(line: str) -> None:
    with pytest.raises(judge.CannotRead):
        judge.check("There were 20 cash deposits.", TABLE, line)


def test_a_name_with_two_owners_is_not_read() -> None:
    table = "Date,Description,Amount\n2025-01-02,CASH DEPOSIT STATION PLAZA,5\n2025-01-03,CASH DEPOSIT STATION ROAD,6\n"
    words = 'Cash deposits: Description begins with "CASH DEPOSIT", amount in Amount, "at" in Description'
    assert status("Two cash deposits were made at Station.", table, words) == "PERSON"
    assert status("One cash deposit was made at Station Road.", table, words) == "PROVEN"


def test_two_readings_that_disagree_go_to_a_person() -> None:
    table = "Date,Receiver,Note,Amount\n2025-01-02,Orvanta,Mirel,5\n2025-01-03,Mirel,Rent,6\n2025-01-04,Mirel,Food,7\n"
    words = 'Payments: any row, amount in Amount, "to" in Receiver, "to" in Note, verb "sent"'
    assert status("Two payments were sent to Mirel.", table, words) == "PERSON"
    assert status("One payment was sent to Orvanta.", table, words) == "PROVEN"


def test_time_behind_every_can_mean_two_things() -> None:
    """All of them in March, or all those of March? The second is true here, so the sentence may not be called wrong."""
    assert status("Every outgoing wire was sent to Ordell Textiles SRL in March 2025.") == "PERSON"
    assert status("In March 2025, every outgoing wire was sent to Ordell Textiles SRL.") == "PROVEN"


def test_a_name_followed_by_a_reference_is_read() -> None:
    table = "Date,Description,Amount\n2025-01-02,WIRE OUT ORVANTA LTD REF 88123,5\n2025-01-03,WIRE OUT ORVANTA LTD,6\n"
    assert status("Two wires were sent to Orvanta Ltd.", table, 'Wires: Description begins with "WIRE OUT", amount in Amount, "to" in Description, verb "sent"') == "PROVEN"


def test_whole_words() -> None:
    table = "Date,Description,Amount\n2025-01-02,CASH DEPOSIT,5\n2025-01-03,CASHIERS CHECK,6\n"
    assert status("There was 1 cash movement totaling 5.", table, 'Cash movements: Description contains "CASH", amount in Amount') == "PROVEN"


def test_negative_numbers_are_turned_around() -> None:
    table = "Date,Description,Amount\n2025-01-02,WIRE OUT,-5.00\n2025-01-03,WIRE OUT,-2.00\n2025-01-04,WIRE BACK,2.00\n"
    words = 'Outgoing wires: Description is "WIRE OUT", amount in minus Amount'
    assert status("There were 2 outgoing wires totaling 7.", table, words) == "PROVEN"
    assert status("The largest outgoing wire was 5.", table, words) == "PROVEN"
    for way in ("", "minus "):  # with money in and money out in one word, "over" and "largest" can mean two things
        mixed = f'Movements: Description contains "WIRE", amount in {way}Amount'
        assert {status(s, table, mixed) for s in ("There were 3 movements totaling 5.", "No movement was over 3.", "The largest movement was 5.")} == {"PERSON"}


def test_a_currency_the_table_does_not_name_has_to_be_stated() -> None:
    table, words = "Date,Sales\n2025-01-02,5.00\n2025-01-03,6.00\n", "Visits: any row, amount in Sales"
    assert status("There were 2 visits totaling $11.", table, words) == "PERSON"
    assert status("There were 2 visits totaling 11.", table, words) == "PROVEN"
    assert status("There were 2 visits totaling $11.", table, words + "\nCurrency: $") == "PROVEN"


def test_a_date_that_can_be_two_days_is_asked_about() -> None:
    table = "Date,Amount\n03/04/2025,5\n05/06/2025,6\n"
    asked = judge.check("There was one row on March 4, 2025.", table).sentences[0]
    assert asked.status == "PERSON" and "month first" in asked.why
    assert status("There was one row on March 4, 2025.", table, "Dates: month first") == "PROVEN"
    assert status("There was one row on April 3, 2025.", table, "Dates: day first") == "PROVEN"


# ── The other direction ──────────────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("gone", "label", "rows"), [
    ("There were three ATM withdrawals totaling $1,000. ", "ATM WITHDRAWAL", 3), ("There were six bank fees totaling $200. ", "WIRE FEE", 5),
    ("The only incoming wire was $18,500 from Pellin Row Holdings Ltd on March 27, 2025. ", "INCOMING WIRE PELLIN ROW HOLDINGS LTD", 1), ("There were three checks of $1,480 each. ", "CHECK", 3),
])
def test_what_a_report_leaves_out_is_told(gone: str, label: str, rows: int) -> None:
    assert gone in REPORT
    left = judge.check(REPORT.replace(gone, ""), TABLE).left_out
    assert (label, rows) in [(g.label, len(g.rows)) for g in left]


def test_one_sentence_about_everything_accounts_for_nothing() -> None:
    words = WORDS + '\n- Transactions: any row\n- Movements: Description is not empty'
    for sentence in ("There were 47 transactions.", "There were 47 movements.", "There were 46 movements after February 3, 2025."):
        found = judge.check(sentence, TABLE, words)
        assert found.sentences[0].status == "PROVEN" and sum(len(g.rows) for g in found.left_out) == 47


def test_a_table_without_kinds_is_accounted_for_by_its_total() -> None:
    table = "Day,Visitors\n2025-05-01,120\n2025-05-02,95\n2025-05-03,240\n"
    assert judge.check("There were 3 days totaling 455 visitors.", table, "Days: any row, amount in Visitors").left_out == ()
    assert len(judge.check("The highest Visitors was 240.", table).left_out[0].rows) == 3


def test_a_part_of_a_kind_does_not_account_for_the_rest() -> None:
    left = judge.check("Nine cash deposits were made at Station Plaza.", TABLE, WORDS).left_out
    assert ("CASH DEPOSIT", 11) in [(g.label, len(g.rows)) for g in left]


def test_no_text_is_passed_over() -> None:
    """Every character that is not a space belongs to a sentence, a title mark, a bullet or the words."""
    text = "# Title\n\nThere were 20 cash deposits. And more! | a | b |\n- one\n1. two\n> three\n```code```\n"
    pieces, words = judge.split_report(text)
    titles = [s.text for s in judge.check(text, TABLE, WORDS).sentences if s.status == "HEADING"]
    assert titles == ["Title"]
    covered = "".join(text[a:b] for a, b, _ in pieces)
    assert words == [] and all(part in covered for part in ("Title", "And more!", "| a | b |", "one", "two", "> three", "```code```"))


def test_the_reader_is_told_what_a_word_leaves_open() -> None:
    table = "Date,Description,Amount,Fee\n2025-03-01,CASH DEPOSIT,100.00,1.00\n2025-03-02,CASH DEPOSIT REVERSAL,100.00,2.00\n2025-03-02,WIRE,50.00,3.00\n"
    deposits, wires, others = judge.check("There were 2 cash deposits.", table, 'Cash deposits: Description begins with "CASH DEPOSIT", amount in Fee\nTransfers: Description is "WIRE", amount in Amount\nCashiers checks: Description begins with "CASHIERS"').words
    assert deposits.undone == ("CASH DEPOSIT REVERSAL",) and deposits.also == ("Amount: 200.00",) and deposits.own == ()
    assert wires.own == ("transfers",) and wires.undone == () and others.rows == 0


def test_the_few_filled_cells_of_a_column_are_shown() -> None:
    table = "Item,Fraud,Sales\n" + "".join(f"{'Pen' if n % 2 else 'Cup'},{'yes' if n in (3, 4) else ''},10\n" for n in range(40))
    found = judge.check("There were 40 orders totaling $400.", table, "Currency: $ in Sales\nOrders: any row, amount in Sales")
    assert "Fraud" in {s.column for s in found.silent} and ("Fraud", "yes", 2) in {(k.column, k.label, k.rows) for k in found.kinds}


def test_what_a_mark_rests_on_is_said() -> None:
    """Counting, choosing by a day, a verb and adding up take one thing for granted each. The table's own answer stands beside it."""
    table = "Date,Committee,Status,Cost\n2025-02-03,Finance,Took place,10\n2025-02-05,Parks,Cancelled,20\n2025-02-10,Finance,Took place,30\n2025-02-12,Parks,Took place,41\n"
    words = 'Currency: $\nMeetings: any row, amount in Cost, verb "held", "in" is Committee'
    found = {p.says: p.shown for p in judge.check("Two meetings were held in Parks. The meetings totaled $101. The first meeting was on February 3, 2025.", table, words).premises}
    assert found['The meetings were held, all 4 of them.'] == "Status says Took place (3) and Cancelled (1)."
    assert {'One row is one meeting, and each of them counts, whatever became of it.', '"Date" is the day of the meetings.', '"Cost" is what each meeting comes to, in $, and can be added up.', "What the table says is right and up to date. Nothing stands in it twice or by mistake, and nothing is missing, from February 3, 2025 to February 12, 2025. What was before or after, it does not say."} <= found.keys()
    own = judge.check("There were 4 orders.", "Order ID,Item\n1,Pen\n2,Cup\n3,Pen\n4,Pen\n", "Orders: any row").premises
    assert [p.says for p in own] == ["What the table says is right and up to date. Nothing stands in it twice or by mistake, and nothing is missing.",
                                     "Each order counts, whatever became of it."]  # that one row is one order the table shows itself


def test_patients_are_counted_by_their_names() -> None:
    table = "Date,Name,Reason\n2025-03-03,Ana Ruiz,Flu\n2025-03-05,Tom Beck,Flu\n2025-03-06,Ana Ruiz,Flu\n2025-03-07,Mia Cole,Cough\n2025-03-10,Ana Ruiz,Cough\n"
    words = 'Visits: any row\nFlu visits: Reason is "Flu"\nPatients: each different Name'
    assert status("There were three different patients.", table, words) == status("There were two different patients among the flu visits.", table, words) == "PROVEN"
    assert status("There were five different patients.", table, words) == "WRONG" and status("There were three patients.", table, words) == "PERSON"
    r = judge.check("There were three different patients.", table, words)
    assert r.premises[1].says == 'Names in "Name" are always written the same way, and one name is one patient.' and "Patients: each different Name" in r.settings
    with pytest.raises(judge.CannotRead, match="defined twice"):
        judge.check("x", table, words + "\nPatients: any row")


def test_two_deaths_among_many_are_named() -> None:
    table = "Site,Outcome\n" + "".join(f"{'North' if n < 24 else 'South'},{'Death' if n > 41 else 'Minor injury' if n in (1, 2, 30, 31, 32) else 'No harm'}\n" for n in range(44))
    for words, more in (("Incidents: any row", ""), ("Incidents: Outcome is not empty", ""), ('Incidents: any row\nInjuries: Outcome is "Minor injury"', " There were five injuries.")):
        r = judge.check("Of the 44 incidents, 24 were in the North site and 20 were in the South site." + more, table, words)
        assert any("Death" in s.holds for s in r.silent) or any(k.label == "Death" and not k.sentence for k in r.kinds), words


def test_a_shop_may_be_called_total() -> None:
    table = "Shop,Sales\nTotal Wine,10\nTotal Foods,25\nTotal Wine and More,31\nCorner,12\nTotal Bikes,40\n"
    assert status("There were five shops totaling $118.", table, "Currency: $ in Sales\nShops: any row, amount in Sales") == "PROVEN"


def test_a_group_that_hides_in_a_wider_one_is_named() -> None:
    """The report tells of heart and skin, and of the feet only as "adult visits". But two kinds of fees may share a word."""
    table = "Department,Wait\n" + "".join(f"{d},{n}\n" for d, n in [("Heart", 10), ("Heart", 20), ("Heart", 30), ("Skin", 5), ("Skin", 15), ("Children", 40), ("Children", 50), ("Feet", 25)])
    words = 'Child visits: Department is "Children", amount in Wait\nAdult visits: Department is not "Children", amount in Wait\nHeart visits: Department is "Heart", amount in Wait\nSkin visits: Department is "Skin", amount in Wait'
    report = "There were two child visits. There were six adult visits. The average heart visit was 20. The average skin visit was 10."
    assert [k.label for k in judge.check(report, table, words).kinds if k.passed] == ["Feet"]
    assert not [k for k in judge.check("There were two child visits. There were six adult visits.", table, words).kinds if k.passed]


def test_what_may_be_there_twice_is_named() -> None:
    table = "Invoice No,Item,Sales\n1,Pen,10\n2,Cup,20\n3,Pen,30\n3,Pen,30\n4,Cup,40\n5,Cup,50\n5,Pen,60\n6,Pen,5\n7,Pen,5\n8,Pen,5\n9,Pen,5\n10,Pen,5\n"
    notes = judge.check("There were 12 rows.", table).notes
    assert any(n.startswith("Rows 4 and 5 are the same in every cell. ") for n in notes) and "Invoice No 3 stands in rows 4 and 5, and 1 more come again." in notes
    assert not any("same in every cell" in n or "stands in rows" in n for n in judge.check("There were 47 rows.", TABLE).notes)


def test_lines_that_are_no_rows_are_named() -> None:
    table = "Bank of Nowhere\nAccount,123\nDate,Description,Amount\n2025-01-02,A,5\n2025-01-03,B,6\nClosing balance,11\n"
    with pytest.raises(judge.CannotRead, match="Not rows: 6"):
        judge.check("There were 2 rows.", table)
    notes = judge.check("There were 2 rows.", table, "Not rows: line 6").notes
    said = [n for n in notes if n.startswith("Line")]
    assert len(said) == 3 and "Closing balance 11" in said[2]


# ── Random sentences whose truth is worked out elsewhere ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("seed", range(4))
def test_random_sentences(seed: int) -> None:
    seen, mistakes, _ = oracle.run(seed, 5_000)
    assert not mistakes, "\n".join(mistakes[:5])
    assert seen["true", "PROVEN"] > 0.85 * (seen["true", "PROVEN"] + seen["true", "PERSON"])  # the rest is true, but can be read in more than one way
