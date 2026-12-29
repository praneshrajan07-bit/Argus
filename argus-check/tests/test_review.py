"""What a fresh reviewer found, who was given the program and the texts about it and none of the reasons. One false proof, a page
that looked complete when it was not, and marks that said more than they knew. Each stays here as a test."""
from __future__ import annotations

import csv
import io
import re
import time
from pathlib import Path

import pytest

from argus_check import judge, page, writing
from argus_check.__main__ import CANNOT, OK, PERSON, main
from tests.test_around import shown

HERE = Path(__file__).resolve().parent
EXAMPLES, EXAM = HERE.parent / "examples", HERE / "exam"
REPORT, TABLE = [(EXAMPLES / f"marlow.{x}").read_text(encoding="utf-8") for x in ("md", "csv")]
IN_OUT = "Currency: £\nReceipts: Paid in is not empty, amount in Paid in\nPayments: Paid out is not empty, amount in Paid out"
HEAD = "Date,Description,Paid in,Paid out,Balance\n"
EARLY = ["2026-02-02,Fees,160.00,,848.00", "2026-02-05,Coach,,220.00,628.00", "2026-02-09,Fees,90.00,,718.00", "2026-02-12,Kit,,60.00,658.00", "2026-02-16,Fees,120.00,,778.00"]
GRANT, KIT = "2026-02-20,Grant,900.00,,1678.00", "2026-02-20,Kit order,,850.00,828.00"  # in this order, so the day ends with 828
SAME = ["2026-02-20,Gift,100.00,,878.00", "2026-02-20,Tea,,100.00,778.00", "2026-02-20,Cake,,100.00,678.00"]  # turned round, each step has the right size and the wrong sign


def file(*lines: str) -> str:
    return HEAD + "\n".join(lines) + "\n"


# a table, its words, and what each sentence has to get
CASES: list[tuple[str, str, str, tuple[tuple[str, str], ...]]] = [
    ("in the order in which things happened", file(*EARLY, GRANT, KIT), IN_OUT, (("The Balance was £828 at the end of February 20, 2026.", "PROVEN"), ("The Balance was £1,678 at the end of February 20, 2026.", "WRONG"))),
    ("newest first, all of it", file(KIT, GRANT, *EARLY[::-1]), IN_OUT, (("The Balance was £828 at the end of February 20, 2026.", "PROVEN"), ("The Balance was £1,678 at the end of February 20, 2026.", "WRONG"))),
    ("newest day first, each day from its beginning", file(GRANT, KIT, *EARLY[::-1]), IN_OUT, (("The Balance was £828 at the end of February 20, 2026.", "PERSON"), ("The Balance was £1,678 at the end of February 20, 2026.", "PERSON"))),
    ("oldest day first, each day from its end", file(*EARLY, KIT, GRANT), IN_OUT, (("The Balance was £828 at the end of February 20, 2026.", "PERSON"), ("The Balance was £1,678 at the end of February 20, 2026.", "PERSON"))),
    ("the right sizes and the wrong signs", file(*EARLY, *SAME[::-1]), IN_OUT, (("The Balance was £678 at the end of February 20, 2026.", "PERSON"), ("The Balance was £878 at the end of February 20, 2026.", "PERSON"))),
    ("a wire and a check of one size, turned round", file(*EARLY, "2026-02-20,Wire,120.00,,778.00", "2026-02-20,Check,,120.00,658.00"), IN_OUT,  # "it moves by what is paid out" fits both rows, and not the statement
     (("The Balance was £778 at the end of February 20, 2026.", "PERSON"), ("The Balance was £658 at the end of February 20, 2026.", "PERSON"))),
    ("one column with signs, newest first", "Date,Text,Amount,Balance\n2026-02-20,Kit order,-850.00,828.00\n2026-02-20,Grant,900.00,1678.00\n2026-02-16,Fees,120.00,778.00\n2026-02-12,Kit,-60.00,658.00\n",
     "Currency: £\nEntries: any row, amount in Amount", (("The Balance was £828 at the end of February 20, 2026.", "PROVEN"), ("The Balance was £1,678 at the end of February 20, 2026.", "WRONG"))),
    ("a debt that grows with what is spent", "Date,Text,Spent,Owed balance\n2026-02-12,Kit,60.00,660.00\n2026-02-16,Shoes,120.00,780.00\n2026-02-20,Tea,8.00,788.00\n2026-02-20,Cake,5.00,793.00\n",
     "Currency: £\nPurchases: any row, amount in Spent", (("The Owed balance was £793 at the end of February 20, 2026.", "PROVEN"), ("The Owed balance was £788 at the end of February 20, 2026.", "WRONG"))),
    ("invoice numbers in a column called Invoice", "Invoice,Date,Supplier,Amount,Status\n1041,2025-03-03,Acme Ltd,900.00,Paid\n1042,2025-03-05,Birch Paper,48.90,Paid\n1043,2025-03-07,Harcourt Consulting,2100.00,Paid\n1044,2025-03-10,Acme Ltd,310.00,Paid\n1045,2025-03-14,Cedar Books,75.50,Cancelled\n",
     "Currency: $\nInvoices: any row, amount in Amount", (("The average invoice was $686.88.", "PROVEN"), ("The average invoice was $1,043.", "WRONG"), ("The largest invoice was $2,100 on March 7, 2025.", "PROVEN"), ("The highest Invoice was 1045.", "PERSON"))),
    ("a column called TicketTotal", "TicketTotal,Opened,Agent\nT-1,2026-02-12,Ana\nT-2,2026-02-16,Ben\nT-3,2026-02-20,Ben\n", 'Dates: Opened\nTickets: any row, "by" is Agent, verb "opened"', (("There were three tickets.", "PROVEN"),)),
]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c[0])
def test_the_order_of_the_rows_is_known_or_asked(case: tuple[str, str, str, tuple[tuple[str, str], ...]]) -> None:
    _, table, words, said = case
    for sentence, status in said:
        assert [s.status for s in judge.check(sentence, table, words).sentences] == [status], sentence


CLUB = """Date,Payee,Category,Amount,Approved by
05/01/2026,Membership fees,Income,1240.00,
12/01/2026,Hall rental - St Mary's,Venue,-180.00,J. Ortiz
19/01/2026,Kestrel Sports Ltd,Equipment,-412.50,J. Ortiz
26/01/2026,Membership fees,Income,310.00,
02/02/2026,Hall rental - St Mary's,Venue,-180.00,J. Ortiz
09/02/2026,D. Hale reimbursement,Travel,-96.40,D. Hale
16/02/2026,Raffle takings,Income,227.00,
23/02/2026,D. Hale reimbursement,Travel,-148.75,D. Hale
02/03/2026,Hall rental - St Mary's,Venue,-195.00,J. Ortiz
09/03/2026,Kestrel Sports Ltd,Equipment,-88.00,J. Ortiz
16/03/2026,D. Hale reimbursement,Travel,-210.00,D. Hale
23/03/2026,Membership fees,Income,155.00,
30/03/2026,Insurance - Northgate,Insurance,-365.00,J. Ortiz
"""
CLUB_WORDS = "Currency: £\nDates: Date, day first\nReceipts: Amount is over 0, amount in Amount\nPayments: Amount is under 0, amount in minus Amount"


def test_rows_are_told_by_whatever_name_the_report_has_for_them() -> None:
    """The receipts are chosen by their sign, and the table calls the same rows Income."""
    words = CLUB_WORDS + "".join(f'\n{name}: Category is "{kind}", amount in minus Amount' for name, kind in (("Hall rentals", "Venue"), ("Equipment purchases", "Equipment"), ("Travel claims", "Travel"), ("Insurance payments", "Insurance")))
    r = judge.check("There were four receipts totaling £1,932. There were three hall rentals totaling £555, two equipment purchases totaling £500.50 and three travel claims totaling £455.15. The only insurance payment was £365 on March 30, 2026.", CLUB, words)
    assert r.counts["PROVEN"] == 3 and not r.left_out and not [k.label for k in r.kinds if k.passed and k.column == "Category"]
    assert [(k.called, k.sentence) for k in r.kinds if k.label == "Income"] == [("receipts", 1)]


def test_what_somebody_wrote_by_hand_stands_beside_the_count() -> None:
    parcels = "Delivery No,Date,Street,Remark\n84,2025-04-01,Oak Road,\n85,2025-04-01,Mill Lane,left with neighbour\n86,2025-04-02,High Street,\n87,2025-04-03,Station Road,nobody home - went back\n88,2025-04-04,Canal Street,signed by Ms Orr\n"
    r = judge.check("There were five deliveries.", parcels, "Deliveries: any row")
    assert any(p.says == "Each delivery counts, whatever became of it." and "nobody home - went back" in p.shown for p in r.premises)
    jobs = "Job,Street,What came of it\n54,Elm Street,done\n55,Bay Road,done - tap replaced\n56,Kings Way,done in two days\n57,Fern Close,customer called it off\n58,Quay Side,done - leak at the valve\n59,Long Acre,done with Mr Ray\n60,Mews,done - new pump\n"
    r = judge.check("There were seven jobs.", jobs, "Jobs: any row")
    assert any('What came of it says "customer called it off", ' in p.shown for p in r.premises)  # the odd one first


def payments() -> tuple[str, str]:
    """60 payments to 22 payees. One of them has 40 percent of the money, and the report names another."""
    small = "Alder Plumbing,Birch Print,Cedar Books,Dale Roofing,Elder Care,Finch Tools,Gorse Cabs,Hazel Paint,Iris Florist,Juniper Tea,Kite Signs,Larch Timber,Maple Audit,Nettle Seeds,Oak Joinery,Pine Glass,Quill Paper,Rowan Skips,Sage Catering,Thorn Fencing,Umber Clay".split(",")
    rows = [(small[i % len(small)], 200 + 7 * i) for i in range(52)] + [("Harcourt Consulting", 1600 + 10 * i) for i in range(8)]
    table = "Date,Payee,Amount\n" + "\n".join(f"2026-{1 + i // 28:02d}-{1 + i % 28:02d},{name},{size}.00" for i, (name, size) in enumerate(rows)) + "\n"
    alder = [size for name, size in rows if name == "Alder Plumbing"]
    return f"There were 60 payments totaling £{sum(x for _, x in rows):,}. There were {len(alder)} payments to Alder Plumbing totaling £{sum(alder):,}.", table


def test_who_got_most_of_the_money_is_named_or_missed() -> None:
    report, table = payments()
    r = judge.check(report, table, 'Currency: £\nPayments: any row, amount in Amount, "to" is Payee')
    assert r.counts["PROVEN"] == 2 and "Harcourt Consulting (40% of Amount) is not named." in writing.summary(r)
    assert "20 smaller names with " in "\n".join(writing._own_words(r))
    told = judge.check(report + " There were eight payments to Harcourt Consulting totaling £13,080.", table, 'Currency: £\nPayments: any row, amount in Amount, "to" is Payee')
    assert told.counts["PROVEN"] == 3 and "not named" not in writing.summary(told)


def without(report: str, *said: str) -> str:
    for x in said:
        assert x in report
        report = report.replace(x, "")
    return report


def test_that_wires_went_out_does_not_say_to_whom() -> None:
    quay, ordell = "The outgoing wires to Quayside Freight FZE were $20,300 on February 14 and $15,000 on February 28. ", "The outgoing wires to Ordell Textiles SRL were $18,200 on March 14, $16,900 on March 28 and $20,600 on April 11. "
    assert "not named" not in writing.summary(judge.check(REPORT, TABLE))
    assert "but OUTGOING WIRE ORDELL TEXTILES SRL (57% of Withdrawals) is not named." in writing.summary(judge.check(without(REPORT, ordell), TABLE))
    assert "OUTGOING WIRE ORDELL TEXTILES SRL (57% of Withdrawals) and OUTGOING WIRE QUAYSIDE FREIGHT FZE (36% of Withdrawals) are not named." in writing.summary(judge.check(without(REPORT, quay, ordell), TABLE))


def names(report: str, table: str) -> list[tuple[str, str, bool, bool]]:
    """Every name that the report says is taken out of it with all its sentences. What counts as a name is worked out here and not
    by the judge: a text of the table is named by a sentence that holds at least half of the words that no other text of its column
    has. Gives its column, the name, whether it has a tenth of the money, and whether the reader is shown it, or, when it is small,
    more than a lower number of proven sentences."""
    rows, whole, found = list(csv.DictReader(io.StringIO(table), delimiter=";" if table.split("\n")[0].count(";") > 2 else ",")), judge.check(report, table), []
    amounts = [c for c in rows[0] if re.search(rf"amount in (?:minus )?{re.escape(c)}(?!\w)", report)]

    def size(row: dict[str, str], column: str) -> float:
        return abs(float(re.sub(r"[^0-9.\-]", "", row[column]) or 0))

    def view(r: judge.Result) -> list[str]:
        return [*writing._own_words(r), *(f"{g.label} {len(g.rows)}" for g in r.left_out)]

    for column in rows[0]:
        texts = {row[column] for row in rows if re.search(r"[A-Za-z]{3}", row[column]) and not re.search(r"\b20\d\d\b", row[column])}  # but no dates
        plain = {text: {x for x in re.findall(r"[^\W\d_]{3,}", text.lower())} for text in texts}
        for text in sorted(texts):
            own = plain[text] - set().union(*(words for other, words in plain.items() if words != plain[text]))
            tells = [s for s in whole.sentences if s.status == "PROVEN" and own and 2 * len(own & set(re.findall(r"[^\W\d_]{3,}", s.text.lower()))) >= len(own)]
            if not tells or len(texts) < 2:
                continue
            less = report
            for s in sorted(tells, key=lambda s: -s.start):
                less = less[: s.start] + less[s.end :].lstrip(" ")
            r, at = judge.check(less, table), {i for i, row in enumerate(rows, 2) if plain.get(row[column]) == plain[text]}
            if any(x.rows and {row.number for row in x.rows} <= at for s in r.sentences for x in s.told):
                continue  # another sentence still tells it, in other words
            mine = [row for i, row in enumerate(rows, 2) if i in at]
            large = any(10 * sum(size(x, c) for x in mine) >= sum(size(x, c) for x in rows) > 0 for c in amounts)
            seen = view(r)
            label = " ".join(x for x in text.split() if not re.search(r"[0-9]", x))
            found.append((column, text, large, any(label in line and "told by its own name" not in line for line in seen) if large else seen != view(whole)))
    return found


@pytest.mark.parametrize("path", [*sorted(EXAM.glob("*.md")), *sorted(EXAMPLES.glob("*.md"))], ids=lambda p: p.stem)
def test_no_name_can_be_taken_out_unnoticed(path: Path) -> None:
    found = names(judge.clean(path.read_text(encoding="utf-8")), path.with_suffix(".csv").read_text(encoding="utf-8"))
    assert found and all(shown_ for *_, shown_ in found), [x for x in found if not x[-1]]


def test_the_program_never_says_that_a_report_is_finished() -> None:
    for name in ("marlow", "runs"):
        said = writing.in_words(judge.check((EXAMPLES / f"{name}.md").read_text(encoding="utf-8"), (EXAMPLES / f"{name}.csv").read_text(encoding="utf-8")))
        assert "That does not make the report complete." in said and "nothing left to repair" not in said


def test_the_exit_code_tells_that_somebody_is_not_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report, table = payments()
    words = '\n\n## Words\n\n- Currency: £\n- Payments: any row, amount in Amount, "to" is Payee\n'
    (tmp_path / "t.csv").write_text(table, encoding="utf-8")
    (tmp_path / "r.md").write_text(report + words, encoding="utf-8")
    assert main(["check", str(tmp_path / "r.md"), str(tmp_path / "t.csv")]) == PERSON
    (tmp_path / "r.md").write_text(report + " There were eight payments to Harcourt Consulting totaling £13,080." + words, encoding="utf-8")
    assert main(["check", str(tmp_path / "r.md"), str(tmp_path / "t.csv")]) == OK
    capsys.readouterr()


def test_faults_that_a_reviewer_planted_and_no_test_noticed() -> None:
    """60 faults at random places. Three of the five that got through are caught here. The other two sat in conditions that did nothing."""
    words = "Covers: January 1, 2025 to February 28, 2025\nCurrency: $\nPurchases: any row, amount in Spent"
    table = "Date,Spent,Balance\n2025-01-30,10.00,910.00\n2025-01-31,10.00,900.00\n2025-02-03,400.00,500.00\n2025-02-10,-400.00,900.00\n2025-02-12,200.00,700.00\n"
    said = {"In February 2025, the highest Balance was $900.": "PROVEN",  # what it was when February began is no more than that
            "The month with the most purchases was February 2025.": "PROVEN", "The month with the most purchases was 2025.": "PERSON",
            "In 2025, the month with the most purchases was February 2025.": "PERSON", "The month with the fewest purchases was June 2025.": "PERSON", "The month with the fewest purchases was November 2024.": "PERSON"}
    assert {x: [s.status for s in judge.check(x, table, words).sentences] for x in said} == {x: [status] for x, status in said.items()}
    more = {"In February 2025, the highest Balance was $900 on February 10, 2025.": table, "In February 2025, the lowest Balance was $300 on February 10, 2025.": "Date,Spent,Balance\n2025-01-31,10.00,300.00\n2025-02-03,-200.00,500.00\n2025-02-10,200.00,300.00\n"}
    assert [judge.check(x, y, words).sentences[0].status for x, y in more.items()] == ["PROVEN", "PROVEN"]  # it had been so before, and it is so again
    assert judge.check("In February 2025, the month with the most purchases was February 2025.", table, words).sentences[0].status == "PERSON"
    assert judge.check("The month with the most purchases was February 2025.", "Shop,Spent\nA,10.00\nB,20.00\n", "Currency: $\nPurchases: any row, amount in Spent").sentences[0].status == "PERSON"  # a table without days
    r = judge.check("The North region had the highest average Return rate, 9.", "Date,Region,Orders,Return rate\n2025-01-30,North,2,10\n2025-01-31,North,90,8\n2025-02-03,South,5,1\n2025-02-04,South,7,2\n", "Days: any row")
    assert r.counts["PROVEN"] == 1 and any(p.says == 'Every row counts once and for the same in "Return rate", and a plain average of it means something.' and "Orders goes from 2 to 90" in p.shown for p in r.premises), r.premises


def test_four_more_faults_at_random_places() -> None:
    """The same again with 60 others, after the repairs. 56 were noticed, and these are the rest."""
    cities = "City,Year,Sales,Cost\nCologne,2025,100,40\nBonn,2025,80,30\nRhineland,,180,70\nBerlin,2025,50,20\nPotsdam,2025,30,10\nCottbus,2025,20,5\n"
    with pytest.raises(judge.CannotRead, match="Line 4 looks like a sum"):  # that every row says 2025 does not number them
        judge.check("There were six cities totaling $460.", cities, "Currency: $ in Sales\nCities: any row, amount in Sales")
    orders = "Order,Date,Quarter,Revenue\nA1,2025-01-20,Q1 2025,10.00\nA2,2025-03-02,Q1 2025,20.00\nA3,2025-04-07,Q2 2025,30.00\nA4,2025-05-09,Q2 2025,40.00\n"
    assert [s.status for s in judge.check("In Q2 2025, there were two orders.", orders, 'Covers: January 1, 2025 to June 30, 2025\nCurrency: $\nOrders: any row, amount in Revenue').sentences] == ["PROVEN"]  # the column and the calendar agree
    vague = judge.check("None of the more than 10 cash deposits was over $10,000.", TABLE, REPORT.split("## Words")[1])
    assert vague.counts["PROVEN"] == 1 and sum(len(g.rows) for g in vague.left_out) == 47  # more than 10, when there are 20, tells of none
    wires = "Date,Type,Text,Amount\n2025-03-03,W,OUTGOING WIRE ACME,10.00\n2025-03-04,W,OUTGOING WIRE BIRCH,20.00\n2025-03-05,X,INCOMING WIRE CEDAR,30.00\n2025-03-06,C,CARD SHOP,5.00\n"
    assert judge.check("There were two wires totaling $30.", wires, 'Currency: $\nWires (wire): Type is "W", amount in Amount').words[0].near == ("INCOMING WIRE CEDAR",)  # a wire by the table's words that the report does not count


def test_four_times_the_rows_do_not_take_sixteen_times_as_long() -> None:
    """With many names and a balance they once did: 50 seconds for 50,000 rows, and 3 now."""
    def seconds(n: int) -> float:
        rows = [f"2025-{1 + i * 12 // n:02d}-{1 + i % 28:02d},Payee {chr(65 + i % 26)}{chr(97 + i * 7 % 25)},{'' if i % 2 else 100 + i % 90},{100 + i % 90 if i % 2 else ''},{5000 + i % 90}" for i in range(n)]
        began = time.perf_counter()
        judge.check("Every payment was under £1,000.", HEAD + "\n".join(sorted(rows)) + "\n", IN_OUT)
        return time.perf_counter() - began
    seconds(500)
    assert min(seconds(12_000), seconds(12_000)) < 9 * max(seconds(3_000), 0.05)


def test_a_workbook_is_no_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name, begins, what in (("book.xlsx", b"PK\x03\x04", "workbook"), ("old.xls", b"\xd0\xcf\x11\xe0", "workbook"), ("scan.pdf", b"%PDF-1.7", "PDF")):
        (tmp_path / name).write_bytes(begins + b"\x00\x01\x02 rows,and,commas\n1,2,3\n")
        assert main(["look", str(tmp_path / name)]) == CANNOT
        assert f"{name} is a {what}" in capsys.readouterr().err
    assert writing.text_of("Größe,Straße\n1,Süd\n".encode("cp1252"), "x.csv") == "Größe,Straße\n1,Süd\n" == writing.text_of("Größe,Straße\n1,Süd\n".encode("utf-16"), "x.csv")


def test_a_figure_that_nobody_checked_is_not_there_to_be_ticked(tmp_path: Path) -> None:
    prose = shown(page.make_page("# Finances\n\nThe club took in £1,777 and spent £688.90, leaving a surplus of £1,088.10. Fees were by far the largest source, at £1,550. Things went well.", CLUB, CLUB_WORDS), tmp_path)
    assert prose["verdict"].startswith("✓ 0 sentences proven✗ 0 wrong! 2 that nobody has checked? 1 for you to judge") and "left out" not in prose["verdict"]
    assert "Nobody has checked these: 2" in prose["unread"] and "surplus of £1,088.10" in prose["unread"] and "surplus" not in prose["yours"] and "Things went well." in prose["yours"]
    assert "This report was not written for this check. The program could read none of its 3 sentences." in prose["confirm"] and not prose["missing"]
    assert "These look like facts, and nobody has checked them:" in prose["saved"]
    good = shown(page.make_page(REPORT, TABLE), tmp_path)
    assert not good["unread"] and "was not written for this check" not in good["confirm"] and "nobody has checked" not in good["verdict"]
