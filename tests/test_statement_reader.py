"""Ordinary bank exports, read as they come, with one plain question where a file can be read two ways."""
from __future__ import annotations

from pathlib import Path

import pytest

from argus_verify.adapters.statement import StatementError, StatementQuestion, looks_like_statement, read_statement
from argus_verify.report_check import check_report, check_text
from argus_verify.report_command import _how_to_answer
from argus_verify.report_files import check_request
from argus_verify.report_records import Records

FIXTURES = Path(__file__).parent / "fixtures"


def _rows(text: str, **options: object) -> list[tuple[str, str, str, bool | None]]:
    records = Records(read_statement(text, **options).ledger)  # type: ignore[arg-type]
    return [(r.day.isoformat(), str(r.amount), r.kind, r.inflow) for r in records.rows]


@pytest.mark.parametrize("path", sorted((FIXTURES / "report_sentences").glob("*.csv")), ids=lambda p: p.stem)
def test_every_layout_is_read_without_a_question(path: Path) -> None:
    read = read_statement(path)
    assert read.rows_read >= 12
    assert {"date"} <= set(read.columns)
    records = Records(read.ledger)
    assert records.home_known
    assert sum(r.inflow is None and r.touches_home for r in records.rows) == 0  # every direction is known


def test_two_money_columns_and_a_balance_line() -> None:
    read = read_statement(FIXTURES / "newcomer" / "statement.csv")
    assert (read.rows_read, read.rows_skipped) == (12, ("Row 2 is a balance line, not a transaction.",))
    assert read.columns["out"] == "Withdrawals"


@pytest.mark.parametrize(("text", "expected"), [
    ("Date,Description,Amount\n2024-01-31,CASH DEPOSIT,500\n2024-02-01,CHECK 12,-20.50\n", [("2024-01-31", "500", "cash_deposit", True), ("2024-02-01", "20.5", "check", False)]),
    ("Date;Details;Debit;Credit\n31.01.2024;ATM WITHDRAWAL;1.200,50;\n", [("2024-01-31", "1200.5", "atm_withdrawal", False)]),
    ("Posted on\tMemo\tAmt\tDR/CR\n1/31/24\tWIRE FEE\t25.00\tDR\n2/1/24\tZELLE FROM ANN POE\t90\tCR\n", [("2024-01-31", "25", "fee", False), ("2024-02-01", "90", "p2p", True)]),
    ('"Jan 31, 2024",x\nDate,Description,Amount\n"Jan 31, 2024",VENMO CASHOUT,(40.00)\n', [("2024-01-31", "40", "p2p", False)]),
    ("Date,Description,Amount,Balance\n01/31/2024,OPENING BALANCE,,100.00\n01/31/2024,DEPOSIT,50.00,150.00\n02/01/2024,TRANSFER,30.00,120.00\n",
     [("2024-01-31", "50", "unknown", True), ("2024-02-01", "30", "book", False)]),
    ("Date,Description,Amount\n31 Jan 2024,CASH DEPOSIT,5\n20240201,CASH WITHDRAWAL,-6\n", [("2024-01-31", "5", "cash_deposit", True), ("2024-02-01", "6", "cash_withdrawal", False)]),
])
def test_ways_banks_write_amounts_and_dates(text: str, expected: list[tuple[str, str, str, bool | None]]) -> None:
    assert _rows(text) == expected


BANK_EXTRACT = """Acct,Acct Title,Value Dt,Dr/Cr,Amt (USD),Product,Counterparty,Cpty Country,Reference,Channel
X5520,VANTREIGHT MARINE INC,10-Jan-2022,CR,48500.00,WIRE IN,SOLVANE TRADING FZE,AE,INV 2201,SWIFT
X5520,VANTREIGHT MARINE INC,11-Jan-2022,DR,47000.00,WIRE OUT,TIDEWELL PAYROLL SERVICES,HK,FREIGHT 118,ONLINE
X5520,VANTREIGHT MARINE INC,14-Jan-2022,DR,3215.40,ACH DEBIT,BELISAR SHIPPING SA,PA,PAYROLL 01A,BATCH
X5520,VANTREIGHT MARINE INC,08-Mar-2022,DR,5000.00,CASH WITHDRAWAL,,,COUNTER,WHARF ROAD BR
"""


def test_a_column_says_how_the_money_moved_whatever_its_heading() -> None:
    """"Product" holds the method. "Channel: ONLINE" does not turn a wire into something unknown."""
    records = Records(read_statement(BANK_EXTRACT).ledger)
    assert [r.kind for r in records.rows] == ["wire", "wire", "ach", "cash_withdrawal"]
    assert records.rows[3].place == ("wharf", "road")


def test_the_other_sides_name_and_country_come_from_their_columns() -> None:
    records = Records(read_statement(BANK_EXTRACT).ledger)
    assert records.rows[1].other == ("tidewell", "payroll", "services")  # not cut to "tidewell", and no "FREIGHT 118" in front
    assert [r.country for r in records.rows] == ["AE", "HK", "PA", ""]
    assert check_text("Belisar Shipping SA in Panama was sent $3,215.40.", records).verdict == "MATCHES"
    assert check_text("Belisar Shipping SA in Cyprus was sent $3,215.40.", records).verdict == "CONTRADICTS"
    assert check_text("One wire was sent to Hong Kong.", records).verdict == "MATCHES"


@pytest.mark.parametrize("heading", ["Account Name", "ACCT_TITLE", "Customer", "Account Holder", "Member Name"])
def test_a_column_that_repeats_one_name_names_the_customer(heading: str) -> None:
    text = f"Date,{heading},Transaction Type,Description,Branch/Channel,Amount\n2024-01-02,ORSOLYA FENNIMORE,Wire Out,WIRE TO TAMSIN VALE LLC,Online,-900.00\n2024-01-03,ORSOLYA FENNIMORE,Cash Deposit,CASH DEPOSIT,Eastgate Branch,400.00\n"
    records = Records(read_statement(text).ledger)
    assert records.display["home"] == "ORSOLYA FENNIMORE"
    assert "fennimore" not in records.rows[0].words
    assert records.rows[0].place == () and records.rows[1].place == ("eastgate",)
    assert check_text("On January 2, 2024, Fennimore wired $900.00 to Tamsin Vale LLC.", records).verdict == "MATCHES"


def test_a_column_with_several_names_names_nobody() -> None:
    text = "Date,Customer Name,Description,Amount\n2024-01-02,ANN POE,CASH DEPOSIT,900.00\n2024-01-03,BEN ROE,CASH DEPOSIT,400.00\n2024-01-04,ANN POE,CHECK 12,-5.00\n"
    assert "statement_holder" not in read_statement(text).ledger.reconciliation


def test_a_table_of_transfers_takes_its_parties_from_the_columns() -> None:
    text = "sent_at,sender,recipient,amount,currency,type,sender_country,recipient_country,status\n2024-01-02T09:00:00Z,A Co,B Co,10,USD,WIRE,US,KY,Completed\n2024-01-03 10:30,B Co,A Co,4,EUR,ACH,KY,US,Failed\n2024-01-04,A Co,C Co,7,USD,ACH,US,US,Completed\n"
    read = read_statement(text)
    assert read.rows_read == 2
    assert read.rows_skipped == ('Row 3 did not go through: its status is "Failed".',)
    result = check_report("A Co sent one wire of $10 to B Co in the Cayman Islands on January 2, 2024.", read.ledger)
    assert result.verdict == "MATCHES"


def test_the_day_or_the_month_first() -> None:
    text = "Date,Description,Amount\n03/04/2024,CASH DEPOSIT,5\n"
    with pytest.raises(StatementQuestion) as asked:
        read_statement(text)
    assert asked.value.question == 'Does "03/04/2024" mean March 4 or April 3?'
    assert asked.value.option == "day_first"
    assert set(asked.value.choices.values()) == {"true", "false"}
    assert _rows(text, day_first=False)[0][0] == "2024-03-04"
    assert _rows(text, day_first=True)[0][0] == "2024-04-03"


def test_money_in_a_column_nobody_knows_is_asked_about_and_never_dropped() -> None:
    """Half the account could go missing in silence, and "no cash was deposited" would then be confirmed."""
    text = "Date,Description,Withdrawals,Lodged,Balance\n01/31/2024,CASH DEPOSIT,,500.00,600.00\n02/01/2024,CHECK 12,20.50,,579.50\n"
    with pytest.raises(StatementQuestion) as asked:
        read_statement(text)
    assert asked.value.question == 'The column "Lodged" holds amounts where the columns I know have none, first on row 2. What does it hold?'
    assert asked.value.option == "roles"
    assert asked.value.choices == {"Money coming in": "Lodged=in", "Money going out": "Lodged=out", "Neither: leave it out": "Lodged=ignore"}
    assert _rows(text, roles={"Lodged": "in"}) == [("2024-01-31", "500", "cash_deposit", True), ("2024-02-01", "20.5", "check", False)]
    assert read_statement(text, roles={"Lodged": "ignore"}).rows_skipped == ("Row 2 has no amount.",)


def test_only_positive_amounts_need_a_direction() -> None:
    text = "Date,Description,Amount\n01/31/2024,ACME LLC,5\n02/20/2024,NORTH SHOP,6\n"
    with pytest.raises(StatementQuestion) as asked:
        read_statement(text)
    assert asked.value.option == "positive_is"
    assert [r[3] for r in _rows(text, positive_is="out")] == [False, False]


@pytest.mark.parametrize(("raw", "says"), [
    (b"", "The file is empty."),
    (b"PK\x03\x04 anything", "This is an Excel file."),
    (b"%PDF-1.7", "This is a PDF."),
    (b"Date\x00,Amount", "This is not a text file."),
    (b"Name,Colour\nAnn,red\n", "I cannot tell which columns hold the date and the amount."),
    (b"Date,Description,Amount\n01/31/2024,CASH DEPOSIT,twelve\n", '"twelve" is not an amount I can read.'),
    (b"Date,Description,Amount\n02/30/2024,CASH DEPOSIT,-12\n", '"02/30/2024" is not a date.'),
    (b"Date,Description,Amount\nsoon,CASH DEPOSIT,-12\n", '"soon" is not a date I can read.'),
    (b"Date,Description,Amount\n01/31/2024,CASH DEPOSIT,-5\n31/01/2024,CASH DEPOSIT,-5\n", "Some dates put the day first"),
    (b"Date,Description,Debit,Credit\n01/31/2024,CASH DEPOSIT,5,6\n", "both a withdrawal and a deposit"),
    (b"Date,Description,Amount\n01/31/2024,NOTHING,\n", "no row with both a date and an amount"),
    (b"Account,Date,Description,Amount\n111,01/31/2024,CASH DEPOSIT,-5\n222,01/31/2024,CASH DEPOSIT,5\n", "This file holds 2 accounts."),
])
def test_what_cannot_be_read_is_said_in_plain_words(raw: bytes, says: str) -> None:
    with pytest.raises(StatementError) as refused:
        read_statement(raw)
    assert says in str(refused.value)


# ── Clock times ──

_TIMES = "Date,Time{zone},Type,From,To,Amount\n2024-01-02,09:14:22,Payment,Ann Poe,Bob Ray,+10.00\n2024-01-02,22:47:00,Payment,Ann Poe,Bob Ray,+20.00\n2024-01-05,08:00:00,Payment,Ann Poe,Bob Ray,+30.00\n"


@pytest.mark.parametrize(("zone", "sentence", "verdict"), [
    (" (UTC)", "On January 2, 2024, at 09:14 UTC, Ann Poe sent $10.00 to Bob Ray.", "MATCHES"),
    (" (UTC)", "On January 2, 2024, at 09:41 UTC, Ann Poe sent $10.00 to Bob Ray.", "CONTRADICTS"),
    (" (UTC)", "On January 2, 2024, at 9:14 a.m., Ann Poe sent $10.00 to Bob Ray.", "MATCHES"),  # the same minute, no zone named
    (" (UTC)", "On January 2, 2024, at 4:14 a.m., Ann Poe sent $10.00 to Bob Ray.", "NEEDS_A_PERSON"),  # perhaps another zone
    (" (UTC)", "On January 2, 2024, at 9:14 a.m. ET, Ann Poe sent $10.00 to Bob Ray.", "NEEDS_A_PERSON"),
    ("", "On January 2, 2024, at 10:47 p.m., Ann Poe sent $20.00 to Bob Ray.", "MATCHES"),
    ("", "On January 2, 2024, at 10:47 a.m., Ann Poe sent $20.00 to Bob Ray.", "CONTRADICTS"),
    ("", "On January 2, 2024, at 10:47 p.m. UTC, Ann Poe sent $20.00 to Bob Ray.", "NEEDS_A_PERSON"),
    (" (ET)", "On January 2, 2024, at 10:47 p.m. EST, Ann Poe sent $20.00 to Bob Ray.", "MATCHES"),
])
def test_a_time_in_a_column_of_its_own(zone: str, sentence: str, verdict: str) -> None:
    read = read_statement(_TIMES.format(zone=zone))
    assert read.columns["date"] == "Date"
    assert read.columns["time"] == f"Time{zone}"
    assert check_report(sentence, read.ledger, holder="Bob Ray").verdict == verdict


def test_a_file_without_times_has_none() -> None:
    """Midnight would be an invention: "at 12:00 a.m." must not agree with a file that prints only days."""
    records = Records(read_statement("Date,Type,From,To,Amount\n2024-01-02,Payment,Ann Poe,Bob Ray,+10.00\n2024-01-03,Payment,Ann Poe,Bob Ray,+20.00\n").ledger, holder="Bob Ray")
    assert {r.minute for r in records.rows} == {None}
    assert check_text("On January 2, 2024, at 12:00 a.m., Ann Poe sent $10.00 to Bob Ray.", records).verdict == "NEEDS_A_PERSON"


@pytest.mark.parametrize(("stamp", "minute"), [("01/31/2024 9:14 PM", 1274), ("Jan 31, 2024 9:14 PM", 1274), ("2024-01-31T21:14:00Z", 1274), ("31 Jan 2024 12:05 am", 5), ("2024-01-31", None), ("01/31/2024 25:99", None)])
def test_a_time_after_the_date(stamp: str, minute: int | None) -> None:
    records = Records(read_statement(f'Date,Description,Amount\n"{stamp}",CASH DEPOSIT,5.00\n2024-02-01,CASH WITHDRAWAL,-5.00\n').ledger)
    assert records.rows[0].minute == minute


# ── "Cash Out" ──


@pytest.mark.parametrize(("text", "kind"), [
    ("Date,Type,From,To,Amount\n2024-01-02,Cash Out,Bob Ray,Bank account ending 8092,-10.00\n2024-01-03,Payment,Ann Poe,Bob Ray,+20.00\n", "cash_out"),
    ("Date,Type,From,To,Amount\n2024-01-02,Cash Out,Bob Ray,Teller 4 Main Street Branch,-10.00\n2024-01-03,Payment,Ann Poe,Bob Ray,+20.00\n", "cash_withdrawal"),
    ("Date,Type,From,To,Amount\n2024-01-02,Cash Out,Bob Ray,,-10.00\n2024-01-03,Payment,Ann Poe,Bob Ray,+20.00\n", "unclear"),  # the file does not say which
    ("Date,Description,Amount\n2024-01-02,CASH OUT TELLER 04 MAIN ST BRANCH,-10.00\n", "cash_withdrawal"),
    ("Date,Description,Amount\n2024-01-02,CASHED OUT TO SAVINGS X4471,-10.00\n", "cash_out"),
    ("Date,Type,From,To,Amount\n2024-01-02,Withdrawal,Bob Ray,CASH,-10.00\n2024-01-03,Payment,Ann Poe,Bob Ray,+20.00\n", "cash_withdrawal"),
])
def test_a_payment_app_cash_out_is_a_transfer_and_a_tellers_is_cash(text: str, kind: str) -> None:
    records = Records(read_statement(text).ledger, holder="Bob Ray")
    assert records.rows[0].kind == kind
    said = check_text("There were no cash withdrawals from the account.", records).verdict
    assert said == {"cash_out": "MATCHES", "cash_withdrawal": "CONTRADICTS", "unclear": "NEEDS_A_PERSON"}[kind]


def test_marks_nobody_sees_are_no_part_of_a_name() -> None:
    text = "Date,From,To,Amount\n2024-01-02,Ann\u200b Poe,Ben\u202e Roe,90\n2024-01-03,Ann Poe,\ufeffBen Roe,10\n"
    records = Records(read_statement(text).ledger)
    assert {r.record_id for r in records.rows} == {"ROW-2", "ROW-3"}
    assert check_text("Ann Poe sent $90 to Ben Roe on January 2, 2024.", records).verdict == "MATCHES"


def test_encodings() -> None:
    text = "Date,Description,Amount\n01/31/2024,CAF\u00c9 DEPOSIT,-5\n"
    for raw in (text.encode("utf-16"), text.encode("cp1252"), text.encode("utf-8-sig")):
        assert read_statement(raw).rows_read == 1


def test_headings_of_a_credit_union_and_of_a_wire_log() -> None:
    read = read_statement("Member Name,LARKIN STREET TAQUERIA INC\nShare Account,*****6620\n\nTrans Date,Post Date,Description,Money Out ($),Money In ($),Balance ($)\n05/13/2021,05/13/2021,Deposit - Cash (Teller),,\"9,200.00\",\"12,327.64\"\n")
    assert (read.columns["out"], read.columns["in"], read.columns["balance"]) == ("Money Out ($)", "Money In ($)", "Balance ($)")
    assert (read.ledger.reconciliation["statement_holder"], read.ledger.reconciliation["statement_account"]) == ("LARKIN STREET TAQUERIA INC", "*****6620")
    read = read_statement("Value Date/Time (UTC),Ordering Party,Ordering Country,Beneficiary,Beneficiary Country,Amount (USD),Channel,Payment Reference\n2022-09-07 15:40,Oriel Bay Ltd,VG,Halberd LLC,US,95000.00,Wire,CAPITAL\n")
    assert (read.columns["country_from"], read.columns["country_to"], read.columns["description"]) == ("Ordering Country", "Beneficiary Country", "Payment Reference")


def test_headers() -> None:
    assert looks_like_statement(["TransDate", "Amt"])
    assert looks_like_statement(["Sent (ET)", "Amount USD"])
    assert not looks_like_statement(["Name", "Amount"])


SIGNED_BY_LETTER = """POST_DT,TRN_DESC,{heading},TRN_AMT
2019-08-05,COUNTER DEPOSIT,{c},500.00
2019-08-12,WIRE IN DOM ORIG: FERNWICK HOME GOODS INC,{c},48750.00
2019-08-13,WIRE OUT INTL BENE: LUSTRELL FABRICS LTD,{d},45000.00
"""


@pytest.mark.parametrize("heading", ["DC_IND", "D/C", "CR/DR FLAG", "WAY", "TRN_TYP"])
@pytest.mark.parametrize(("c", "d"), [("C", "D"), ("CR", "DR"), ("IN", "OUT"), ("Credit", "Debit")])
def test_a_column_of_two_letters_says_which_way_the_money_went(heading: str, c: str, d: str) -> None:
    """At one time "DC_IND" was unknown, and the question asked instead had no right answer."""
    ledger = read_statement(SIGNED_BY_LETTER.format(heading=heading, c=c, d=d)).ledger
    assert [row.inflow for row in sorted(Records(ledger).rows, key=lambda r: r.day)] == [True, True, False]


def test_the_question_says_what_to_do_when_no_answer_is_right() -> None:
    text = "Date,Details,Amount\n2019-08-05,FERNWICK,500.00\n2019-08-12,LUSTRELL,700.00\n"
    with pytest.raises(StatementQuestion) as asked:
        read_statement(text)
    assert "neither answer is right" in asked.value.otherwise
    assert "neither answer is right" in _how_to_answer(asked.value)
    assert "neither answer is right" in check_request({"report": "The customer received $500.", "records": text})["otherwise"]


def test_an_apps_own_export_belongs_to_the_name_on_every_payment() -> None:
    """The app names nobody when its owner moves money to a bank. The sign says which way it went."""
    head = "Datetime,Type,Note,From,To,Amount (total),Destination\n"
    rows = ["2023-06-01T09:00:00,Payment,rent,Imelda Varro,Corwin Thale,+ $85.00,", "2023-06-02T09:00:00,Payment,thx,Tobin Askew,Corwin Thale,+ $90.00,", "2023-06-03T09:00:00,Payment,merch,Corwin Thale,Lucan Threlkeld,- $20.00,",
            "2023-06-04T09:00:00,Instant Transfer,,,,- $100.00,Quillmere Bank Debit *4471"]
    records = Records(read_statement(head + "\n".join(rows) + "\n").ledger)
    assert [r.inflow for r in sorted(records.rows, key=lambda r: r.day)] == [True, True, False, False]
    # With two people on their own payments nobody can say whose transfer it was.
    other = [*rows, "2023-06-05T09:00:00,Payment,gift,Imelda Varro,Tobin Askew,+ $5.00,"]
    mixed = Records(read_statement(head + "\n".join(other) + "\n").ledger)
    assert next(r for r in mixed.rows if r.amount == 100).inflow is None
