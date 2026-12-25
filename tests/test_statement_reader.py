"""Ordinary bank exports, read as they come, with one plain question where a file can be read two ways."""
from __future__ import annotations

from pathlib import Path

import pytest

from argus_verify.adapters.statement import StatementError, StatementQuestion, looks_like_statement, read_statement
from argus_verify.report_check import check_report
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


def test_encodings() -> None:
    text = "Date,Description,Amount\n01/31/2024,CAF\u00c9 DEPOSIT,-5\n"
    for raw in (text.encode("utf-16"), text.encode("cp1252"), text.encode("utf-8-sig")):
        assert read_statement(raw).rows_read == 1


def test_headers() -> None:
    assert looks_like_statement(["TransDate", "Amt"])
    assert looks_like_statement(["Sent (ET)", "Amount USD"])
    assert not looks_like_statement(["Name", "Amount"])
