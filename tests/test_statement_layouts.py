"""One account, written out the way different banks export it. What a report says of it is as true in one layout as in the next."""
from __future__ import annotations

import csv
import io
from collections.abc import Callable
from datetime import date
from itertools import accumulate

import pytest

from argus_verify.report_check import check_text
from argus_verify.report_files import read_records
from argus_verify.report_records import Records

HOLDER = "MARISOL QUENBY"
# day, how, the other side, branch, amount (out is negative), what the bank noted, country of the other side
ROWS: tuple[tuple[date, str, str, str, float, str, str], ...] = (
    (date(2023, 3, 1), "ach", "CORLEY DENTAL GROUP", "", 2150.40, "PAYROLL", "US"), (date(2023, 3, 3), "cash", "", "ELMHURST", 9200, "", ""), (date(2023, 3, 6), "cash", "", "HARBOR POINT", 9500, "", ""),
    (date(2023, 3, 7), "wire", "TREVANE IMPORTS LTD", "", -18000, "INVOICE 311", "HK"), (date(2023, 3, 9), "check", "OAKRIDGE PROPERTY MGMT", "", -1450, "1041", "US"), (date(2023, 3, 13), "cash", "", "ELMHURST", 8800, "", ""),
    (date(2023, 3, 14), "p2p", "DARIUS WEBB", "", 650, "", ""), (date(2023, 3, 15), "ach", "CORLEY DENTAL GROUP", "", 2150.40, "PAYROLL", "US"), (date(2023, 3, 16), "cash", "", "HARBOR POINT", 9700, "", ""),
    (date(2023, 3, 17), "wire", "TREVANE IMPORTS LTD", "", -20500, "INVOICE 318", "HK"), (date(2023, 3, 20), "atm", "", "ELMHURST", -400, "", ""), (date(2023, 3, 24), "wirein", "SOLWAY HOLDINGS LLC", "", 12000, "CONSULTING", "CY"),
    (date(2023, 3, 27), "card", "GREENLEAF MARKET", "", -84.17, "", ""), (date(2023, 3, 29), "wire", "KESTREL ROW SA", "", -11000, "INVOICE 402", "PA"), (date(2023, 4, 3), "check", "OAKRIDGE PROPERTY MGMT", "", -1450, "1042", "US"),
    (date(2023, 4, 5), "p2pout", "DARIUS WEBB", "", -300, "", ""),
)
BALANCES = tuple(accumulate((r[4] for r in ROWS), initial=1200.0))[1:]
KIND = {"ach": "ACH Credit", "cash": "Cash Deposit", "wire": "Wire Out", "wirein": "Wire In", "check": "Check Paid", "p2p": "Zelle Credit", "p2pout": "Zelle Debit", "atm": "ATM Withdrawal", "card": "POS Purchase"}

# (true, the same with one fact changed)
SENTENCES = (
    ("Between March 3 and March 16, 2023, four cash deposits totaling $37,200.00 were made at two branches.", "Between March 3 and March 16, 2023, five cash deposits totaling $37,200.00 were made at two branches."),
    ("Quenby made four cash deposits totaling $37,200.00.", "Quenby made four cash deposits totaling $37,300.00."),
    ("Cash deposits ranged from $8,800.00 to $9,700.00.", "Cash deposits ranged from $8,800.00 to $9,900.00."),
    ("Two of the four cash deposits were made at the Elmhurst branch.", "Three of the four cash deposits were made at the Elmhurst branch."),
    ("On March 6, 2023, $9,500.00 in cash was deposited at the Harbor Point branch.", "On March 6, 2023, $9,500.00 in cash was deposited at the Elmhurst branch."),
    ("Three outgoing wires totaling $49,500.00 were sent.", "Four outgoing wires totaling $49,500.00 were sent."),
    ("Two wires totaling $38,500.00 were sent to Trevane Imports Ltd.", "Two wires totaling $38,500.00 were received from Trevane Imports Ltd."),
    ("Trevane Imports Ltd received $18,000.00 on March 7, 2023 and $20,500.00 on March 17, 2023.", "Trevane Imports Ltd received $18,000.00 on March 7, 2023 and $20,500.00 on March 16, 2023."),
    ("On March 29, 2023, $11,000.00 was wired to Kestrel Row SA.", "On March 29, 2023, $11,000.00 was wired to Trevane Imports Ltd."),
    ("The largest outgoing wire was $20,500.00 on March 17, 2023.", "The largest outgoing wire was $18,000.00 on March 7, 2023."),
    ("One day after a $9,700.00 cash deposit, $20,500.00 was wired to Trevane Imports Ltd.", "One day after a $9,500.00 cash deposit, $20,500.00 was wired to Trevane Imports Ltd."),
    ("The account received one incoming wire of $12,000.00 from Solway Holdings LLC on March 24, 2023.", "The account received one incoming wire of $12,000.00 from Kestrel Row SA on March 24, 2023."),
    ("Corley Dental Group paid $2,150.40 twice.", "Corley Dental Group paid $2,150.40 three times."),
    ("Two checks totaling $2,900.00 were paid to Oakridge Property Mgmt.", "Two checks totaling $2,900.00 were received from Oakridge Property Mgmt."),
    ("Darius Webb sent $650.00 on March 14, 2023.", "Darius Webb sent $300.00 on March 14, 2023."),
    ("On April 5, 2023, $300.00 was sent to Darius Webb.", "On April 5, 2023, $300.00 was sent to Corley Dental Group."),
    ("There was one ATM withdrawal of $400.00 on March 20, 2023.", "There was one ATM withdrawal of $400.00 on March 21, 2023."),
    ("No cash was deposited after March 16, 2023.", "No cash was deposited after March 13, 2023."),
    ("Outgoing wires went to two recipients, Trevane Imports Ltd and Kestrel Row SA.", "Outgoing wires went to one recipient, Trevane Imports Ltd."),
    ("The account had 16 transactions between March 1 and April 5, 2023.", "The account had 15 transactions between March 1 and April 5, 2023."),
    ("Total credits were $54,150.80.", "Total credits were $53,150.80."),
)
NUMBERED = ("Checks 1041 and 1042 were each for $1,450.00.", "Checks 1041 and 1043 were each for $1,450.00.")


def _money(amount: float) -> str:
    return f"{abs(amount):,.2f}"


def _words(how: str, other: str, branch: str, note: str) -> str:
    return {
        "ach": f"ACH CREDIT {other} {note}", "cash": f"CASH DEPOSIT {branch} BR", "wire": f"WIRE OUT {other} {note}", "wirein": f"WIRE IN {other} {note}", "check": f"CHECK {note} {other}",
        "p2p": f"ZELLE FROM {other}", "p2pout": f"ZELLE TO {other}", "atm": f"ATM WITHDRAWAL {branch}", "card": f"POS PURCHASE {other}",
    }[how].strip()


def _written(rows: list[list[str]], delimiter: str = ",") -> bytes:
    out = io.StringIO()
    csv.writer(out, delimiter=delimiter, lineterminator="\n").writerows(rows)
    return out.getvalue().encode("utf-8")


def _two_money_columns() -> bytes:
    return _written([["Date", "Description", "Withdrawals", "Deposits", "Balance"], *([f"{d:%m/%d/%Y}", _words(k, o, b, n), _money(a) if a < 0 else "", _money(a) if a > 0 else "", _money(left)] for (d, k, o, b, a, n, _), left in zip(ROWS, BALANCES, strict=True))])


def _newest_first() -> bytes:
    return _written([["Posted Date", "Description", "Amount"], *([d.isoformat(), _words(k, o, b, n), f"{a:.2f}"] for d, k, o, b, a, n, _ in reversed(ROWS))])


def _dollar_signs() -> bytes:
    return _written([["Date", "Details", "Amount", "Running Balance"], *([f"{d:%b} {d.day}, {d.year}", _words(k, o, b, n), f"{'-' if a < 0 else ''}${_money(a)}", f"${_money(left)}"] for (d, k, o, b, a, n, _), left in zip(ROWS, BALANCES, strict=True))])


def _parentheses() -> bytes:
    return _written([["Transaction Date", "Transaction Description", "Amount (USD)"], *([f"{d:%m/%d/%Y}", _words(k, o, b, n), f"({_money(a)})" if a < 0 else _money(a)] for d, k, o, b, a, n, _ in ROWS)])


def _bank_employees_extract() -> bytes:
    return _written([["ACCT_NO", "ACCT_TITLE", "POST_DATE", "TRAN_TYPE", "DR_CR", "AMOUNT", "BRANCH", "COUNTERPARTY", "MEMO"],
                     *(["XXXX3307", HOLDER, d.isoformat(), KIND[k].upper(), "DR" if a < 0 else "CR", f"{abs(a):.2f}", b, o, f"CHK {n}" if k == "check" else n] for d, k, o, b, a, n, _ in ROWS)])


def _type_and_channel() -> bytes:
    return _written([["Posting Date", "Account Name", "Transaction Type", "Description", "Branch/Channel", "Withdrawals", "Deposits", "Ending Balance"],
                     *([f"{d:%m/%d/%Y}", HOLDER, KIND[k], f"{o} {n}".strip() or "TELLER", f"{b.title()} Branch" if b else "Online", _money(a) if a < 0 else "", _money(a) if a > 0 else "", _money(left)] for (d, k, o, b, a, n, _), left in zip(ROWS, BALANCES, strict=True))])


def _product_and_country() -> bytes:
    return _written([["Acct", "Acct Title", "Value Dt", "Dr/Cr", "Amt (USD)", "Product", "Counterparty", "Cpty Country", "Reference", "Channel"],
                     *(["XXXX3307", HOLDER, f"{d:%d-%b-%Y}", "DR" if a < 0 else "CR", f"{abs(a):.2f}", KIND[k].upper(), o, c, f"CHK {n}" if k == "check" else n, f"{b} BR" if b else "ONLINE"] for d, k, o, b, a, n, c in ROWS)])


def _lines_above() -> bytes:
    return b"Harrow Bay Credit Union\nMember: Marisol Quenby\nAccount: Share Draft ******5528\nActivity from 03/01/2023 to 04/30/2023\n\n" + _two_money_columns()


def _semicolons() -> bytes:
    return _written([["Date", "Narrative", "Debit", "Credit"], *([f"{d:%d %b %Y}", _words(k, o, b, n), _money(a) if a < 0 else "", _money(a) if a > 0 else ""] for d, k, o, b, a, n, _ in ROWS)], ";")


def _check_number_column() -> bytes:
    return _written([["EFF_DT", "TRAN_DESC", "CHANNEL", "LOCATION", "CHK_NBR", "COUNTERPARTY", "DR_CR", "TRAN_AMT", "RUN_BAL"],
                     *([f"{d:%d-%b-%Y}".upper(), KIND[k].upper(), "TELLER" if k == "cash" else "ATM" if k == "atm" else "ONLINE", f"{b} BRANCH" if b else "", n if k == "check" else "", o, "D" if a < 0 else "C", f"{abs(a):.2f}", f"{left:.2f}"]
                       for (d, k, o, b, a, n, _), left in zip(ROWS, BALANCES, strict=True))])


def _payee_and_category() -> bytes:
    return _written([["Date", "Payee", "Category", "Memo", "Amount", "Account Holder"],
                     *([f"{d:%m/%d/%Y}", o or {"cash": "Cash deposit", "atm": "ATM"}.get(k, ""), KIND[k], f"{b.title()} branch" if b else f"Check #{n}" if k == "check" else n, f"{a:.2f}", HOLDER.title()] for d, k, o, b, a, n, _ in ROWS)])


def _tabs() -> bytes:
    return _written([["Date", "Transaction", "Money Out ($)", "Money In ($)", "Balance ($)"], *([f"{d:%m/%d/%Y}", _words(k, o, b, n).title(), _money(a) if a < 0 else "", _money(a) if a > 0 else "", _money(left)] for (d, k, o, b, a, n, _), left in zip(ROWS, BALANCES, strict=True))], "\t")


def _method_and_status() -> bytes:
    return _written([["Transaction ID", "Date Posted", "Credit/Debit", "Method", "Name", "Location", "Amount", "Status"], *([f"T{1000 + i}", d.isoformat(), "Debit" if a < 0 else "Credit", KIND[k], o, b.title(), f"{abs(a):.2f}", "Posted"] for i, (d, k, o, b, a, _, _) in enumerate(ROWS))])


def _kind_and_detail() -> bytes:
    """ "WIRE OUT" under Description, and to whom under Detail. A blind exam brought it: 8 of 29 true statements were confirmed."""
    code = {"ach": "ACH", "cash": "CSH", "wire": "WIR", "wirein": "WIR", "check": "CHK", "p2p": "ZEL", "p2pout": "ZEL", "atm": "ATM", "card": "POS"}
    return _written([["Tran Dt", "Tran Cd", "Description", "Detail", "D/C", "Tran Amt"],
                     *([f"{d:%d-%b-%y}".upper(), code[k], KIND[k].upper(), f"{b} BRANCH" if b else f"NO. {n} {o}" if k == "check" else o, "C" if a > 0 else "D", _money(a)] for d, k, o, b, a, n, _ in reversed(ROWS))])


LAYOUTS: tuple[Callable[[], bytes], ...] = (
    _kind_and_detail,
    _two_money_columns, _newest_first, _dollar_signs, _parentheses, _bank_employees_extract, _type_and_channel, _product_and_country, _lines_above, _semicolons, _check_number_column, _payee_and_category, _tabs, _method_and_status,
)


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda f: str(f.__name__).strip("_"))
def test_the_layout_changes_no_answer(layout: Callable[[], bytes]) -> None:
    records = Records(read_records(layout(), day_first=False).ledger, holder="Marisol Quenby")
    assert len(records.rows) == len(ROWS)
    numbers_known = layout is not _method_and_status  # that file prints no check numbers
    for true, false in (*SENTENCES, *((NUMBERED,) if numbers_known else ())):
        assert check_text(true, records).verdict == "MATCHES", true
        assert check_text(false, records).verdict != "MATCHES", false
    if not numbers_known:
        assert {check_text(s, records).verdict for s in NUMBERED} == {"NEEDS_A_PERSON"}


@pytest.mark.parametrize("name", ["Darius Webb", "Idris Tracey", "Ida Reford", "Terman Weber", "Confor Invers"])
def test_a_name_that_begins_like_an_abbreviation_is_still_a_name(name: str) -> None:
    """"REF 4490155" ends the name in a description. "Reford" is one."""
    records = Records(read_records(f"Date,Description,Amount\n2024-01-02,ZELLE FROM {name.upper()} REF 4490155,650.00\n2024-01-05,CHECK 12,-20.00\n".encode()).ledger)
    assert check_text(f"{name} sent $650.00 on January 2, 2024.", records).verdict == "MATCHES"
    assert check_text(f"{name} sent $660.00 on January 2, 2024.", records).verdict == "CONTRADICTS"
