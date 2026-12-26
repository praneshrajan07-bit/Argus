"""Read an ordinary bank statement, or any simple table of transactions, the way a bank exports it.

A statement knows dates, descriptions and amounts. It rarely says whose account it is, and never the
time of day. This reader keeps to that: it works out which column is which, takes the direction from
the money columns or the sign, and takes the method only from words in the description. Whatever the
file does not say stays unknown: a row without a clock time has no time, and a time without a zone has
none either. When two readings are possible it asks one plain question instead of guessing.
"""
from __future__ import annotations

import csv
import io
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

from ..canonical import decimal_string, sha256_hex
from ..english import MONTHS
from ..ledger import CanonicalLedger, LedgerError, SourceFileMeta
from ..report_text import COUNTRY_CODES

MAX_STATEMENT_BYTES = 20 * 1024 * 1024
MAX_STATEMENT_ROWS = 100_000

ACCOUNT_ID = "STATEMENT-ACCOUNT"
OTHER_SIDE = "OUTSIDE"

Role = Literal["date", "time", "description", "out", "in", "amount", "kind", "balance", "currency", "from", "to", "id", "country_from", "country_to", "bank_from", "bank_to", "account", "check", "status", "side", "branch", "type", "sign"]


class StatementError(LedgerError):
    """The file cannot be read as a statement. The message says why, in plain words."""


class StatementQuestion(StatementError):
    """The file can be read in more than one way. `choices` maps an answer to the option that settles it, and `otherwise` says what to do when none is right."""

    def __init__(self, question: str, option: str, choices: Mapping[str, str], otherwise: str = "") -> None:
        super().__init__(question)
        self.question = question
        self.option = option
        self.choices = dict(choices)
        self.otherwise = otherwise


@dataclass(frozen=True)
class StatementRead:
    """A statement turned into records, with what was understood along the way."""

    ledger: CanonicalLedger
    columns: Mapping[str, str]  # role -> the file's own column name
    rows_read: int
    rows_skipped: tuple[str, ...]  # one plain sentence each
    day_first: bool


_HEADER_WORDS: tuple[tuple[Role, str], ...] = (
    ("id", r"id|(?:transaction|wire|transfer|payment|reference|ref|event|confirmation|trace)(?: (?:id|number|#|ref|reference|code))|reference|ref|imad|omad"),
    ("date", r"(?:transaction |posting |posted |post |value |effective |booking |event |created |transfer |payment |settlement |trade |process(?:ed|ing) )?date|date posted|posted(?: on)?|when|"
             r"(?:transaction |event )?(?:time|timestamp|datetime)|date and time|day|(?:created|posted|completed|executed|occurred|sent|event|transferred) at(?: utc)?|(?:date|time|timestamp|datetime|sent|created|posted|completed)(?: at)?(?: (?:utc|gmt|e[sd]?t|c[sd]?t|m[sd]?t|p[sd]?t|local(?: time)?))?"),
    ("check", r"(?:check|cheque|chk) (?:number|no|num|#)|(?:check|cheque|chk) ?#|serial(?: number)?"),
    ("account", r"account(?: (?:number|no|num|#|id))?|acct(?: (?:number|no|#))?"),
    ("description", r"(?:transaction |payment )?(?:description|details?|narrative|memo|particulars|payee|text)|description of transaction|merchant|remarks?|name|notes?|message|comments?"),
    ("out", r"withdrawals?|debits?|(?:money|paid|amount|payments?) out|debit amount|withdrawal amount|(?:amount )?debited|outflow|payments?|charges?|dr"),
    ("in", r"deposits?|credits?|(?:money|paid|amount|payments?) in|credit amount|deposit amount|(?:amount )?credited|inflow|receipts?|cr"),
    ("amount", r"(?:transaction |net |signed |payment |total |gross )?amounts?(?: usd| \$| total| gross)?|value|sum|amount usd|gross|total"),
    ("status", r"(?:transaction |payment )?(?:status|state)"),
    ("branch", r"branch(?: (?:name|location|channel|or channel|atm))?|channel branch|location|office"),
    ("side", r"funding source(?: destination)?|(?:bank|destination|external) account"),
    ("sign", r"(?:debit credit|credit debit|dr cr|cr dr|db cr|cr db|drcr|crdr|d c|c d|dc|cd|code)(?: (?:indicator|ind|flag|code|type))|debit credit|credit debit|dr cr|cr dr|db cr|cr db|drcr|crdr|d c|c d|direction|indicator|sign"),
    ("kind", r"(?:transaction |txn |payment |transfer )?(?:type|method|rail|mode|activity|category)|channel"),
    ("balance", r"(?:running |closing |ledger |available |account |ending )?balance(?: usd)?"),
    ("currency", r"currency(?: code)?|ccy"),
    ("from", r"from|(?:sender|payer|originator|debtor|ordering customer|ordering party|originating party|sending party)(?: name)?|source|from (?:account|name|party)"),
    ("to", r"to|(?:receiver|recipient|beneficiary|payee|creditor|counterparty|receiving party|beneficiary customer)(?: name)?|destination|to (?:account|name|party)|other party"),
    ("bank_from", r"(?:sender|sending|originator|originating|ordering|payer|remitting|from)(?: 's)? (?:bank|institution|fi)(?: name)?"),
    ("bank_to", r"(?:receiver|receiving|recipient|beneficiary|payee|creditor|destination|to)(?: 's)? (?:bank|institution|fi)(?: name)?"),
    ("country_from", r"from country|(?:sender|sending|originator|originating|originator 's|ordering|ordering party|payer|source|debtor|remitter) country(?: code)?|country (?:from|of origin|of sender|of originator)"),
    ("country_to", r"to country|(?:receiver|receiving|recipient|beneficiary|payee|counterparty|destination|creditor) country(?: code)?|country (?:to|of destination|of beneficiary|of recipient)|country(?: code)?"),
)
_HEADERS = tuple((role, re.compile(rf"^(?:{pattern})$")) for role, pattern in _HEADER_WORDS)
# A description that only says what kind of transaction it was, and not with whom.
_ONLY_A_KIND = re.compile(
    r"\W*(?:(?:wires?|in|out|incoming|outgoing|checks?|cheques?|paid|card|debit|credit|purchase|pos|atm|cash|withdrawal|deposit|transfer|xfer|from|to|ach|payment|pmt|mobile|online|teller|counter|direct|international|domestic|intl|zelle|bill|"
    r"pension|payroll|fee|book|internal|external|bank)\W*)+", re.IGNORECASE)
_DETAIL_HEADER = re.compile(r"details?|further details?|additional (?:details?|info|information)|party location|party|particulars|info|information|reference details?")
_OF_THE_APP = re.compile(r"\bbalance$", re.IGNORECASE)
_ZONE_NAMES = r"utc|gmt|e[sd]?t|c[sd]?t|m[sd]?t|p[sd]?t"
_TIME_ONLY = re.compile(rf"^(?:(?:transaction|posting|posted|event|sent|created|local|payment|transfer) )?time(?: (?:{_ZONE_NAMES}|local(?: time)?))?$")  # a clock time beside a date of its own
_HEADER_SHORT = {
    "dt": "date", "dte": "date", "amt": "amount", "bal": "balance", "desc": "description", "descr": "description", "dep": "deposit", "deps": "deposits", "wd": "withdrawal", "wdl": "withdrawal",
    "wthdrl": "withdrawal", "curr": "currency", "acct": "account", "chk": "check", "ck": "check", "txn": "transaction", "trans": "transaction", "tran": "transaction", "tx": "transaction", "cd": "code",
    "run": "running", "typ": "type", "eff": "effective", "pstd": "posted", "proc": "processed", "cpty": "counterparty", "loc": "location", "ldgr": "ledger", "num": "number", "nbr": "number", "no": "number",
}
_NO_MOVEMENT_RE = re.compile(r"\b(?:opening|beginning|starting|previous|closing|ending|final|brought forward|carried forward)\b.*\bbalance\b|\bbalance\s+(?:brought|carried)\s+forward\b|^\s*(?:opening|closing|beginning|ending)\s+balance\s*$|^\s*totals?\s*$", re.IGNORECASE)
# What banks print below a table: "Totals:", "Closing balance:", "End of report". Only asked of a line whose first cell is not a date.
_BELOW_THE_TABLE_RE = re.compile(r"^\W*(?:(?:grand|sub)[- ]?)?totals?\b[^0-9]*$", re.IGNORECASE)
_WORDS_FOR_AN_ACCOUNT = frozenset(
    "account accounts advantage basic business checking chequing classic commercial current deposit escrow essential everyday free general interest joint main market money operating operations payroll personal "
    "plus preferred premier primary regular reserve savings share simple small standard student trust".split()
)
_METHODS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Fee", re.compile(
        # Only words about banking may stand before it: "CONSULTING FEES" is what a wire was for, not a fee.
        r"^\W*(?:(?:wire|transfer|xfer|outgoing|incoming|outbound|inbound|domestic|international|intl|foreign|atm|ach|service|svc|monthly|maintenance|overdraft|nsf|returned?|item|deposited|account|acct|card|debit|"
        r"credit|transaction|analysis|statement|stop|payment|check|cashier'?s|money|order|bank|deposit|withdrawal|minimum|balance|network|instant|standard|late|annual|chg|charge|cash|out|of|non|insufficient|funds|"
        r"mobile|online|express|expedited|paper|\d+)\W+)*(?:fees?|(?:service|svc|maintenance|analysis)\s+(?:charge|chg))\b", re.IGNORECASE)),
    ("ATM", re.compile(r"\batm\b|\bcash machine\b", re.IGNORECASE)),
    ("Money order", re.compile(r"\bmoney orders?\b|\bcashier'?s\s+ch(?:ec)?k\b", re.IGNORECASE)),
    ("Wire", re.compile(r"\bwires?\b|\bfedwire\b|\bswift\b|\bchips\b", re.IGNORECASE)),
    ("Check", re.compile(r"\bche(?:ck|que)s?\b|\bshare\s+drafts?\b|\bchk\b|\bck\s*#", re.IGNORECASE)),
    ("ACH", re.compile(r"\bach\b|\bdirect\s+(?:dep(?:osit)?|debit)\b|\be-?check\b", re.IGNORECASE)),
    ("Crypto", re.compile(r"\bbitcoin\b|\bbtc\b|\busdc\b|\bcrypto\w*", re.IGNORECASE)),
    ("Merchant", re.compile(r"\bmerchant\s+(?:services?|settlement|setl|dep(?:osit)?)\b|\bbankcard\b|\bcard\s+sales\b|\bmerch\s+setl\b", re.IGNORECASE)),
    ("Card", re.compile(r"\bcard\b|\bpos\b|\bpurchase\b|\bvisa\b|\bmastercard\b", re.IGNORECASE)),
    ("Zelle", re.compile(r"\bzelle\b", re.IGNORECASE)),
    ("Venmo", re.compile(r"\bvenmo\b", re.IGNORECASE)),
    ("Cash App", re.compile(r"\bcash\s?app\b|\bsq(?:uare)?\s?\*?cash\b", re.IGNORECASE)),
    ("PayPal", re.compile(r"\bpaypal\b", re.IGNORECASE)),
    ("Cash", re.compile(r"\bcash(?:ed)?\b(?!\s*(?:back|advance))|\bcurrency\b|\bcounter\s+(?:deposit|withdrawal)\b|\bteller\b", re.IGNORECASE)),
    ("P2P", re.compile(r"\bp2p\b|\b(?:person|peer)[\s-]to[\s-](?:person|peer)\b", re.IGNORECASE)),
    ("Interest", re.compile(r"\binterest\b", re.IGNORECASE)),
    ("Loan", re.compile(r"\bloan\b|\bmortgage\b", re.IGNORECASE)),
    ("Transfer", re.compile(r"\b(?:transfer|xfer|trf)\b", re.IGNORECASE)),
)
# "Cash Out" in a payment app moves the balance to a bank account. No banknotes change hands, unless a teller does it.
_CASH_OUT = re.compile(r"\bcash(?:ed)?[\s-]?outs?\b", re.IGNORECASE)
_CASH_IN = re.compile(r"\bcash[\s-]?ins?\b|\badd(?:ed)?\s+cash\b|\bcash\s+added\b", re.IGNORECASE)
_APP_TO_A_BANK = re.compile(r"\W*(?:(?:instant|standard)\s+(?:transfer|deposit)|transfer\s+to\s+(?:your\s+)?bank)\W*", re.IGNORECASE)  # how payment apps call it
_AT_A_COUNTER = re.compile(r"\b(?:teller|branch|counter|atm|vault|lobby|drive[\s-]?(?:up|thru|through))\b", re.IGNORECASE)
_TO_A_BANK = re.compile(r"\b(?:bank|savings|checking|credit\s+union|debit\s+card|instant|standard|linked|external|(?:account|acct|card)\s+ending|x\d{3,4})\b", re.IGNORECASE)
_CLOCK = re.compile(rf"(?<![\d:])(\d{{1,2}}):(\d{{2}})(?::(\d{{2}})(?:\.\d+)?)?\s*(?:([ap])\.?\s?m\b\.?)?\s*(Z\b|[+-]\d{{2}}:?\d{{2}}\b|(?:{_ZONE_NAMES})\b)?", re.IGNORECASE)
_OVER_A_COUNTER = re.compile(r"\W*(?:cash|currency|teller|vault|cash\s+(?:drawer|withdrawal|deposit)|(?:bank\s+)?teller\s+\w+)\W*", re.IGNORECASE)  # a "party" that is no party
_NOT_DONE = re.compile(r"\b(?:fail\w*|cancel\w*|declin\w*|pending|reject\w*|void\w*|expired|denied|returned|reversed|refunded|on hold)\b", re.IGNORECASE)
_KIND_COLUMNS: tuple[Role, ...] = ("type", "kind")
_SIDES: tuple[Role, ...] = ("from", "to")
_CLOCK_COLUMNS: tuple[Role, ...] = ("time", "date")
_OUT_WORDS = re.compile(r"^(?:d|dr|db|dbit|debit|withdrawal|out|outgoing|outbound|sent|payment|-)$", re.IGNORECASE)
_IN_WORDS = re.compile(r"^(?:c|cr|crdt|credit|deposit|in|incoming|inbound|received|\+)$", re.IGNORECASE)


def _clean_header(text: str) -> str:
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text.strip().lstrip("\ufeff"))
    words = re.sub(r"[^a-z0-9$#]+", " ", spaced.lower()).split()
    while len(words) > 1 and words[-1] in ("$", "usd", "us$", "dollars"):  # "Money Out ($)", "Debit (USD)"
        words.pop()
        if len(words) > 1 and words[-1] == "in" and words[-2] in ("amount", "value", "balance", "total", "debit", "credit"):  # "Amount in USD", but never "Money In ($)"
            words.pop()
    return " ".join(_HEADER_SHORT.get(w, w) for w in words)


_LOOSE_HEADERS: tuple[tuple[Role, str, str], ...] = (  # when no exact name fits: a word that must be there, and words that must not
    ("date", r"\bdate\b", r"\brange\b|\bbirth\b"),
    ("amount", r"\bamount\b", r"\bfee\b|\btax\b|\bbalance\b"),
    ("description", r"\b(?:description|memo|narrative|details?|payee|particulars|merchant|remarks?|notes?|information|info|name)\b", r"\b(?:date|amount|id|number|balance|type|bank|country|currency|fee|account)\b"),
    ("kind", r"^transaction$|\b(?:type|method|channel)\b", r"\b(?:account|currency)\b"),
)


def _find_columns(headers: Sequence[str], roles: Mapping[str, str] | None = None) -> dict[Role, int]:
    found: dict[Role, int] = {}
    told = {h.strip().lower(): role for h, role in (roles or {}).items()}
    for index, header in enumerate(headers):
        role = next((r for r, _ in _HEADERS if r == told.get(header.strip().lower())), None)
        if role is not None and role not in found:
            found[role] = index
    settled = {i for i, h in enumerate(headers) if h.strip().lower() in told}
    clocks = [i for i, h in enumerate(headers) if _TIME_ONLY.fullmatch(_clean_header(h))]
    for role, pattern in _HEADERS:
        if role in found:
            continue
        fitting = [i for i, h in enumerate(headers) if i not in found.values() and i not in settled and pattern.fullmatch(_clean_header(h))]
        if role == "date" and any(i not in clocks for i in fitting):  # "Date" beside "Time (UTC)"
            fitting = [i for i in fitting if i not in clocks]
        if fitting:
            found[role] = fitting[0]
    if "date" in found and (beside := next((i for i in clocks if i not in found.values()), None)) is not None:
        found["time"] = beside
    for role, wanted, unwanted in _LOOSE_HEADERS:
        clean = [_clean_header(h) for h in headers]
        if role in found or (role == "amount" and ("out" in found or "in" in found)):
            continue
        loose = next((i for i, h in enumerate(clean) if i not in found.values() and i not in settled and re.search(wanted, h) and not re.search(unwanted, h)), None)
        if loose is not None:
            found[role] = loose
    if "kind" in found and "transaction" in (clean := [_clean_header(h) for h in headers]) and clean.index("transaction") not in found.values():
        found["type"] = clean.index("transaction")  # "Transaction: Wire transfer" beside "Credit/Debit"
    return found


_HOLDER_HEADER = re.compile(r"^(?:(?:account|customer|member|client|company|business|cardholder|primary)(?: (?:name|title|holder|owner))+|(?:account )?(?:holder|title|owner)|customer|member|client|cardholder)$")
_NOT_A_PLACE = re.compile(r"\W*(?:online|mobile(?: app)?|web|internet|phone|swift|fedwire|batch|system|ach|atm|wire|electronic|branch|teller|counter|app|pos|n/?a|none)\W*", re.IGNORECASE)
_A_BRANCH = re.compile(r"[A-Za-z].*\s(?:br|brch|branch)\.?", re.IGNORECASE)


def _whose_account(headers: Sequence[str], dated: Sequence[tuple[int, list[str]]]) -> tuple[int, str] | None:
    """The column that repeats the customer's name on every row, and the name. None when it names several people."""
    for index, header in enumerate(headers):
        if _HOLDER_HEADER.fullmatch(_clean_header(header)):
            said = {row[index].strip() for _, row in dated if index < len(row) and row[index].strip()}
            if len(said) == 1 and re.search(r"[A-Za-z]{2}", name := next(iter(said))) and _method(name) is None:
                return index, name
    return None


def _column_of_methods(headers: Sequence[str], dated: Sequence[tuple[int, list[str]]], columns: Mapping[Role, int], roles: Mapping[str, str]) -> int | None:
    """A column whose heading says little ("Product") and whose words say how each payment was made ("WIRE OUT", "ACH DEBIT")."""

    def telling(index: int) -> float:
        said = [row[index].strip() for _, row in dated if index < len(row) and row[index].strip()]
        return sum(_method(v) is not None for v in said) / len(said) if said and all(len(v.split()) <= 4 for v in said) else 0.0

    known = telling(columns["kind"]) if "kind" in columns else 0.0
    told = {h.strip().lower() for h in roles}
    best = max((i for i, h in enumerate(headers) if i not in columns.values() and h.strip().lower() not in told and not looks_like_date_or_id(h)), key=telling, default=None)
    return best if best is not None and telling(best) >= 0.8 and telling(best) > known else None


def _whose_app(pairs: Sequence[tuple[str, str, bool | None]]) -> str:
    """The one name on every payment of an app's own export. It leaves both names out when its owner moves money to a bank."""
    named = [(a, b, out) for a, b, out in pairs if a or b]
    if len(named) < 3 or len(named) == len(pairs):
        return ""
    everywhere = set.intersection(*({a, b} - {""} for a, b, _ in named))
    if len(everywhere) != 1:
        return ""
    owner = next(iter(everywhere))
    return owner if all(a != b and out is (a == owner) for a, b, out in named) else ""


def _column_of_signs(headers: Sequence[str], dated: Sequence[tuple[int, list[str]]], columns: Mapping[Role, int], roles: Mapping[str, str]) -> int | None:
    """A column that says C or D, IN or OUT on every line, whatever its heading is."""
    if {"sign", "in", "out"} & set(columns) or {"from", "to"} <= set(columns) or not {"amount"} <= set(columns):
        return None
    told = {h.strip().lower() for h in roles}
    for index, heading in enumerate(headers):
        said = [row[index].strip() if index < len(row) else "" for _, row in dated]
        if index == columns["amount"] or heading.strip().lower() in told or not all(said):
            continue
        ways = [bool(_IN_WORDS.match(v)) - bool(_OUT_WORDS.match(v)) for v in said]
        if 0 not in ways and len(set(ways)) == 2:
            return index
    return None


def looks_like_statement(headers: Sequence[str], roles: Mapping[str, str] | None = None) -> bool:
    """True when the columns are enough to read the file as a statement or a simple table."""
    found = _find_columns(headers, roles or {})
    return "date" in found and ("amount" in found or "out" in found or "in" in found)


def looks_like_date_or_id(header: str) -> bool:
    """Columns that repeat a date or a number and would only add noise to the words of a row."""
    return re.search(r"\b(?:date|time|id|number|ref|reference|balance|amount|fee|price|quantity)\b", _clean_header(header)) is not None


def _parse_amount(raw: str, where: str) -> Decimal | None:
    """A signed figure as banks print it: 9,800.00  -9800  (9,800.00)  9,800.00 DR  $9,800"""
    text = raw.strip()
    if not text or text in ("-", "--"):
        return None
    negative = (text.startswith("(") and text.endswith(")")) or text.startswith("-") or text.endswith("-") or bool(re.search(r"\bDR$", text, re.IGNORECASE))
    body = re.sub(r"(?:\b(?:DR|CR|USD|EUR|GBP|CAD|AUD)\b)|[$€£\s()+-]", "", text, flags=re.IGNORECASE)
    if re.fullmatch(r"\d{1,3}(?:\.\d{3})+,\d{2}|\d+,\d{2}", body):
        body = body.replace(".", "").replace(",", ".")
    elif re.fullmatch(r"\d{1,3}(?:,\d{2,3})+(?:\.\d+)?", body):
        body = body.replace(",", "")
    if not re.fullmatch(r"\d+(?:\.\d{1,10})?", body):
        raise StatementError(f'{where}: "{raw.strip()}" is not an amount I can read.')
    try:
        value = Decimal(body)
    except InvalidOperation as exc:
        raise StatementError(f'{where}: "{raw.strip()}" is not an amount I can read.') from exc
    return -value if negative else value


_NUMERIC_DATE = re.compile(r"(\d{1,4})[/.-](\d{1,2})[/.-](\d{2,4})")
_NAMED_DATE = re.compile(r"(?:(\d{1,2})[\s-]+([A-Za-z]{3,9})\.?,?[\s-]+(\d{4}|\d{2})|([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(\d{4}))")


def _year(text: str) -> int:
    value = int(text)
    return value if value > 99 else 2000 + value if value < 70 else 1900 + value


def _dates_need_an_answer(values: Sequence[str]) -> bool | None:
    """Whether the day comes first. None when every date can be read both ways."""
    first_over, second_over = False, False
    for value in values:
        m = _NUMERIC_DATE.match(value.strip())
        if m is None or len(m.group(1)) == 4:
            continue
        first_over |= int(m.group(1)) > 12
        second_over |= int(m.group(2)) > 12
    if first_over and second_over:
        raise StatementError("Some dates put the day first and others put the month first. Export the file again with one date style.")
    return True if first_over else False if second_over else None


def _parse_date(raw: str, day_first: bool, where: str) -> tuple[date, str]:
    """The day, and whatever is written after it, such as "T09:14:22Z" or " 9:14 AM"."""
    text = raw.strip()
    try:
        m = _NUMERIC_DATE.match(text)
        if m is not None:
            if len(m.group(1)) == 4:
                return date(int(m.group(1)), int(m.group(2)), int(m.group(3))), text[m.end() :]
            a, b = int(m.group(1)), int(m.group(2))
            return (date(_year(m.group(3)), b, a) if day_first else date(_year(m.group(3)), a, b)), text[m.end() :]
        m = _NAMED_DATE.match(text)
        if m is not None:
            day, name, year = (m.group(1), m.group(2), m.group(3)) if m.group(1) else (m.group(5), m.group(4), m.group(6))
            return date(_year(year), MONTHS[name.lower()], int(day)), text[m.end() :]
        if re.fullmatch(r"\d{8}", text):
            return date(int(text[:4]), int(text[4:6]), int(text[6:])), ""
    except (ValueError, KeyError) as exc:
        raise StatementError(f'{where}: "{raw.strip()}" is not a date.') from exc
    raise StatementError(f'{where}: "{raw.strip()}" is not a date I can read.')


def _parse_clock(text: str) -> tuple[str, str]:
    """`("09:14:22", zone)`, or `("", "")` when no time is written. The zone is empty when none is stated."""
    m = _CLOCK.search(text)
    if m is None:
        return "", ""
    hour, minute, second = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    if m.group(4):
        if not 1 <= hour <= 12:
            return "", ""
        hour = hour % 12 + (12 if m.group(4).lower() == "p" else 0)
    if hour > 23 or minute > 59 or second > 59:
        return "", ""
    return f"{hour:02d}:{minute:02d}:{second:02d}", _zone(m.group(5) or "")


def _zone(text: str) -> str:
    """One name for a zone however it is written: "UTC", "ET", "CT", "MT", "PT", or an offset such as "-05:00"."""
    word = text.strip().upper()
    if word in ("", "Z", "UTC", "GMT", "+00:00", "+0000", "-00:00", "-0000"):
        return "UTC" if word else ""
    return word[0] + "T" if word[0].isalpha() else word if ":" in word else f"{word[:3]}:{word[3:]}"


def _country_code(text: str) -> str:
    """The two letters of a country, from "HK" or "Hong Kong"."""
    said = text.strip()
    return said.upper() if re.fullmatch(r"[A-Za-z]{2}", said) else COUNTRY_CODES.get(re.sub(r"\s+", " ", said.lower()), "")


def _method(text: str) -> str | None:
    return next((label for label, pattern in _METHODS if pattern.search(text)), None)


def _cash_or_app(row: Sequence[str], said: str, *, between_parties: bool) -> str:
    """What "Cash Out" means here. "Cash or transfer" when the row does not tell a teller from a payment app."""
    out, into = _CASH_OUT.search(said), _CASH_IN.search(said)
    whole = " ".join(row)
    if not (out or into) or _AT_A_COUNTER.search(whole):
        return "Cash"
    if _TO_A_BANK.search(whole):
        return "Cash out" if out else "Cash in"
    return "Cash or transfer" if between_parties else "Cash"


def _above_the_table(lines: Sequence[Sequence[str]]) -> dict[str, str]:
    """What a bank prints above the table: whose account it is, its number and its type."""
    found: dict[str, str] = {}
    for cells in lines:
        text = " ".join(c.strip() for c in cells if c.strip())
        m = re.match(r"\W*((?:share\s+|deposit\s+)?account(?:\s+(?:name|title|holder|owner|number|no\.?|type))?|(?:customer|member|client|business|company)(?:\s+name)?|(?:primary\s+)?owner|name|title)\W*[:,]?\s+(.+)$", text, re.IGNORECASE)
        if m is None or re.match(r"(?:activity|history|statement|summary)\b", m.group(2), re.IGNORECASE):
            continue
        label = m.group(1).lower()
        role = "holder" if re.search(r"name|title|holder|owner|customer|member|client|business|company", label) else "type" if "type" in label else "number"
        value = m.group(2).strip()[:120]
        both = re.match(r"([^0-9*]*?[A-Za-z][^0-9*]*?)[\s(#*.\-]*([Xx*.]*\d{3,}[\d\- ]*)\)?$", value) if role == "number" else None
        words = re.findall(r"[a-z]+", both.group(1).lower()) if both is not None else []
        if both is not None and len(words) > 1 and not _WORDS_FOR_AN_ACCOUNT & set(words):  # "Account: BRANNOCK TILE & STONE LLC ...4471" says whose it is as well
            found.setdefault("holder", both.group(1).strip(" ,-."))
            value = both.group(2).strip()
        found.setdefault(role, value)
    if lines:
        found["heading"] = " ".join(" ".join(cells) for cells in lines)[:2000]
    return found


def _is_below_the_table(row: Sequence[str], dated: str, money: Sequence[str], day_first: bool) -> bool:
    """A footer the bank printed under its table. A line with money in it counts as one only when it calls itself a total."""
    try:
        _parse_date(dated, day_first, "")
    except StatementError:
        label = next((c.strip() for c in row if re.search(r"[A-Za-z]", c)), "")
        return not any(re.search(r"\d", v) for v in money) or _BELOW_THE_TABLE_RE.match(label) is not None or _NO_MOVEMENT_RE.search(label) is not None
    return False


def _table(raw: bytes, roles: Mapping[str, str]) -> tuple[list[str], list[tuple[int, list[str]]], dict[str, str]]:
    """The heading row, the rows below it, and what the lines above it say about the account."""
    if not raw.strip():
        raise StatementError("The file is empty.")
    if len(raw) > MAX_STATEMENT_BYTES:
        raise StatementError(f"The file is larger than {MAX_STATEMENT_BYTES // (1024 * 1024)} MB.")
    if raw[:4] == b"PK\x03\x04":
        raise StatementError("This is an Excel file. Save it as CSV first, then try again.")
    if raw[:5] == b"%PDF-":
        raise StatementError("This is a PDF. Download the statement as CSV from the bank, then try again.")
    if b"\x00" in raw and raw[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        raise StatementError("This is not a text file. Save it as CSV first, then try again.")
    try:
        text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace")
    # Marks nobody sees (zero-width spaces, direction marks, control characters) come along from web pages and are no part of a name.
    text = "".join(ch for ch in text if ch in "\t\r\n" or unicodedata.category(ch) not in ("Cf", "Cc", "Cs", "Co"))
    sample = "\n".join(text.splitlines()[:40])
    delimiter = max(",;\t|", key=sample.count)
    lines = [(number, row) for number, row in enumerate(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter), 1) if any(cell.strip() for cell in row)]
    for position, (_, row) in enumerate(lines[:25]):
        if looks_like_statement(row, roles):
            return [c.strip() for c in row], lines[position + 1 :], _above_the_table([cells for _, cells in lines[:position]])
    if not lines:
        raise StatementError("The file is empty.")
    seen = ", ".join(f'"{c.strip()}"' for c in lines[0][1][:8] if c.strip())
    raise StatementError(f"I cannot tell which columns hold the date and the amount. The first line says: {seen}. The file needs a column called Date and one called Amount, or Withdrawals and Deposits.")


def _ask_about_money_nobody_read(headers: Sequence[str], dated: Sequence[tuple[int, list[str]]], columns: Mapping[Role, int], roles: Mapping[str, str]) -> None:
    """Rows without an amount are left out. When another column holds one there, leaving them out would falsify the account."""
    money: tuple[Role, ...] = ("out", "in", "amount")
    known = [columns[r] for r in money if r in columns]
    told = {h.strip().lower() for h in roles}
    for index, header in enumerate(headers):
        if index in columns.values() or header.strip().lower() in told or looks_like_date_or_id(header) and "amount" not in _clean_header(header):
            continue
        missed = [n for n, row in dated if index < len(row) and re.fullmatch(r"[-+(]?\s*\$?\s*[\d,]+\.\d{2}\)?", row[index].strip()) and not any(re.search(r"[1-9]", row[i]) for i in known if i < len(row))]
        if missed:
            raise StatementQuestion(
                f'The column "{header.strip()}" holds amounts where the columns I know have none, first on row {missed[0]}. What does it hold?', "roles",
                {"Money coming in": f"{header.strip()}=in", "Money going out": f"{header.strip()}=out", "Neither: leave it out": f"{header.strip()}=ignore"},
            )


def read_statement(
    source: Path | bytes | str,
    *,
    filename: str | None = None,
    day_first: bool | None = None,
    positive_is: Literal["in", "out"] | None = None,
    currency: str = "USD",
    namespace: str = "statement",
    roles: Mapping[str, str] | None = None,
) -> StatementRead:
    """Turn a statement into records. Raises `StatementQuestion` when the file can be read two ways.

    `roles` settles what a column holds when its heading does not: `{"Received": "in"}`. "ignore" leaves one out.
    """
    raw = source.read_bytes() if isinstance(source, Path) else source.encode("utf-8") if isinstance(source, str) else source
    name = filename or (source.name if isinstance(source, Path) else "statement.csv")
    headers, lines, above = _table(raw, roles or {})
    columns = _find_columns(headers, roles or {})
    if len(lines) > MAX_STATEMENT_ROWS:
        raise StatementError(f"The file has more than {MAX_STATEMENT_ROWS:,} rows.")

    def cell(row: Sequence[str], role: Role) -> str:
        index = columns.get(role)
        return row[index].strip() if index is not None and index < len(row) else ""

    if "id" in columns:  # a "Payment Reference" column may hold words ("CAPITAL", "PROFORMA 221") and not numbers
        told = [cell(row, "id") for _, row in lines if cell(row, "id")]
        if told and sum(re.match(r"[A-Za-z]{3,}(?:\s|$)", v) is not None for v in told) > len(told) / 2:
            index = columns.pop("id")
            if "description" not in columns:
                columns["description"] = index
    dated = [(n, row) for n, row in lines if cell(row, "date")]
    order = _dates_need_an_answer([cell(row, "date") for _, row in dated])
    if order is None:
        order = day_first
        numeric = [cell(row, "date") for _, row in dated if (m := _NUMERIC_DATE.match(cell(row, "date"))) and len(m.group(1)) != 4]
        ambiguous = next((v for v in numeric if (m := _NUMERIC_DATE.match(v)) and m.group(1).lstrip("0") != m.group(2).lstrip("0")), None)
        if order is None and ambiguous is not None:
            m = _NUMERIC_DATE.match(ambiguous)
            assert m is not None
            as_month, as_day = date(2000, int(m.group(1)), 1), date(2000, int(m.group(2)), 1)
            raise StatementQuestion(
                f'Does "{ambiguous}" mean {as_month:%B} {int(m.group(2))} or {as_day:%B} {int(m.group(1))}?', "day_first",
                {f"{as_month:%B} {int(m.group(2))} (month first)": "false", f"{as_day:%B} {int(m.group(1))} (day first)": "true"},
            )
    starts_with_day = bool(order)
    whose = _whose_account(headers, dated)
    if whose is not None:
        columns = {role: index for role, index in columns.items() if index != whose[0]}
    if (methods := _column_of_methods(headers, dated, columns, roles or {})) is not None:
        columns["kind"] = methods
    if (signs_at := _column_of_signs(headers, dated, columns, roles or {})) is not None:
        columns = {**{role: index for role, index in columns.items() if index != signs_at}, "sign": signs_at}
    _ask_about_money_nobody_read(headers, dated, columns, roles or {})

    two_columns = "out" in columns or "in" in columns
    has_parties = "from" in columns and "to" in columns
    signed = "amount" in columns and any((v := _parse_amount(cell(row, "amount"), "Amount")) is not None and v < 0 for _, row in dated if re.search(r"\d", cell(row, "amount")))
    if not two_columns and not has_parties:
        signs = [v for _, row in dated if (v := _parse_amount(cell(row, "amount"), "Amount")) is not None]
        kinds_tell = any(_OUT_WORDS.match(told) or _IN_WORDS.match(told) for _, row in dated for told in (cell(row, "sign"), cell(row, "kind")))
        if signs and all(v > 0 for v in signs) and not kinds_tell and positive_is is None and "balance" not in columns:
            words = [cell(row, "description").lower() for _, row in dated]
            if not all(re.search(r"\b(?:deposit|credit|received|withdrawal|debit|check|payment|purchase|sent)\b", w) for w in words):
                raise StatementQuestion(
                    "Every amount in this file is positive. Are these amounts money coming into the account, or going out?", "positive_is",
                    {"Coming in": "in", "Going out": "out"},
                    "If the file holds both, neither answer is right. Export it again with a column for money in and one for money out, or with a minus sign before money that went out.",
                )

    # A list of wires need not say "wire" on every line: its headings do.
    wires_by_heading = any(re.search(r"\b(?:wire|imad|omad|fedwire|swift|originator|beneficiary)\b", _clean_header(h)) for h in headers)
    used_columns = set(columns.values()) | ({whose[0]} if whose is not None else set()) | {i for i, h in enumerate(headers) if looks_like_date_or_id(h)}
    detail = next((i for i, h in enumerate(headers) if i not in columns.values() and "description" in columns and _DETAIL_HEADER.fullmatch(_clean_header(h))), None)
    if detail is not None:
        used_columns.add(detail)
    app_owner = ""
    if has_parties and signed:
        app_owner = _whose_app([(cell(row, "from"), cell(row, "to"), None if (v := _parse_amount(cell(row, "amount"), "Amount")) is None else v < 0) for _, row in dated if not _NOT_DONE.search(cell(row, "status"))])
    entities: dict[str, dict[str, Any]] = {}
    accounts: dict[str, dict[str, Any]] = {ACCOUNT_ID: {"id": ACCOUNT_ID, "account_type": "CHECKING", "currency": currency}}
    relationships: dict[str, dict[str, Any]] = {}
    transactions: list[dict[str, Any]] = []
    notes: dict[str, list[Any]] = {}
    skipped: list[str] = []
    numbers: set[str] = set()
    previous_balance: Decimal | None = None
    zones: set[str] = set()
    column_zone = next((_zone(m.group(0)) for role in _CLOCK_COLUMNS if role in columns and (m := re.search(rf"\b(?:{_ZONE_NAMES})$", _clean_header(headers[columns[role]])))), "")

    def party(label: str, country: str) -> str:
        account_id = f"ACCT-{label}"[:120]
        if account_id not in accounts:
            accounts[account_id] = {"id": account_id, "account_type": "UNKNOWN", "currency": currency}
            entities[label] = {"id": f"P-{label}"[:120], "entity_type": "UNKNOWN", "name": label[:500], "country": country or None}
            relationships[label] = {"id": f"R-{label}"[:120], "entity_id": f"P-{label}"[:120], "account_id": account_id, "valid_from": "1900-01-01T00:00:00Z"}
        return account_id

    for number, row in lines:
        where = f"Row {number}"
        description, other_side = cell(row, "description"), "" if has_parties else re.sub(r"^(?:drawn (?:by|on)|payable to)\s+", "", cell(row, "to") or cell(row, "from"), flags=re.IGNORECASE)
        if other_side:  # one account, with the other side in a column of its own
            description = f"{description} - {other_side}" if description else other_side
        beside = row[detail].strip() if detail is not None and detail < len(row) else ""
        if beside and not other_side and not has_parties and _ONLY_A_KIND.fullmatch(description):
            description, beside = f"{description} {beside}", ""  # "WIRE OUT" in one column, and to whom in the next
        balance = _parse_amount(cell(row, "balance"), where) if cell(row, "balance") and re.search(r"\d", cell(row, "balance")) else None
        if _NO_MOVEMENT_RE.search(description):
            previous_balance = balance if balance is not None else previous_balance
            skipped.append(f"Row {number} is a balance line, not a transaction.")
            continue
        if not cell(row, "date"):
            skipped.append(f"Row {number} has no date.")
            continue
        if _is_below_the_table(row, cell(row, "date"), [cell(row, role) for role in ("out", "in", "amount")], starts_with_day):
            skipped.append(f'Row {number} is not a transaction: "{" ".join(" ".join(row).split())[:80]}".')
            continue
        if _NOT_DONE.search(cell(row, "status")):
            skipped.append(f'Row {number} did not go through: its status is "{cell(row, "status")}".')
            continue
        when, after_the_day = _parse_date(cell(row, "date"), starts_with_day, where)
        clock, zone = _parse_clock(cell(row, "time") or after_the_day)
        if clock:
            zones.add(zone or column_zone)
        inflow: bool | None = None
        if two_columns:
            out_value, in_value = _parse_amount(cell(row, "out"), where), _parse_amount(cell(row, "in"), where)
            out_value, in_value = (v if v else None for v in (out_value, in_value))
            if out_value is not None and in_value is not None:
                raise StatementError(f"{where} has both a withdrawal and a deposit.")
            value = in_value if in_value is not None else out_value
            inflow = None if value is None else in_value is not None
            if value is not None and value < 0 and in_value is not None:
                inflow = False
        else:
            value = _parse_amount(cell(row, "amount"), where)
            kind = cell(row, "sign") or cell(row, "kind")
            if value is not None:
                if value < 0:
                    inflow = False
                elif _OUT_WORDS.match(kind) or _IN_WORDS.match(kind):
                    inflow = _IN_WORDS.match(kind) is not None
                elif balance is not None and previous_balance is not None and abs(balance - previous_balance) == value:
                    inflow = balance > previous_balance
                elif positive_is is not None:
                    inflow = positive_is == "in"
                elif signed:
                    inflow = True
                elif re.search(r"\b(?:withdrawal|debit|check|payment|purchase|sent|fee)\b", description, re.IGNORECASE):
                    inflow = False
                else:
                    inflow = True
        previous_balance = balance if balance is not None else previous_balance
        if value is None or value == 0:
            skipped.append(f"Row {number} has no amount.")
            continue
        code = (cell(row, "currency") or currency).upper()
        stated = _method(cell(row, "type")) or _method(cell(row, "kind"))
        # Beside named parties, the text says what the money was for, not how it was sent.
        method = stated or ("Wire" if wires_by_heading else None) or (None if {"type", "kind"} & set(columns) else _method(description)) if has_parties else _method(description) or stated
        if method == "Cash" and stated == "ATM":  # "ATM Withdrawal" in the column, "CASH WITHDRAWAL" in the text
            method = "ATM"
        if re.search(r"\bfees?\b", cell(row, "type"), re.IGNORECASE):
            method = "Fee"
        if has_parties and method is None and any(_OVER_A_COUNTER.fullmatch(cell(row, side)) for side in _SIDES):
            method = "Cash"
        if has_parties and method in (None, "Transfer") and any(_APP_TO_A_BANK.fullmatch(cell(row, role)) for role in _KIND_COLUMNS):
            method = "Cash out"
        if method == "Cash":
            method = _cash_or_app(row, " ".join((cell(row, "type"), cell(row, "kind"), description)), between_parties=has_parties)
        record_id = f"ROW-{number}"
        record: dict[str, Any] = {
            "id": record_id, "amount": decimal_string(abs(value)), "currency": code if re.fullmatch(r"[A-Z]{3,5}", code) else currency,
            # The day and the time as printed. A ledger has no field for "zone unknown"; `clock_zone` below says what the file states.
            "event_at": f"{when.isoformat()}T{clock or '00:00:00'}Z", "posted_at": f"{when.isoformat()}T{clock or '00:00:00'}Z", "payment_format": method,
        }
        numbers.add(re.sub(r"[^0-9A-Za-z*]", "", cell(row, "account")))
        if has_parties:
            other = next((text for text in (cell(row, "side"), "Unknown") if text and not _OF_THE_APP.search(text)), "Unknown")
            # An app leaves "To" empty for a transfer to a bank and names the bank under "Destination". "Pocketline balance" is the app's own.
            bank = next((row[i].strip() for i, h in enumerate(headers) if i < len(row) and i != columns.get("to") and _clean_header(h) == "destination" and row[i].strip() and not _OF_THE_APP.search(row[i])), "")
            source, target = cell(row, "from"), cell(row, "to")
            if app_owner and not source and not target:
                source, target = ("", app_owner) if inflow else (app_owner, "")
            record |= {"event_type": "TRANSFER", "source_account_id": party(source or (bank if target else "") or other, cell(row, "country_from")),
                       "target_account_id": party(target or bank or other, cell(row, "country_to"))}
        elif method in ("Cash", "ATM"):
            record |= {"event_type": "CASH_DEPOSIT", "target_account_id": ACCOUNT_ID} if inflow else {"event_type": "CASH_WITHDRAWAL", "source_account_id": ACCOUNT_ID}
        else:
            accounts.setdefault(OTHER_SIDE, {"id": OTHER_SIDE, "account_type": "UNKNOWN", "currency": currency})
            record |= {"event_type": "TRANSFER", "source_account_id": OTHER_SIDE if inflow else ACCOUNT_ID, "target_account_id": ACCOUNT_ID if inflow else OTHER_SIDE}
        transactions.append(record)
        check_number = re.sub(r"\D", "", cell(row, "check")).lstrip("0")
        kind = "" if _OUT_WORDS.match(cell(row, "kind")) or _IN_WORDS.match(cell(row, "kind")) else cell(row, "kind")
        kind = " ".join(filter(None, [cell(row, "type"), kind]))
        extra = [text for i, text in enumerate(row) if i not in used_columns and re.search(r"[A-Za-z]{3}", text)]  # columns with words of their own, such as "Speed: Instant"
        extra += [beside] if re.search(r"[A-Za-z]{3}", beside) else []
        branch = cell(row, "branch") if not _NOT_A_PLACE.fullmatch(cell(row, "branch")) else ""
        branch = branch or next((t.strip() for t in (*extra, kind) if _A_BRANCH.fullmatch(t.strip()) and _method(t) is None), "")
        extra = [t for t in extra if t.strip() != branch]
        minute = int(clock[:2]) * 60 + int(clock[3:5]) if clock else None
        printed = " | ".join(filter(None, [description, " ".join(filter(None, [kind, *extra]))]))[:300]
        notes[record_id] = [number, printed, decimal_string(balance) if balance is not None else None, check_number or None, branch[:80] or None, minute, cell(row, "bank_from")[:80] or None, cell(row, "bank_to")[:80] or None,
                            _country_code(cell(row, "country_to") or cell(row, "country_from")) or None, other_side[:200] or None]
    if not transactions:
        raise StatementError("I found the columns, but no row with both a date and an amount.")
    numbers.discard("")
    if has_parties:
        accounts.pop(ACCOUNT_ID, None)
    elif len(numbers) > 1:
        raise StatementError(f"This file holds {len(numbers)} accounts. Export the account the report is about on its own, then try again.")
    ledger = CanonicalLedger.build(
        namespace=namespace, entities=list(entities.values()), accounts=list(accounts.values()), relationships=list(relationships.values()), transactions=transactions,
        source_files=[SourceFileMeta(f"sf-statement-{sha256_hex(raw)[:12]}", "transactions", Path(name).name, sha256_hex(raw), len(raw))],
    )
    ledger.reconciliation = {**ledger.reconciliation, ("table_rows" if has_parties else "statement_rows"): notes}
    if zones:  # one zone for the whole file, or none that can be relied on
        ledger.reconciliation["clock_zone"] = next(iter(zones)) if len(zones) == 1 else ""
    if any(re.search(r"\bfees?\b", _clean_header(h)) for h in headers):
        ledger.reconciliation["fees_in_a_column"] = True
    stated_account = " ".join(filter(None, [above.get("type"), next(iter(numbers), "") or above.get("number", "")]))
    if stated_account and not has_parties:
        ledger.reconciliation["statement_account"] = stated_account
    if (holder := above.get("holder") or (whose[1] if whose is not None else "")) and (not has_parties or any(e["name"] == holder for e in entities.values())):
        ledger.reconciliation["statement_holder"] = holder
    if above.get("heading"):
        ledger.reconciliation["statement_heading"] = above["heading"]
    return StatementRead(ledger, {role: headers[i] for role, i in columns.items()}, len(transactions), tuple(skipped), starts_with_day)
