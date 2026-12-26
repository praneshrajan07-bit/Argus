"""Read a written report: split it into statements and find the facts inside each one.

Works on text alone: no records, no network, no AI, no signing libraries. Every offset points into
the report exactly as it was given, so a screen can underline the very words a finding is about.

The reader never decides whether something is true. It only says "these characters are an amount",
"these are a date", "this word is one I do not understand". `report_check` compares the facts with
bank records, and `report_consistency` compares the report with itself.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal

from .english import MONTHS, ONES, SCALES, TENS, parse_english_number

_ZERO = Decimal("0")

# ── Plain text with unchanged length ─────────────────────────────────────────────────────────────

_PLAIN_MAP: dict[int, str] = {
    0x2018: "'", 0x2019: "'", 0x201A: "'", 0x2032: "'", 0x00B4: "'", 0x0060: "'",
    0x201C: '"', 0x201D: '"', 0x201E: '"', 0x2033: '"',
    0x2010: "-", 0x2011: "-", 0x2012: "-", 0x2013: "-", 0x2014: "-", 0x2015: "-", 0x2212: "-",
    0x00A0: " ", 0x2002: " ", 0x2003: " ", 0x2007: " ", 0x2009: " ", 0x202F: " ", 0x0009: " ",
    0x2022: "*", 0x00B7: "*", 0x25AA: "*", 0x25CF: "*", 0x25E6: "*",
}


def plain(text: str) -> str:
    """Replace typographic characters one for one, so offsets stay valid."""
    return text.translate(_PLAIN_MAP)


def hidden_characters(text: str) -> list[int]:
    """Offsets of characters a reader cannot see, or that are drawn to look like another letter."""
    found: list[int] = []
    for index, ch in enumerate(text):
        if ch.isascii():
            if ord(ch) < 32 and ch not in "\n\r\t":
                found.append(index)
            continue
        category = unicodedata.category(ch)
        if category in ("Cf", "Cc", "Co", "Cs") or 0xFE00 <= ord(ch) <= 0xFE0F or 0xE0100 <= ord(ch) <= 0xE01EF:
            found.append(index)
    for match in re.finditer(r"[^\W\d_]+", text):
        word = match.group(0)
        if word.isascii():
            continue
        scripts = {unicodedata.name(ch, "?").split(" ")[0] for ch in word if ch.isalpha()}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "FULLWIDTH", "MATHEMATICAL"}:
            found.append(match.start())
    return sorted(set(found))


# ── Statements ───────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Piece:
    """One statement of the report: a sentence, a list item or a heading."""

    start: int
    end: int
    item: bool = False
    lead: int | None = None  # index of the sentence ending in ":" that introduces this list item


_ABBREVIATIONS = frozenset(
    "mr mrs ms dr prof no nos inc ltd corp co llc st jr sr vs etc approx acct ave blvd rd dept est fig sec "
    "jan feb mar apr jun jul aug sep sept oct nov dec a.m p.m u.s u.k e.g i.e n.a d.b.a dba esq ref".split()
)
_CAN_END = frozenset("inc ltd corp co llc st ave blvd rd jr sr etc a.m p.m u.s u.k n.a esq".split())
_STARTERS = frozenset(
    "the on in at he she it they this these those between from all after before during when while there our we his her "
    "its their a an no as each both following additionally furthermore subsequently however bank funds account customer "
    "subject deposits wires checks withdrawals based to".split()
)
_BULLET_RE = re.compile(r"\s*(?:[-*]\s+|\(?\d{1,2}[.)]\s+|\(?[A-Za-z]\)\s+|[A-Z]\.\)\s+)")
_SETS = frozenset("those such several one two three four five six seven eight nine ten eleven twelve every some most none cash checks wires deposits withdrawals transfers payments outgoing incoming".split())
_COUNTS_RE = re.compile(r"\s+\d{1,4}\s+(?:[A-Za-z-]+\s+){0,3}(?:deposits?|withdrawals?|wires?|transfers?|payments?|checks?|transactions?|purchases?)\s+(?:[A-Za-z]+\s+){0,2}(?:was|were|came|went|totaled|totaling)\b")
_END_RE = re.compile(r"[.!?]+[\"')\]]*(?=\s|$)")
_PAGE_NUMBER_RE = re.compile(r"\s*(?:page\s+)?\d{1,4}\s*$", re.IGNORECASE)


def _is_heading_line(line: str) -> bool:
    words = re.findall(r"[A-Za-z]+", line)
    if not words or len(words) > 9 or line.rstrip().endswith((".", ",", ";", ":")):
        return False
    letters = [c for c in line if c.isalpha()]
    if sum(c.isupper() for c in letters) >= 0.9 * len(letters) and len(letters) > 3:
        return True
    lowered = {w.lower() for w in words}
    return not any(c.isdigit() for c in line) and lowered <= HEADING_WORDS and bool(lowered - {"and", "of", "the", "to"})


HEADING_WORDS = frozenset(
    "who what when where why how suspicious activity report narrative introduction summary background subject subjects customer "
    "account accounts information initial transaction transactions history details detail detected description red flags flag "
    "and of the indicators indicator investigation institution institutions actions action taken conclusion comments comment "
    "additional factors concerning findings timeline law enforcement reports report parties party contact documentation "
    "supporting records pattern patterns deposits deposit withdrawals withdrawal wires wire transfers transfer checks check cash "
    "total totals amount amounts branch branches locations location period review typology analysis financial impact victim "
    "family member statements statement relationship authorities to typical procedures discovery part section case draft".split()
)


def _blocks(flat: str) -> list[tuple[int, int, bool]]:
    """Group lines into paragraphs, list items and headings: `(start, end, is_list_item)`.

    A pasted report may be wrapped at a fixed width or hold one paragraph per line. A line that left
    room for the next word ended on purpose, so what follows starts something new.
    """
    lines: list[tuple[int, str]] = []
    offset = 0
    for line in flat.splitlines(keepends=True):
        lines.append((offset, line.rstrip("\r\n").rstrip()))
        offset += len(line)
    width = max((len(body) for _, body in lines), default=0)
    out: list[tuple[int, int, bool]] = []
    start: int | None = None
    item = False
    end = 0
    for index, (offset, body) in enumerate(lines):
        if not body.strip() or _PAGE_NUMBER_RE.fullmatch(body):
            following = next((b for _, b in lines[index + 1 :] if b.strip() and not _PAGE_NUMBER_RE.fullmatch(b)), "")
            # A page break in the middle of a sentence is not the end of a paragraph.
            if start is not None and not (following.lstrip()[:1].islower() and flat[end - 1] not in ".!?:;"):
                out.append((start, end, item))
                start = None
            continue
        bullet = _BULLET_RE.match(body)
        begins = offset + len(body) - len(body.lstrip())
        if bullet is not None and bullet.end() < len(body):
            if start is not None:
                out.append((start, end, item))
            start, item, end = offset + bullet.end(), True, offset + len(body)
            continue
        if start is not None and lines[index - 1][1].strip():
            previous = lines[index - 1][1]
            next_word = body.split()[0]
            if width > 120 or len(previous) + 1 + len(next_word) <= 0.75 * width:
                out.append((start, end, item))
                start = None
        if _is_heading_line(body):
            if start is not None:
                out.append((start, end, item))
                start = None
            out.append((begins, offset + len(body), False))
            continue
        if start is None:
            start, item = begins, False
        end = offset + len(body)
    if start is not None:
        out.append((start, end, item))
    return out


def split_statements(text: str) -> list[Piece]:
    """Split a report into statements, keeping list items separate and tied to the line that introduces them."""
    flat = plain(text)
    blocks = _blocks(flat)
    pieces: list[Piece] = []
    lead: int | None = None
    for block_start, block_end, is_item in blocks:
        first_in_block = len(pieces)
        cursor = block_start
        for match in _END_RE.finditer(flat, block_start, block_end):
            if match.end() < block_end and not _ends_sentence(flat, match.start(), match.end(), block_start):
                continue
            pieces.append(Piece(cursor, match.end(), is_item, lead if is_item else None))
            cursor = match.end()
            while cursor < block_end and flat[cursor].isspace():
                cursor += 1
        if cursor < block_end:
            pieces.append(Piece(cursor, block_end, is_item, lead if is_item else None))
        if len(pieces) == first_in_block:
            continue
        last = pieces[-1]
        if flat[last.start : last.end].rstrip().endswith(":"):
            lead = len(pieces) - 1
        elif not is_item and lead is not None:
            introduced = pieces[first_in_block]
            is_line_after_lead = first_in_block == lead + 1 or (
                pieces[first_in_block - 1].lead == lead and pieces[first_in_block - 1].item
            )
            if is_line_after_lead and first_in_block == len(pieces) - 1 and _looks_like_list_line(flat[introduced.start : introduced.end]):
                pieces[first_in_block] = Piece(introduced.start, introduced.end, True, lead)
            else:
                lead = None
    return pieces


def _looks_like_list_line(line: str) -> bool:
    return len(line) <= 140 and bool(re.search(r"\d", line)) and not line.rstrip().endswith(".")


def _ends_sentence(flat: str, dot: int, after: int, block_start: int) -> bool:
    if flat[dot] in "!?":
        return True
    word_match = re.search(r"([A-Za-z][A-Za-z.]*|\d+)$", flat[block_start:dot])
    word = word_match.group(1).lower() if word_match else ""
    following = re.match(r"\s+[\"'(\[]*([A-Za-z]+|\d)", flat[after:])
    next_word = following.group(1) if following else ""
    if word in _ABBREVIATIONS or (len(word) == 1 and word.isalpha()):
        if word in _CAN_END and next_word.isdigit():  # "... to Orchid Bay Trading Co. 2 cash deposits were made ..."
            return _COUNTS_RE.match(flat, after) is not None
        if word in _CAN_END and next_word[:1].isupper() and len(next_word) > 2 and re.search(rf"\b{next_word}\b", flat[max(block_start, dot - 60) : dot]):
            return True  # "... was wired to Ostravia Metals Ltd. Ostravia Metals Ltd is ...": the same name again begins a sentence
        if word in _CAN_END and following is not None and "\n" in following.group(0) and next_word[:1].isupper():
            return True  # "... to Pellworth Homes Inc." ends a line, and "Stellan Payroll Services was paid ..." begins the next
        return word in _CAN_END and next_word[:1].isupper() and next_word.lower() in _STARTERS | _SETS
    return not (next_word and next_word[0].islower())


# ── What bank records can hold ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Noun:
    """What a phrase such as "cash deposits" can refer to in bank records."""

    label: str
    kinds: frozenset[str] | None  # None: any kind of transaction
    inflow: bool | None = None  # True: money in. False: money out. None: either


def _noun(label: str, kinds: str | None, inflow: bool | None = None) -> Noun:
    return Noun(label, frozenset(kinds.split()) if kinds is not None else None, inflow)


_PRE = r"(?:(?:outgoing|outbound|incoming|inbound|cash|bank|personal|business|debit|credit|domestic|international|foreign)\s+)"
_NOUN_PATTERNS: tuple[tuple[str, Noun], ...] = (
    (r"(?:cash|currency)\s+deposits?|deposits?\s+(?:of|in)\s+(?:cash|currency)", _noun("cash deposit", "cash_deposit", True)),
    (r"atm\s+(?:cash\s+)?withdrawals?|withdrawals?\s+(?:at|from)\s+(?:an?\s+)?atms?", _noun("ATM withdrawal", "atm_withdrawal", False)),
    (r"cash\s+withdrawals?|withdrawals?\s+(?:of|in)\s+(?:cash|currency)", _noun("cash withdrawal", "cash_withdrawal atm_withdrawal", False)),
    (r"(?:outgoing|outbound)\s+wires?(?:\s+transfers?)?|wire\s+(?:transfer\s+)?debits?", _noun("outgoing wire", "wire", False)),
    (r"(?:incoming|inbound)\s+wires?(?:\s+transfers?)?|wire\s+(?:transfer\s+)?credits?", _noun("incoming wire", "wire", True)),
    (r"wire\s+(?:transfers?|payments?|transactions?)|wires?", _noun("wire", "wire")),
    (r"cashier'?s\s+checks?|money\s+orders?", _noun("money order or cashier's check", "money_order")),
    (r"check\s+deposits?|deposited\s+checks?", _noun("check deposit", "check", True)),
    (r"(?:personal\s+|business\s+|paper\s+)?(?:checks?|cheques?)", _noun("check", "check")),
    (r"ach\s+(?:transfers?|credits?|debits?|payments?|deposits?|withdrawals?|transactions?)|direct\s+deposits?", _noun("ACH payment", "ach")),
    (r"(?:debit\s+|credit\s+)?card\s+(?:purchases?|payments?|transactions?|charges?)", _noun("card payment", "card", False)),
    (r"(?:bitcoin|crypto(?:currency)?|usdc|stablecoin)\s+(?:transfers?|purchases?|withdrawals?|transactions?|payments?)", _noun("crypto transfer", "crypto")),
    (r"deposits?|credits?", _noun("deposit", None, True)),
    (r"withdrawals?|debits?", _noun("withdrawal", None, False)),
    (r"(?:outgoing|outbound)\s+(?:transfers?|payments?)", _noun("outgoing payment", None, False)),
    (r"(?:incoming|inbound)\s+(?:transfers?|payments?)", _noun("incoming payment", None, True)),
    (r"(?:funds?\s+|money\s+|bank\s+)?transfers?", _noun("transfer", "wire ach transfer crypto book")),
    (r"payments?", _noun("payment", None)),
    (r"transactions?|events?|postings", _noun("transaction", None)),
    (r"(?:account\s+)?activity", _noun("transaction", None)),
)
_NOUN_RES = tuple((re.compile(rf"(?<![\w'-])(?:{p})(?![\w-])", re.IGNORECASE), n) for p, n in _NOUN_PATTERNS)

ANY_TRANSACTION = _noun("transaction", None)

_OUT_VERBS = r"sent|sends|sending|send|wired|wiring|transferr(?:ed|ing)|paid|paying|pays|remitted|remitting|withdrew|withdrawn|withdrawing|disbursed"
_IN_VERBS = r"received|receives|receive|deposited|depositing|collected|credited"
_VERB_RES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(rf"\b(?:{_OUT_VERBS})\b", re.IGNORECASE), "OUT"),
    (re.compile(rf"\b(?:{_IN_VERBS})\b", re.IGNORECASE), "IN"),
)
_VERB_NOUNS: dict[str, Noun] = {
    "wired": _noun("wire", "wire"),
    "wiring": _noun("wire", "wire"),
    "withdrew": _noun("withdrawal", None, False),
    "withdrawn": _noun("withdrawal", None, False),
    "withdrawing": _noun("withdrawal", None, False),
    "deposited": _noun("deposit", None, True),
    "depositing": _noun("deposit", None, True),
}
_MEDIUM_RE = re.compile(
    r"\b(?:in|by|via|through|using|with|as|from|at)\s+(?:an?\s+)?(atms?|(?<!from\s)(?<!at\s)(?:cash|currency|wires?(?:\s+transfers?)?|checks?|cheques?|ach|cards?|bitcoin|crypto(?:currency)?|"
    r"money\s+orders?|cashier'?s\s+checks?))(?:\s+(?:and|or)\s+(cash|wires?|checks?|cheques?|ach|cards?|bitcoin|crypto(?:currency)?|money\s+orders?))?\b",
    re.IGNORECASE,
)


def medium_kinds(word: str) -> frozenset[str]:
    """Record kinds meant by "in cash", "by wire", "by check" and so on."""
    w = word.lower()
    if w.startswith("atm"):
        return frozenset({"atm_withdrawal"})
    if w.startswith(("cash", "curr")) and not w.startswith("cashier"):
        return frozenset({"cash_deposit", "cash_withdrawal", "atm_withdrawal"})
    if w.startswith("wire"):
        return frozenset({"wire"})
    if w.startswith("ch"):
        return frozenset({"check"})
    if w.startswith("ach"):
        return frozenset({"ach"})
    if w.startswith("card"):
        return frozenset({"card"})
    if w.startswith(("bit", "cry")):
        return frozenset({"crypto"})
    return frozenset({"money_order"})


# ── Facts ────────────────────────────────────────────────────────────────────────────────────────


@dataclass
class Fact:
    """One recognised piece of a statement. `used` becomes true once a comparison has accounted for it."""

    kind: str
    start: int
    end: int
    word: str = ""
    amount: Decimal = _ZERO
    currency: str = ""
    first: date | None = None
    last: date | None = None
    month: int = 0
    day: int = 0
    minute: int = -1
    noun: Noun | None = None
    problem: str = ""  # why the words cannot be right as written, if so
    whole_dollars: bool = False
    used: bool = False
    extra: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_single_day(self) -> bool:
        return self.first is not None and self.first == self.last


_CURRENCY = {
    "$": "USD", "US$": "USD", "USD": "USD", "DOLLAR": "USD", "DOLLARS": "USD", "€": "EUR", "EUR": "EUR", "EURO": "EUR",
    "EUROS": "EUR", "£": "GBP", "GBP": "GBP", "POUND": "GBP", "POUNDS": "GBP", "₹": "INR", "INR": "INR", "R$": "BRL",
}
_CODES = r"USDC|PYUSD|USD|EUR|GBP|INR|CHF|JPY|CNY|CAD|AUD|MXN|BRL|BTC"
_FIGURE = r"\d{1,3}(?:,\d{1,3})+(?:\.\d+)?|\d+(?:\.\d+)?"
_THINGS = r"(?:transfers?|wires?|payments?|deposits?|withdrawals?|checks?|transactions?|credits?|debits?|activity)\b"  # "two USD transfers" is not two dollars
_MULT = r"(?:\s?(?P<mult>thousand|million|billion|[kKmMbB])(?![A-Za-z]))?"
_MONEY_RES = (
    re.compile(rf"(?<![\w$])(?P<cur>US\$|R\$|[$€£₹]|(?:{_CODES})(?=\s?\d))\s?(?P<num>{_FIGURE}){_MULT}(?![\w])"),
    re.compile(rf"(?<![\w$.,/-])(?P<num>{_FIGURE}){_MULT}\s?(?P<cur>dollars|euros|pounds|{_CODES})\b(?!\s+{_THINGS})", re.IGNORECASE),
)
# "7,850.00": two decimals and no sign. It is money unless a percentage or a time follows.
_BARE_MONEY_RE = re.compile(r"(?<![\w$€£₹.,/:-])(?P<num>\d{1,3}(?:,\d{3})+\.\d{2}|\d+\.\d{2})(?![\w/:]|[.,]\d|\s?(?:%|percent\b|per\s+cent\b|[ap]\.?m\b|times\b|days?\b|weeks?\b|months?\b|hours?\b))", re.IGNORECASE)
_SIGN_BEFORE_RE = re.compile(rf"(?:\b(?:{_CODES})|[$€£₹])\s*\Z")
_SIGN_AFTER_RE = re.compile(rf"\s?(?:dollars|euros|pounds|{_CODES})\b", re.IGNORECASE)
_NUM_WORD = "|".join(sorted(set(ONES) | set(TENS) | set(SCALES), key=len, reverse=True))
_NUM_PHRASE = rf"(?:{_NUM_WORD})(?:[\s-]+(?:and[\s-]+)?(?:{_NUM_WORD}))*"
_SPELLED_MONEY_RE = re.compile(rf"\b(?P<num>{_NUM_PHRASE})\s+(?P<cur>dollars|euros|pounds|USD|EUR|GBP)\b(?!\s+{_THINGS})", re.IGNORECASE)
_MULTIPLIER = {"k": 1_000, "thousand": 1_000, "m": 1_000_000, "million": 1_000_000, "b": 1_000_000_000, "billion": 1_000_000_000}
_SMALL_UNIT = frozenset({"USD", "EUR", "GBP", "INR", "CAD", "AUD", "CHF", "MXN", "BRL", "CNY"})

_MON = "|".join(sorted(MONTHS, key=len, reverse=True))
_YEAR = r"(?:19|20)\d{2}"
_ORD = r"(?:st|nd|rd|th)?"
_FULL_MONTHS = "January|February|March|April|May|June|July|August|September|October|November|December"

_ISO_TIME_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?\s?(Z|UTC|\+00:00)?(?:\s?UTC)?(?![\w:])")
_ISO_DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_MONTH_DAYS_RE = re.compile(
    rf"\b({_MON})\.?\s+(\d{{1,2}}){_ORD}\s?-\s?(\d{{1,2}}){_ORD}(?:,?\s+({_YEAR}))?\b(?!/)", re.IGNORECASE
)
_MONTH_THROUGH_RE = re.compile(
    rf"\b({_MON})\.?\s+(\d{{1,2}}){_ORD}\s+(?:to|through|thru|until)\s+(\d{{1,2}}){_ORD},?\s+({_YEAR})\b", re.IGNORECASE
)
_DAY_LIST_RE = re.compile(
    rf"\b({_MON})\.?\s+(\d{{1,2}}{_ORD}(?:,\s*\d{{1,2}}{_ORD})*,?\s+and\s+\d{{1,2}}{_ORD})(?:,?\s+({_YEAR}))?\b(?!\s*(?:{_MON}))", re.IGNORECASE
)
_MDY_RE = re.compile(rf"\b({_MON})\.?\s+(\d{{1,2}}){_ORD}(?:\s*,?\s+({_YEAR}))?\b(?![:/]\d)", re.IGNORECASE)
_DMY_RE = re.compile(rf"\b(\d{{1,2}}){_ORD}(?:\s+(?:of\s+)?|-)({_MON})\b\.?(?:(?:,?\s+|-)({_YEAR}))?", re.IGNORECASE)
_SLASH_RE = re.compile(r"(?<![\w/$.-])(\d{1,2})([/-])(\d{1,2})\2(\d{4}|\d{2})(?![\w/])")
_SLASH_SHORT_RE = re.compile(r"(?<![\w/$.-])(\d{1,2})/(\d{1,2})(?![\w/])")
_MONTH_YEAR_RE = re.compile(rf"\b({_MON})\.?,?\s+(?:of\s+)?({_YEAR})\b", re.IGNORECASE)
_MONTHS_YEAR_RE = re.compile(rf"\b({_FULL_MONTHS})\s*(?:and|through|to|-)\s*({_FULL_MONTHS})\s+(?:of\s+)?({_YEAR})\b")
_MONTH_ONLY_RE = re.compile(rf"\b({_FULL_MONTHS})\b(?!\.?,?\s+(?:of\s+)?\d|\s+(?:to|through|and|-)\s+(?:{_FULL_MONTHS})\s+(?:of\s+)?\d{{4}})")
_BEFORE_MAY_RE = re.compile(r"\b(?:in|of|during|for|since|through|and|to|until|by|this|last|entire|all|mid|early|late)[\s-]+$", re.IGNORECASE)
_YEAR_ONLY_RE = re.compile(rf"(?<=\b(?:in|of|In)\s)({_YEAR})\b(?![-/])")
_WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_WEEKDAY_BEFORE_RE = re.compile(rf"\b({'|'.join(_WEEKDAYS)}),?\s+$", re.IGNORECASE)

_CLOCK_RES = (
    re.compile(r"\b(\d{1,2})(?::(\d{2}))?\s?([ap])\.?\s?m\b\.?(?:\s?(UTC|GMT|[ECMP][SD]?T))?", re.IGNORECASE),
    re.compile(r"(?<![\d:])([01]?\d|2[0-3]):([0-5]\d)(?::[0-5]\d)?()(?:\s?(UTC|GMT|Z|[ECMP][SD]?T))?(?![\w:])"),
)
_UNIT = {"minute": 1, "hour": 60, "day": 1_440, "week": 10_080, "month": 43_800}
_DURATION_RE = re.compile(
    rf"\b(within|over|during|in|across|spanning)\s+(?:a\s+period\s+of\s+|the\s+span\s+of\s+|the\s+course\s+of\s+|less\s+than\s+|just\s+|only\s+|about\s+|approximately\s+)*"
    rf"(an?|\d{{1,3}}|{_NUM_PHRASE})[\s-]+(minute|hour|day|week|month)s?(?:[\s-]+(?:period|window|span))?(?:\s+of\s+(?:each\s+other|one\s+another))?\b(?!'s)",
    re.IGNORECASE,
)
_SAME_DAY_RE = re.compile(r"\b(?:all\s+)?(?:on|within|in|during)\s+(?:the\s+same|a\s+single|one|1)\s+(?:calendar\s+|business\s+)?day\b|\bsame[\s-]day\b", re.IGNORECASE)
_CONSECUTIVE_RE = re.compile(r"\b(?:on\s+)?consecutive\s+(business\s+|calendar\s+)?days\b", re.IGNORECASE)
_PERCENT_RE = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)\s?(?:%|percent\b|per\s+cent\b)", re.IGNORECASE)

_NUMBER_RE = re.compile(rf"(?<![\w$.,/-])(?:\d{{1,3}}(?:,\d{{3}})+|\d+)(?![\w%]|[.,]\d)|\b(?:a\s+)?dozen\b|\bboth\b|\bsingle\b|\b(?:{_NUM_PHRASE})\b", re.IGNORECASE)

_MASKED = r"(?=[\dXx*-]*\d)[\dXx*][\dXx*-]{2,}[\dXx*]"
_ACCOUNT_RES = (
    re.compile(rf"\b(?:accounts?|acct\.?|a/c)\s*(?:numbers?|no\.?|nos\.?)?\s*:?\s*#?\s?({_MASKED})(?![\w])", re.IGNORECASE),
    re.compile(rf"(?<!check\s)(?<!check)(?<!case\s)(?<!invoice\s)#\s?({_MASKED})(?![\w])", re.IGNORECASE),
    re.compile(r"\b(?:account\s+)?ending\s+(?:in\s+|with\s+)?(\d{3,6})\b", re.IGNORECASE),
)
_CHECK_NUMBER_RE = re.compile(r"\bcheck\s*(?:number|no\.?|#)\s*(\d{1,10})\b", re.IGNORECASE)

_WORD_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("RANGE", re.compile(r"\b(?:rang(?:e|es|ed|ing)(?:\s+(?:between|from))?|(?:in\s+)?amounts?\s+between|between|from)\b", re.IGNORECASE)),
    ("AVERAGE", re.compile(r"\b(?:on\s+average|averag(?:e|es|ed|ing)|mean)\b", re.IGNORECASE)),
    (
        "TOTAL",
        re.compile(
            r"\b(?:for\s+a\s+(?:combined\s+|grand\s+)?total\s+of|(?:a\s+)?(?:combined\s+|grand\s+|net\s+)?totals?(?:\s+of|\s+is|\s+was)?|total(?:l)?(?:ing|ed)|in\s+total|"
            r"(?:an?\s+|the\s+|in\s+)?aggregat(?:e|es|ed|ing)(?:\s+of)?|amount(?:s|ed|ing)?\s+to|(?:a\s+|the\s+)?sums?\s+(?:of|to)|summ(?:ed|ing)\s+to|"
            r"add(?:s|ed|ing)?\s+up\s+to|c[ao]m(?:e|es|ing)\s+to|worth|altogether|combined)\b",
            re.IGNORECASE,
        ),
    ),
    ("SAME_AMOUNT", re.compile(r"\b(?:in|for|of|all)?\s*(?:the\s+)?(?:exact\s+)?(?:same|identical|equal)\s+(?:dollar\s+)?(?:amounts?|values?|sums?)\b", re.IGNORECASE)),
    ("ALL", re.compile(r"\b(?:all(?:\s+of)?|every(?:\s+one\s+of)?|each\s+(?:and\s+every|one\s+of|of)|each(?=\s+(?:of\s+the\s+|such\s+)?(?:cash\s+|wire|check|deposit|withdrawal|transfer|payment|transaction|atm|ach)))\b", re.IGNORECASE)),
    ("EACH", re.compile(r"\b(?:each|apiece|a\s+piece|per\s+(?:deposit|wire|transfer|withdrawal|check|transaction)|always|individually)\b", re.IGNORECASE)),
    ("LARGEST", re.compile(r"\b(?:largest|biggest|highest|greatest|maximum)\b(?:\s+(?:single|individual))?", re.IGNORECASE)),
    ("SMALLEST", re.compile(r"\b(?:smallest|lowest|least|minimum)\b(?!\s+(?:of|\d))(?:\s+(?:single|individual))?", re.IGNORECASE)),
    ("BEFORE", re.compile(r"\b(?:before|prior\s+to|no\s+later\s+than)\b", re.IGNORECASE)),
    ("AFTER", re.compile(r"\b(?:after|later\s+than)\b", re.IGNORECASE)),
    ("FIRST", re.compile(r"\b(?:first|earliest)\b", re.IGNORECASE)),
    ("LAST", re.compile(r"\b(?:last|latest|final|most\s+recent)\b", re.IGNORECASE)),
    (
        "UNDER",
        re.compile(
            r"\b(?:(?:just|slightly|immediately|right|a\s+little|only\s+just)\s+)*(?:under|below|beneath|shy\s+of|short\s+of|less\s+than|lower\s+than)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "OVER",
        re.compile(r"\b(?:(?:just|slightly|well)\s+)?(?:over|above|more\s+than|greater\s+than|in\s+excess\s+of|higher\s+than|exceed(?:s|ed|ing)?|upwards\s+of)\b", re.IGNORECASE),
    ),
    ("AT_LEAST", re.compile(r"\b(?:at\s+least|no\s+less\s+than|not\s+less\s+than|a\s+minimum\s+of)\b", re.IGNORECASE)),
    ("AT_MOST", re.compile(r"\b(?:at\s+most|no\s+more\s+than|not\s+more\s+than|up\s+to|as\s+much\s+as|a\s+maximum\s+of|not\s+exceeding)\b", re.IGNORECASE)),
    ("ABOUT", re.compile(r"\b(?:approximately|approx\.?|about|around|roughly|nearly|almost|close\s+to|an\s+estimated)(?!\w)|~", re.IGNORECASE)),
    (
        "UNREAL",
        re.compile(
            r"\b(?:attempt(?:s|ed|ing)?|tried|trying|plan(?:s|ned|ning)?|intend(?:s|ed|ing)?|request(?:s|ed|ing)?|would|could|might|should|expect(?:s|ed|ing)?|"
            r"anticipat\w+|alleged(?:ly)?|reportedly|appear(?:s|ed)?|seem(?:s|ed)?|suspect(?:s|ed)?|believ\w+|declin\w+|refus\w+|cancel\w*|revers\w+|returned|reject\w*|"
            r"fail(?:s|ed|ing)?|propos\w+|if|whether|unless|typical(?:ly)?|usual(?:ly)?|normal(?:ly)?|claim(?:s|ed|ing)?|stated|said|told|according\s+to|"
            r"instructed|advised|asked|supposed(?:ly)?|presumabl[ey]|possibl[ey]|potential(?:ly)?|previous(?:ly)?|prior(?!\s+to)|another|others?|additional|also)\b|(?-i:\bmay\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "NOT",
        re.compile(
            r"\b(?:not|no|never|none|neither|nor|without|cannot|except|excluding|only|nothing|nobody|rather\s+than|instead\s+of|other\s+than|apart\s+from|zero)\b|n't\b",
            re.IGNORECASE,
        ),
    ),
)

JUDGEMENT_RE = re.compile(
    r"\b(?:structur\w+|suspicious\w*|suspicion\w*|unusual\w*|illegal\w*|illicit\w*|launder\w+|fraud\w*|criminal\w*|crimes?|evad\w+|evasion|avoid\w*|deliberate\w*|"
    r"intentional\w*|inconsistent\w*|excessive\w*|unexplained|abnormal\w*|atypical\w*|questionable|proceeds|schemes?|smurf\w*|layering|circumvent\w*|red\s+flags?|"
    r"indicat\w+|consistent\s+with|systematic\w*|dramatic\w*|sudden\w*|concerning)\b",
    re.IGNORECASE,
)

# Words that carry no claim of their own. Anything that could change the meaning of a sentence
# (not, only, attempted, consecutive, structured, another ...) must never be added here.
GLUE = frozenset(
    "a an the this that these those there here it its of to in on at by from for into onto with within during via per as and or then "
    "which who whom whose was were is are be been being has have had did do does "
    "made make makes making conducted conducting completed occurred occurring occur took take taken place executed processed posted posting posts "
    "cleared carried out recorded entered shown shows show happened moved moving went "
    "amount amounts value values figure figures money funds fund usd sum "
    "follows followed listed below respectively namely including includes included consisting consisted comprising comprised "
    "date dates dated day days time times period timeframe window eligible "
    "account accounts statement records record bank bank's row rows entry entries utc".split()
)
# Allowed between a number and its noun, where they add nothing: "five separate wires".
HARMLESS_MODIFIERS = frozenset("separate individual different distinct such said posted eligible following".split())

# ISO 3166 codes, with the short names people write. "Georgia", "Jordan" and "Chad" are left out: in a report they
# are far more often a state or a person.
_COUNTRY_LIST = (
    "AF Afghanistan;AL Albania;DZ Algeria;AD Andorra;AO Angola;AI Anguilla;AG Antigua and Barbuda|Antigua;AR Argentina;AM Armenia;AW Aruba;AU Australia;AT Austria;AZ Azerbaijan;"
    "BS Bahamas;BH Bahrain;BD Bangladesh;BB Barbados;BY Belarus;BE Belgium;BZ Belize;BJ Benin;BM Bermuda;BT Bhutan;BO Bolivia;BA Bosnia and Herzegovina|Bosnia;BW Botswana;BR Brazil;"
    "VG British Virgin Islands;BN Brunei;BG Bulgaria;BF Burkina Faso;BI Burundi;KH Cambodia;CM Cameroon;CA Canada;CV Cape Verde;KY Cayman Islands;CF Central African Republic;CL Chile;"
    "CN China;CO Colombia;KM Comoros;CG Republic of the Congo;CD Democratic Republic of the Congo;CK Cook Islands;CR Costa Rica;CI Ivory Coast;HR Croatia;CU Cuba;CW Curacao;CY Cyprus;"
    "CZ Czech Republic|Czechia;DK Denmark;DJ Djibouti;DM Dominica;DO Dominican Republic;EC Ecuador;EG Egypt;SV El Salvador;ER Eritrea;EE Estonia;SZ Eswatini;ET Ethiopia;FJ Fiji;"
    "FI Finland;FR France;GA Gabon;GM Gambia;DE Germany;GH Ghana;GI Gibraltar;GR Greece;GD Grenada;GT Guatemala;GG Guernsey;GN Guinea;GW Guinea-Bissau;GY Guyana;HT Haiti;HN Honduras;"
    "HK Hong Kong;HU Hungary;IS Iceland;IN India;ID Indonesia;IR Iran;IQ Iraq;IE Ireland;IM Isle of Man;IL Israel;IT Italy;JM Jamaica;JP Japan;KZ Kazakhstan;KE Kenya;XK Kosovo;"
    "KW Kuwait;KG Kyrgyzstan;LA Laos;LV Latvia;LB Lebanon;LS Lesotho;LR Liberia;LY Libya;LI Liechtenstein;LT Lithuania;LU Luxembourg;MO Macau|Macao;MG Madagascar;MW Malawi;MY Malaysia;"
    "MV Maldives;ML Mali;MT Malta;MH Marshall Islands;MR Mauritania;MU Mauritius;MX Mexico;MD Moldova;MC Monaco;MN Mongolia;ME Montenegro;MA Morocco;MZ Mozambique;MM Myanmar|Burma;"
    "NA Namibia;NR Nauru;NP Nepal;NL Netherlands;NZ New Zealand;NI Nicaragua;NE Niger;NG Nigeria;KP North Korea;MK North Macedonia;NO Norway;OM Oman;PK Pakistan;PW Palau;PA Panama;"
    "PG Papua New Guinea;PY Paraguay;PE Peru;PH Philippines;PL Poland;PT Portugal;PR Puerto Rico;QA Qatar;RO Romania;RU Russia|Russian Federation;RW Rwanda;KN Saint Kitts and Nevis;"
    "LC Saint Lucia;VC Saint Vincent and the Grenadines;WS Samoa;SM San Marino;SA Saudi Arabia;SN Senegal;RS Serbia;SC Seychelles;SL Sierra Leone;SG Singapore;SK Slovakia;SI Slovenia;"
    "SO Somalia;ZA South Africa;KR South Korea;SS South Sudan;ES Spain;LK Sri Lanka;SD Sudan;SR Suriname;SE Sweden;CH Switzerland;SY Syria;TW Taiwan;TJ Tajikistan;TZ Tanzania;TH Thailand;"
    "TG Togo;TO Tonga;TT Trinidad and Tobago;TN Tunisia;TR Turkey|Turkiye;TM Turkmenistan;TC Turks and Caicos Islands|Turks and Caicos;UG Uganda;UA Ukraine;"
    "AE United Arab Emirates|UAE|U.A.E.;GB United Kingdom|U.K.|England|Great Britain|Scotland|Wales;US United States|United States of America|U.S.|U.S.A.|USA;UY Uruguay;UZ Uzbekistan;"
    "VU Vanuatu;VE Venezuela;VN Vietnam;YE Yemen;ZM Zambia;ZW Zimbabwe"
)
COUNTRY_CODES: dict[str, str] = {name.lower(): entry[:2] for entry in _COUNTRY_LIST.split(";") if entry for name in entry[3:].split("|")}
_COUNTRY_RE = re.compile(
    r"(?<![\w-])(?:the\s+)?(" + "|".join(re.escape(c) for c in sorted(COUNTRY_CODES, key=len, reverse=True)) + r")(?![\w-])", re.IGNORECASE
)
_COUNTRY_CODE_RE = re.compile(r"(?<![\w-])(US|UK|UAE)(?![\w$-])")


class StatementReader:
    """Find every fact in one statement. Overlapping matches keep the first, most specific reading."""

    def __init__(self, names: Mapping[str, str] | None = None, *, within: str | None = None, currency: str = "") -> None:
        """`within` is the report itself: with thousands of names on file, only those it mentions matter.

        `currency` is what an amount without a sign is in: the one currency of the records, or nothing when they have several.
        """
        self._currency = currency
        self._names = {plain(k).lower(): v for k, v in (names or {}).items() if len(k.strip()) >= 2}
        if within is not None:
            lowered = plain(within).lower()
            tokens = set(re.findall(r"[\w'&-]+", lowered))
            self._names = {k: v for k, v in self._names.items() if (first := re.match(r"[\w'&-]+", k)) is None or (first.group(0) in tokens and k in lowered)}
        ordered = sorted(self._names, key=len, reverse=True)
        self._name_re = (
            re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(plain(n)) for n in ordered) + r")(?![\w-])", re.IGNORECASE) if ordered else None
        )

    def read(self, flat: str, start: int, end: int, *, only_values: bool = False) -> list[Fact]:
        """Return the facts in `flat[start:end]`, ordered by position. `flat` must come from `plain`.

        `only_values` leaves out every word and keeps the figures: amounts, dates, numbers, countries.
        """
        text = flat[start:end]
        taken = bytearray(len(text))
        facts: list[Fact] = []

        def add(fact: Fact | None) -> None:
            if fact is None or any(taken[fact.start : fact.end]):
                return
            taken[fact.start : fact.end] = b"\x01" * (fact.end - fact.start)
            fact.start += start
            fact.end += start
            facts.append(fact)

        if self._name_re is not None:
            for m in self._name_re.finditer(text):
                add(Fact("PARTY", m.start(), m.end(), word=self._names[m.group(0).lower()]))
        for m in _CHECK_NUMBER_RE.finditer(text):
            add(Fact("CHECK_NUMBER", m.start(), m.end(), word=m.group(1)))
        for account_re in _ACCOUNT_RES:
            for m in account_re.finditer(text):
                add(Fact("ACCOUNT", m.start(), m.end(), word=m.group(1)))
        for m in _BARE_MONEY_RE.finditer(text) if self._currency else ():
            if _SIGN_BEFORE_RE.search(text, 0, m.start()) or _SIGN_AFTER_RE.match(text, m.end()):
                continue  # "USD 303588.57" says its currency, and is read with it below
            add(Fact("MONEY", m.start(), m.end(), amount=Decimal(m.group("num").replace(",", "")), currency=self._currency))
        for fact in _read_dates(text):
            add(fact)
        for money_re in _MONEY_RES:
            for m in money_re.finditer(text):
                add(_money(m))
        for m in _SPELLED_MONEY_RE.finditer(text):
            value = parse_english_number(m.group("num"))
            if value:
                add(Fact("MONEY", m.start(), m.end(), amount=Decimal(value), currency=_CURRENCY[m.group("cur").upper()], whole_dollars=True))
        for clock_re in _CLOCK_RES:
            for m in clock_re.finditer(text):
                add(_clock(m))
        for m in _PERCENT_RE.finditer(text):
            add(Fact("PERCENT", m.start(), m.end(), amount=Decimal(m.group(1))))
        if only_values:
            for m in _COUNTRY_RE.finditer(text):
                add(Fact("COUNTRY", m.start(), m.end(), word=COUNTRY_CODES[re.sub(r"\s+", " ", m.group(1).lower())]))
            for m in _COUNTRY_CODE_RE.finditer(text):
                add(Fact("COUNTRY", m.start(), m.end(), word={"UK": "GB", "UAE": "AE"}.get(m.group(1), m.group(1))))
            for m in re.finditer(r"\b(?:between|from)\b", text, re.IGNORECASE):
                add(Fact("RANGE", m.start(), m.end(), word=m.group(0).lower()))
            for m in _NUMBER_RE.finditer(text):
                if m.group(0).lower() not in ("both", "single"):
                    add(_number(m))
            return sorted(facts, key=lambda f: f.start)
        for m in _SAME_DAY_RE.finditer(text):
            add(Fact("SAME_DAY", m.start(), m.end()))
        for m in _CONSECUTIVE_RE.finditer(text):
            add(Fact("CONSECUTIVE", m.start(), m.end(), word=(m.group(1) or "").strip().lower()))
        for m in _DURATION_RE.finditer(text):
            size = 1 if m.group(2).lower() in ("a", "an") else int(m.group(2)) if m.group(2).isdigit() else parse_english_number(m.group(2))
            if size:
                add(Fact("DURATION", m.start(), m.end(), word=m.group(1).lower(), minute=size * _UNIT[m.group(3).lower()], extra=(m.group(3).lower(),)))
        for m in _MEDIUM_RE.finditer(text):
            add(Fact("MEDIUM", m.start(), m.end(), extra=tuple(g for g in m.groups() if g)))
        for noun_re, noun in _NOUN_RES:
            for m in noun_re.finditer(text):
                add(Fact("NOUN", m.start(), m.end(), word=m.group(0).lower(), noun=noun))
        for verb_re, direction in _VERB_RES:
            for m in verb_re.finditer(text):
                add(Fact("VERB", m.start(), m.end(), word=direction, noun=_VERB_NOUNS.get(m.group(0).lower())))
        for m in _COUNTRY_RE.finditer(text):
            add(Fact("COUNTRY", m.start(), m.end(), word=COUNTRY_CODES[re.sub(r"\s+", " ", m.group(1).lower())]))
        for m in _COUNTRY_CODE_RE.finditer(text):
            add(Fact("COUNTRY", m.start(), m.end(), word={"UK": "GB", "UAE": "AE"}.get(m.group(1), m.group(1))))
        for kind, word_re in _WORD_RES:
            for m in word_re.finditer(text):
                add(Fact(kind, m.start(), m.end(), word=re.sub(r"\s+", " ", m.group(0).lower())))
        for m in _NUMBER_RE.finditer(text):
            add(_number(m))
        return sorted(facts, key=lambda f: f.start)


def _money(m: re.Match[str]) -> Fact | None:
    raw = m.group("num")
    currency_word = m.group("cur").strip().upper()
    currency = _CURRENCY.get(currency_word, currency_word)
    problem = ""
    digits = raw.replace(",", "")
    if currency in _SMALL_UNIT:
        groups = raw.split(".")[0].split(",")
        if re.fullmatch(r"\d{1,3}\.\d{3}", raw):
            problem = f"written with a point; it reads as {raw}, not {raw.replace('.', ',')}"
            digits = raw.replace(".", "")
        elif len(groups) > 1 and currency != "INR" and any(len(g) != 3 for g in groups[1:]):
            problem = "the comma is in the wrong place"
    try:
        value = Decimal(digits)
    except ArithmeticError:
        return None
    mult = m.group("mult")
    if mult:
        value *= _MULTIPLIER[mult.lower()]
    return Fact("MONEY", m.start(), m.end(), amount=value, currency=currency, problem=problem, whole_dollars="." not in raw or bool(mult) or bool(problem))


def _number(m: re.Match[str]) -> Fact | None:
    word = re.sub(r"\s+", " ", m.group(0).lower())
    if word.endswith("dozen"):
        value: int | None = 12
    elif word == "both":
        value = 2
    elif word == "single":
        value = 1
    elif word[0].isdigit():
        value = int(word.replace(",", ""))
    else:
        value = parse_english_number(word)
    return None if value is None else Fact("NUMBER", m.start(), m.end(), word=word, amount=Decimal(value))


def _clock(m: re.Match[str]) -> Fact | None:
    hour, minute = int(m.group(1)), int(m.group(2) or 0)
    half = (m.group(3) or "").lower()
    if half:
        if not 1 <= hour <= 12:
            return None
        hour = hour % 12 + (12 if half == "p" else 0)
    zone = (m.group(4) or "").upper()
    return Fact("TIME", m.start(), m.end(), minute=hour * 60 + minute, word="UTC" if zone in ("UTC", "GMT", "Z") else zone)


def _day(year: int, month: int, day: int) -> date | None:
    try:
        return date(year, month, day)
    except ValueError:
        return None


def month_span(year: int, month: int) -> tuple[date, date]:
    first = date(year, month, 1)
    following = date(year + 1, 1, 1) if month == 12 else date(year, month + 1, 1)
    return first, following - timedelta(days=1)


def _dated(m: re.Match[str], year: str | None, month: int, day: int) -> Fact | None:
    """A single day, or a fact that carries the reason why no such day exists."""
    if not 1 <= month <= 12 or not 1 <= day <= 31:
        return None
    fact = Fact("DAY", m.start(), m.end(), month=month, day=day)
    if year:
        found = _day(int(year) + (2000 if len(year) == 2 and int(year) < 70 else 1900 if len(year) == 2 else 0), month, day)
        if found is None:
            fact.problem = "there is no such date"
        fact.first = fact.last = found
    elif _day(2024, month, day) is None:
        fact.problem = "there is no such date"
    return fact


def _read_dates(text: str) -> Iterable[Fact]:
    for m in _ISO_TIME_RE.finditer(text):
        found = _day(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if found is not None:
            yield Fact("DAY", m.start(), m.end(), first=found, last=found, month=found.month, day=found.day,
                       minute=int(m.group(4)) * 60 + int(m.group(5)), word="UTC")
    for m in _ISO_DATE_RE.finditer(text):
        yield _dated(m, m.group(1), int(m.group(2)), int(m.group(3))) or Fact("DAY", m.start(), m.end(), problem="there is no such date")
    for pattern in (_MONTH_DAYS_RE, _MONTH_THROUGH_RE):
        for m in pattern.finditer(text):
            month, first_day, last_day = MONTHS[m.group(1).lower()], int(m.group(2)), int(m.group(3))
            if 1 <= first_day < last_day <= 31:
                year = m.group(4)
                yield Fact(
                    "SPAN", m.start(), m.end(), month=month, day=first_day, extra=(str(last_day),),
                    first=_day(int(year), month, first_day) if year else None, last=_day(int(year), month, last_day) if year else None,
                )
    for m in _DAY_LIST_RE.finditer(text):
        month = MONTHS[m.group(1).lower()]
        for index, d in enumerate(re.finditer(r"\d{1,2}", m.group(2))):
            begin = m.start() if index == 0 else m.start(2) + d.start()
            is_last = d.end() >= len(m.group(2)) - 2
            fact = _dated(m, m.group(3), month, int(d.group(0)))
            if fact is not None:
                fact.start, fact.end = begin, m.end() if is_last else m.start(2) + d.end()
                yield fact
    for m in _MDY_RE.finditer(text):
        fact = _dated(m, m.group(3), MONTHS[m.group(1).lower()], int(m.group(2)))
        if fact is not None:
            before = _WEEKDAY_BEFORE_RE.search(text[: m.start()])
            if before is not None:
                fact.start = before.start()
                if fact.first is not None and _WEEKDAYS[fact.first.weekday()] != before.group(1).lower():
                    fact.problem = f"that date was a {_WEEKDAYS[fact.first.weekday()].capitalize()}"
            yield fact
    for m in _DMY_RE.finditer(text):
        yield from filter(None, [_dated(m, m.group(3), MONTHS[m.group(2).lower()], int(m.group(1)))])
    for m in _SLASH_RE.finditer(text):
        a, b = int(m.group(1)), int(m.group(3))
        yield from filter(None, [_dated(m, m.group(4), a, b) if a <= 12 else _dated(m, m.group(4), b, a)])
    for m in _SLASH_SHORT_RE.finditer(text):
        yield from filter(None, [_dated(m, None, int(m.group(1)), int(m.group(2)))])
    for m in _MONTHS_YEAR_RE.finditer(text):
        year, first_month, last_month = int(m.group(3)), MONTHS[m.group(1).lower()], MONTHS[m.group(2).lower()]
        if first_month < last_month and ("and" not in m.group(0) or last_month == first_month + 1):
            yield Fact("SPAN", m.start(), m.end(), first=month_span(year, first_month)[0], last=month_span(year, last_month)[1], month=first_month, word="months")
    for m in _MONTH_YEAR_RE.finditer(text):
        first, last = month_span(int(m.group(2)), MONTHS[m.group(1).lower()])
        yield Fact("SPAN", m.start(), m.end(), first=first, last=last, month=first.month, word="month")
    for m in _MONTH_ONLY_RE.finditer(text):
        if m.group(1) not in ("May", "March", "August") or _BEFORE_MAY_RE.search(text[: m.start()]):  # also words and names
            yield Fact("SPAN", m.start(), m.end(), month=MONTHS[m.group(1).lower()], word="month")
    for m in _YEAR_ONLY_RE.finditer(text):
        yield Fact("SPAN", m.start(), m.end(), first=date(int(m.group(1)), 1, 1), last=date(int(m.group(1)), 12, 31), word="year")


# ── Years and ranges ─────────────────────────────────────────────────────────────────────────────

_JOIN_RE = re.compile(r"\s*,?\s*(?:to|through|thru|until|till|and|-|up\s+to(?:\s+and\s+including)?)\s*", re.IGNORECASE)


def settle_years(facts: list[Fact], *, covered: tuple[date, date] | None, fallback_year: int | None) -> int | None:
    """Give a year to dates written without one. Returns the last year the statement leaves in force."""
    dated = [f for f in facts if f.kind in ("DAY", "SPAN")]
    for index, fact in enumerate(dated):
        if fact.first is not None or fact.problem or fact.month == 0:
            continue
        anchor = next((f for f in dated[index + 1 :] if f.first is not None), None) or next((f for f in reversed(dated[:index]) if f.first is not None), None)
        year: int | None = None
        if anchor is not None and anchor.first is not None:
            year = anchor.first.year
            if anchor.start > fact.start and fact.month > anchor.first.month + 6:
                year -= 1
        elif covered is not None:
            margin = timedelta(days=45)
            fits = [
                y
                for y in range(covered[0].year, covered[1].year + 1)
                if (d := _day(y, fact.month, max(fact.day, 1))) is not None and covered[0] - margin <= d <= covered[1] + margin
            ]
            year = fits[0] if len(fits) == 1 else covered[0].year if covered[0].year == covered[1].year else None
        year = year if year is not None else fallback_year
        if year is None:
            continue
        if fact.word == "month":
            fact.first, fact.last = month_span(year, fact.month)
        elif fact.kind == "SPAN":
            fact.first, fact.last = _day(year, fact.month, fact.day), _day(year, fact.month, int(fact.extra[0]))
        else:
            fact.first = fact.last = _day(year, fact.month, fact.day)
            if fact.first is None:
                fact.problem = "there is no such date"
    known = [f.first.year for f in dated if f.first is not None]
    return known[-1] if known else fallback_year


def join_date_ranges(flat: str, facts: list[Fact]) -> list[Fact]:
    """Turn "between June 3 and June 12" or "June 3 through June 12" into one stretch of time."""
    out: list[Fact] = []
    index = 0
    while index < len(facts):
        fact = facts[index]
        following = facts[index + 1] if index + 1 < len(facts) else None
        if (
            following is not None
            and fact.kind in ("DAY", "SPAN")
            and following.kind in ("DAY", "SPAN")
            and fact.first is not None
            and following.last is not None
            and _JOIN_RE.fullmatch(flat[fact.end : following.start])
        ):
            joined_by_and = "and" in flat[fact.end : following.start].lower()
            opener = out[-1] if out and out[-1].kind == "RANGE" and not flat[out[-1].end : fact.start].strip() else None
            if not joined_by_and or (opener is not None and "between" in opener.word):
                span = Fact(
                    "SPAN", opener.start if opener is not None else fact.start, following.end, first=fact.first, last=following.last,
                    minute=fact.minute, extra=(str(following.minute),), word="range",
                )
                if fact.first > following.last:
                    span.problem = "the period ends before it begins"
                if opener is not None:
                    out.pop()
                out.append(span)
                index += 2
                continue
        out.append(fact)
        index += 1
    return out


# ── Counts and the roles amounts play ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Problem:
    """Something the records, or the report itself, contradict."""

    code: str
    start: int
    end: int
    said: str
    found: str
    record_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Counted:
    """A counted thing: "seven cash deposits", or "three of the five wires"."""

    noun: Fact
    number: Fact | None = None
    part_of: Fact | None = None  # the five, in "three of the five wires"
    loose: bool = False  # "a check": at least one, not exactly one


_BETWEEN_NUMBER_AND_NOUN = re.compile(r"(?:\s+[a-z][a-z'-]*,?){0,4}\s+", re.IGNORECASE)
_NOT_MODIFIERS = frozenset("the of to in on at for and or was were is are by from with who which that than as total totaling each per a an".split())
_ONE_RE = re.compile(r"\b(an?|one|another|single)((?:\s+[a-z][a-z'-]*){0,3})\s+$", re.IGNORECASE)


def _is_modifier_gap(gap: str) -> bool:
    return _BETWEEN_NUMBER_AND_NOUN.fullmatch(gap) is not None and not (set(re.findall(r"[a-z'-]+", gap.lower())) & _NOT_MODIFIERS)


def counted_nouns(flat: str, facts: list[Fact], start: int) -> list[Counted]:
    """Pair each noun with the number in front of it, if there is one."""
    out: list[Counted] = []
    for index, fact in enumerate(facts):
        if fact.kind != "NOUN":
            continue
        before = [f for f in facts[:index] if f.kind == "NUMBER"]
        number = before[-1] if before and _is_modifier_gap(flat[before[-1].end : fact.start]) else None
        between = facts[index - 1] if index else None
        if number is None and before and between is not None and between.kind in ("MONEY", "LARGEST", "SMALLEST", "FIRST", "LAST", "UNDER", "OVER"):
            left, right = flat[before[-1].end : between.start], flat[between.end : fact.start]
            if not left.strip(" $") and (not right.strip() or _is_modifier_gap(right)):
                number = before[-1]
        if number is not None:
            whole = before[-2] if len(before) > 1 and re.fullmatch(
                r"\s+of\s+(?:the\s+|these\s+|those\s+|his\s+|her\s+|its\s+|their\s+)?", flat[before[-2].end : number.start], re.IGNORECASE
            ) else None
            out.append(Counted(fact, whole, number) if whole is not None else Counted(fact, number))
            continue
        article = _ONE_RE.search(flat[max(start, fact.start - 60) : fact.start])
        loose = article is not None and article.group(1).lower() in ("a", "an") and not (set(article.group(2).lower().split()) & _NOT_MODIFIERS)
        out.append(Counted(fact, loose=loose))
    return out


@dataclass(frozen=True)
class Amount:
    """An amount and the part it plays in its statement."""

    fact: Fact
    role: str  # plain, total, each, average, low, high, largest, smallest, first, last
    near: bool = False  # "approximately"
    cues: tuple[Fact, ...] = ()  # the words that gave it this role
    partner: Fact | None = None  # the other end of a range
    bound: str = ""  # under, over, at_least, at_most


_LINK = re.compile(
    r"[\s,:;()\"'-]*(?:(?:of|for|the|a|an|is|was|were|are|in|at|amounts?|amounting|to|sums?|values?|with|being|by|only|dollar|and|deposit|wire|check|withdrawal|transfer|"
    r"one|single|individual|deposits|wires|checks|withdrawals|transfers|transaction|transactions|payment|payments|size|cash)[\s,:()]*)*",
    re.IGNORECASE,
)
_SHORT_LINK = re.compile(r"[\s,:(]*(?:(?:of|for|the|a|an|is|was|were|in|at|amounts?|amount\s+of|to|sum|value|with)\s+)*[\s(]*", re.IGNORECASE)
_RANGE_JOIN = re.compile(r"\s*(?:and|to|through|-)\s*(?:about\s+|approximately\s+)?", re.IGNORECASE)
_BOUNDS = {"UNDER": "under", "OVER": "over", "AT_LEAST": "at_least", "AT_MOST": "at_most"}
_ROLE_WORDS = {
    "TOTAL": "total", "AVERAGE": "average", "EACH": "each", "ALL": "each", "LARGEST": "largest", "SMALLEST": "smallest", "FIRST": "first", "LAST": "last",
}


def read_amounts(flat: str, facts: list[Fact]) -> list[Amount]:
    """Decide what each amount in a statement stands for: a total, each one, an average, one end of a range."""
    out: list[Amount] = []
    money = [i for i, f in enumerate(facts) if f.kind == "MONEY"]
    skip: set[int] = set()
    for position, index in enumerate(money):
        if index in skip:
            continue
        fact = facts[index]
        cues: list[Fact] = []
        near = False
        bound = ""
        back = index - 1
        edge = fact.start
        while back >= 0 and facts[back].kind in ("ABOUT", *_BOUNDS) and _SHORT_LINK.fullmatch(flat[facts[back].end : edge]):
            if facts[back].kind == "ABOUT":
                near = True
            else:
                bound = _BOUNDS[facts[back].kind]
            cues.append(facts[back])
            edge = facts[back].start
            back -= 1
        previous = facts[back] if back >= 0 else None
        follower = facts[money[position + 1]] if position + 1 < len(money) else None
        opener = previous if previous is not None and previous.kind == "RANGE" and _SHORT_LINK.fullmatch(flat[previous.end : edge]) else None
        if follower is not None and _RANGE_JOIN.fullmatch(flat[fact.end : follower.start]):
            joined = flat[fact.end : follower.start].lower()
            if opener is not None or "and" not in joined:
                span_cues = (*cues, opener) if opener is not None else tuple(cues)
                out.append(Amount(fact, "low", near, span_cues, follower))
                out.append(Amount(follower, "high", near, span_cues, fact))
                skip.add(money[position + 1])
                continue
        role = "plain"
        for candidate in reversed(facts[max(0, back - 3) : back + 1]):
            if candidate.kind in _ROLE_WORDS and _LINK.fullmatch(flat[candidate.end : edge]):
                role = _ROLE_WORDS[candidate.kind]
                cues.append(candidate)
                break
            if candidate.kind not in ("NOUN", "VERB", "NUMBER") or (candidate.kind == "NUMBER" and bound == ""):
                break
        after = facts[index + 1] if index + 1 < len(facts) else None
        if after is not None and role == "plain":
            gap = flat[fact.end : after.start]
            if after.kind == "EACH" and re.fullmatch(r"\s*,?\s*(?:for\s+)?", gap):
                role = "each"
                cues.append(after)
            elif after.kind == "TOTAL" and after.word in ("in total", "total", "altogether", "combined", "in aggregate", "in the aggregate") and re.fullmatch(r"\s*,?\s*", gap):
                role = "total"
                cues.append(after)
            elif after.kind == "NOUN" and re.fullmatch(r"\s+", gap):
                role = "each"  # "three $9,500 wires"
        out.append(Amount(fact, role, near, tuple(cues), None, bound))
    return out
