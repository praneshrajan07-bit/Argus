"""The judge: this one file decides whether a sentence about a table is proven.

It takes a report and a table and gives every sentence one of three answers:

    PROVEN   the sentence has exactly one meaning in the small language below, and the table shows it
    WRONG    it has one meaning, and the table shows something else
    PERSON   it is not in the language, or the table cannot show it either way

It uses no AI, no network, no files and nothing outside Python's standard library. The same text and the same
table always give the same answer. Everything else in this project only helps to write the text or to show the
answer. If this file is right, a sentence that is false of the table is never marked as proven, whoever wrote it.

How to read it: numbers and dates, the table, the words a report defines, the slots, and then the language. The
language is the list of `@form(...)`. Each form is one line of English, and the lines under it say exactly what it
means. A sentence is read only when every word of it has a place in a form. There are no synonyms, no pronouns and
no guesses.

One rule stands behind all others: a sentence is proven only when every fair way to read it is true. Where English
leaves something open (each or together, by number or by amount, opened or still open), it goes to a person, with a
hint how to write it so that it says one thing.
"""
from __future__ import annotations

import csv
import hashlib
import io
import re
import unicodedata
from calendar import monthrange
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from fractions import Fraction
from functools import cached_property, partial
from itertools import combinations, pairwise
from typing import Any

VERSION = "0.1.0"
MAX_REPORT, MAX_TABLE = 200_000, 50_000_000  # characters


class CannotRead(ValueError):
    """The table or the words cannot be used at all. The message says why, and what to do."""


class CannotShow(Exception):
    """The sentence was read, but this table cannot settle it."""


_SAME = str.maketrans({"\u00a0": " ", "\u202f": " ", "\u2009": " ", "“": '"', "”": '"', "’": "'", "‘": "'", "−": "-", "‑": "-", "\t": " "})
_HIDDEN = re.compile("[\u00ad\u200b-\u200d\u2060\ufe00-\ufe0f\ufeff]")  # take no room and change nothing that a reader sees
_UNSEEN = re.compile("[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2061-\u206f\U000e0000-\U000e01ef]")  # orders to a machine or a screen


def clean(text: str) -> str:
    """The same text for every system: one kind of line end, and without marks that nobody can see."""
    return _HIDDEN.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


# ── Numbers ──────────────────────────────────────────────────────────────────────────────────────────────────────

_NUMBER = re.compile(r"([-+(]?)\s*([$€£¥₹]?)\s*([-+]?)([0-9]+(?:,[0-9]{2,3})*)(\.[0-9]+)?\s*([€£%]?)(\)?)")
_GROUPED = re.compile(r"[0-9]{1,3}(?:,[0-9]{3})+|[0-9]{1,2}(?:,[0-9]{2})*,[0-9]{3}|[0-9]+")  # 1,234,567 or 12,34,567


@dataclass(frozen=True)
class Num:
    """A number as it was written: its value, how many decimals it shows, and its sign ($, %, ...)."""

    value: Fraction
    places: int = 0
    unit: str = ""
    step: Fraction = Fraction(0)  # of "1.5 million" the last figure stands for 100,000


_WITH_COMMA = re.compile(r"[^0-9]*(?:[0-9]{1,3}(?:[. ][0-9]{3})+|[0-9]+)(?:,[0-9]+)?[^0-9]*")


def read_number(text: str, comma: bool = False) -> Num | None:
    """`$1,234.50`, `(12.00)`, `-3`, `86.8%`. Anything else, such as `12,34` or `N/A`, is not a number. With `comma`, the
    decimals stand behind a comma, as in `1.234,50`."""
    text = text.translate(_SAME).strip()
    if comma:
        if not _WITH_COMMA.fullmatch(text):
            return None
        text = re.sub(r"(?<=[0-9])[. ](?=[0-9])", "", text).replace(",", ".")
    m = _NUMBER.fullmatch(text)
    if m is None or not _GROUPED.fullmatch(m[4]) or (m[1] == "(") != (m[7] == ")") or (m[2] and m[6]):
        return None
    value = Fraction(m[4].replace(",", "") + (m[5] or ""))
    return Num(-value if "-" in (m[1], m[3]) or m[1] == "(" else value, len(m[5] or ".") - 1, m[2] or m[6])


def rounded(value: Fraction, places: int) -> Fraction:
    """Half away from zero, as people round."""
    whole, rest = divmod(abs(value) * 10**places, 1)
    whole += rest >= Fraction(1, 2)
    return Fraction(int(whole) if value >= 0 else -int(whole), 10**places)


def say(value: Fraction, places: int = 0, unit: str = "") -> str:
    """A number for a person to read, with more decimals when it would otherwise look like another number."""
    while places < 6 and rounded(value, places) != value:
        places += 1
    whole, part = divmod(abs(rounded(value, places)), 1)
    text = f"{int(whole):,}" + (f".{int(part * 10**places):0{places}d}" if places else "")
    return ("-" if value < 0 else "") + (unit if unit != "%" else "") + text + ("%" if unit == "%" else "")


# ── Dates ────────────────────────────────────────────────────────────────────────────────────────────────────────

MONTH_NAMES = "January February March April May June July August September October November December".split()
MONTHS = {name.lower(): n for n, name in enumerate(MONTH_NAMES, 1)}
_SHORT = {**{name[:3]: n for name, n in MONTHS.items()}, "sept": 9, **MONTHS}
_CLOCK = r"(?:[T ]\s*[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?\s*(?:[AaPp][Mm])?\s*(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?"
_MOMENT = re.compile(r"([0-9]{1,2}):([0-9]{2})(?::([0-9]{2}))?(?:\.[0-9]+)?\s*([AaPp][Mm])?")
_ISO = re.compile(r"([0-9]{4})[-/]([0-9]{1,2})[-/]([0-9]{1,2})" + _CLOCK)
_NUMERIC = re.compile(r"([0-9]{1,2})([/.-])([0-9]{1,2})\2([0-9]{4}|[0-9]{2})" + _CLOCK)
_DAY_THEN_MONTH = re.compile(r"([0-9]{1,2})[- ]([A-Za-z]+)\.?[- ]([0-9]{4}|[0-9]{2})" + _CLOCK)
_MONTH_THEN_DAY = re.compile(r"([A-Za-z]+)\.? ([0-9]{1,2}),? ([0-9]{4})" + _CLOCK)


def _day(year: int, month: int, day: int) -> date | None:
    year = year if year > 99 else 2000 + year if year < 30 else 1900 + year  # as spreadsheets read 29 and 30
    try:
        return date(year, month, day) if 1800 <= year < 2200 else None  # 9999-12-31 says "no end", and is no day
    except ValueError:
        return None


def read_date(text: str, day_first: bool = False) -> date | None:
    text = text.strip()
    if m := _ISO.fullmatch(text):
        return _day(int(m[1]), int(m[2]), int(m[3]))
    if m := _NUMERIC.fullmatch(text):
        month, day = (m[3], m[1]) if day_first else (m[1], m[3])
        return _day(int(m[4]), int(month), int(day))
    if (m := _DAY_THEN_MONTH.fullmatch(text)) and m[2].lower() in _SHORT:
        return _day(int(m[3]), _SHORT[m[2].lower()], int(m[1]))
    if (m := _MONTH_THEN_DAY.fullmatch(text)) and m[1].lower() in _SHORT:
        return _day(int(m[3]), _SHORT[m[1].lower()], int(m[2]))
    return None


def read_clock(text: str) -> int:
    """The second of the day, or -1 when the cell gives a day only."""
    m = _MOMENT.search(text)
    return -1 if m is None else 3600 * (int(m[1]) % 12 + 12 * (m[4].lower() == "pm") if m[4] else int(m[1])) + 60 * int(m[2]) + int(m[3] or 0)


def say_day(day: date) -> str:
    return f"{MONTH_NAMES[day.month - 1]} {day.day}, {day.year}"


# ── Words and signs ──────────────────────────────────────────────────────────────────────────────────────────────

_TOKEN = re.compile(r'"[^"\n]*"|[-+]?[$€£¥₹]?[0-9]+(?:,[0-9]{2,3})*(?:\.[0-9]+)?%?(?!\w)|[^\W_](?:[\w\'&./#-]*\w)?\.?|\S')


# A sign that belongs to a word stays with it: A+ and C# are not A and C, 30+ is not 30, and 5% and $5 are not 5. A sign
# between words only parts them, as in WIRE-OUT, REF#99 or WIRE/4471.
_WORD = re.compile(r"(?<![^\W_])[^\W\d_]+(?:\+{1,2}(?![^\W_])|#(?!\s?[0-9])(?![^\W_])|-(?=$|[,;)\]/]))|[^\W\d_]+(?:\?(?=$|[\s,;)\]]))?|(?:(?<![^\W_])(?:[-+]|[<>\u2264\u2265$€£¥₹]\s?))?[0-9]+(?:[+%](?![^\W_]))?")


@dataclass(frozen=True)
class Token:
    text: str
    low: str
    start: int
    end: int


def tokens_of(text: str) -> list[Token]:
    """Every character that is not a space ends up in exactly one token, so nothing can be passed over.
    Stars and underlines, which only make bold or slanted type, are the one exception."""
    found = (Token(m[0], m[0].lower().rstrip(".") or ".", m.start(), m.end()) for m in _TOKEN.finditer(text.translate(_SAME)))
    return [t for t in found if t.text not in ("*", "_")]


def words_of(text: str) -> tuple[str, ...]:
    """The words and figures of a name or a cell, whatever signs stand between them: `INTL-WIRE/4471` is intl, wire, 4471."""
    return tuple("".join(w.split()) for w in _WORD.findall(unicodedata.normalize("NFKC", text.translate(_SAME).replace("\u2013", "-").replace("\u2212", "-")).lower()))


def _figure(word: str) -> bool:
    return any(c in "0123456789" for c in word)


def _name_words(column: str) -> tuple[str, ...]:
    """The words in the name of a column, also in OrderID and shipDate."""
    return words_of(re.sub(r"(?<=[a-z]{2})(?=[A-Z])", " ", column))  # but kWh is one word


def _places(run: tuple[str, ...], words: tuple[str, ...]) -> list[int]:
    """Where a run of words begins inside other words."""
    return [i for i in range(len(words) - len(run) + 1) if words[i : i + len(run)] == run]


def _plain(text: str) -> str:
    return " ".join(text.lower().split())


# ── The table ────────────────────────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Row:
    number: int  # its line in a spreadsheet, so that a person can find it
    cells: tuple[str, ...]
    values: tuple[Any, ...]  # a date, a Num, a text, or None where the cell is empty


@dataclass(frozen=True)
class Table:
    columns: tuple[str, ...]
    kinds: tuple[str, ...]  # "date", "number" or "text"
    rows: tuple[Row, ...]
    notes: tuple[str, ...] = ()  # lines of the file that are not rows
    unclear: tuple[str, ...] = ()  # per column: the question to settle before its dates or numbers can be used
    settled: tuple[str, ...] = ()  # per column: how the report settled it, where the table itself does not say

    @cached_property
    def called(self) -> tuple[tuple[tuple[str, ...], ...], ...]:
        """What each column can be called: its name, and its name without what stands in brackets, as in "Wait (min)"."""
        whole, short = [words_of(c) for c in self.columns], [words_of(re.sub(r"\s*[(\[][^)\]]*[)\]]\s*$", "", c)) for c in self.columns]
        return tuple(tuple(dict.fromkeys(n for n in (w, *((b,) if [*whole, *short].count(b) == 1 + (b == w) else ())) if n)) for w, b in zip(whole, short, strict=True))

    @cached_property
    def nouns(self) -> tuple[frozenset[str], ...]:
        """The words in the name of each column, in the singular."""
        return tuple(frozenset(singular(w) for w in _name_words(c)) for c in self.columns)

    @cached_property
    def money(self) -> dict[int, str]:
        """What the numbers of every row are counted in, when a column says it: USD and EUR, or mg and g."""
        for i, texts in enumerate(self.texts):
            named = self.nouns[i] & {"currency", "ccy", "cur", "uom"} or (self.nouns[i] == {"unit"} and all(len(t) <= 4 for t in texts))
            if self.kinds[i] == "text" and texts and (named or all(t.lower() in _CODES for t in texts)):
                return {r.number: r.cells[i].upper() for r in self.rows}
        return {}

    @cached_property
    def lists(self) -> tuple[str, ...]:
        """Per column a cell that holds several answers at once, such as "Java; SQL"."""
        found = []
        for texts in self.texts:
            whole = set(texts.values())
            parts = {t: answers for t in texts if (answers := _answers(t))}
            often = Counter(p for ps in parts.values() for p in set(ps))
            found.append(next((t for t, ps in parts.items() if all(ps) and (any(p in whole for p in ps) or (";" in t or "|" in t) and any(often[p] > 1 for p in ps))), ""))
        return tuple(found)

    def unit_in(self, column: int) -> tuple[tuple[str, ...], ...]:
        """The unit in a name: "Consumption kWh", "Hours to solve", "Lines added". Not in "Square feet", "EUR/kWh" or "Minutes
        late", and not "lines" when the table also has "Lines deleted", nor "minutes" beside another length."""
        name = words_of(self.columns[column])
        others = [n for i, n in enumerate(self.nouns) if i != column and self.kinds[i] == "number"]
        if len(name) < 2 or "/" in self.columns[column] or set(name) & {"square", "cubic", "sq", "cu", "per"}:
            return ()
        first = singular(name[0])
        alone = not set(name) & _OFF_BY and not any(first in n or (first in _LENGTHS and n & _LENGTHS) for n in others)
        return ((name[-1:],) if singular(name[-1]) in _UNITS else ()) + ((name[:1],) if alone else ())

    def column(self, name: str) -> int | None:
        return next((i for i, c in enumerate(self.columns) if _plain(c) == _plain(name)), None)

    @cached_property
    def texts(self) -> tuple[dict[str, tuple[str, ...]], ...]:
        """Per column, the different texts in it and the words of each."""
        return tuple({text: words_of(text) for text in dict.fromkeys(r.cells[i] for r in self.rows if r.cells[i])} for i in range(len(self.columns)))

    @cached_property
    def tells_apart(self) -> frozenset[int]:
        """The columns whose numbers only tell the rows apart, such as the number of an invoice."""
        return frozenset(i for i in range(len(self.columns)) if _marks(self, i))

    @cached_property
    def looks(self) -> tuple[tuple[int, str], ...]:
        """Per column, how its numbers are written: decimals and sign."""
        numbers = [[r.values[i] for r in self.rows if r.values[i] is not None] if k == "number" else [] for i, k in enumerate(self.kinds)]
        return tuple((max((n.places for n in ns), default=0), next((n.unit for n in ns if n.unit), "")) for ns in numbers)


_CODES = {"usd": "$", "eur": "€", "gbp": "£", "jpy": "¥", "cny": "¥", "inr": "₹", **{c: c.upper() for c in "chf cad aud nzd sek nok dkk pln czk huf ron try zar brl mxn sgd hkd krw thb idr php myr aed sar ils ngn kes egp".split()}}
# What the name of a column says about its numbers
_LENGTHS = frozenset("minute hour second day week month year duration time wait length distance km kilometer mile meter metre height width depth".split())
_MEASURES = _LENGTHS | frozenset("kg gram ton weight temperature score rating rate percent percentage ratio age count number quantity qty unit vote visitor visit line point size latitude longitude".split())
_MONEY = frozenset("amount price revenue cost deposit withdrawal balance fee salary payment debit credit refund income expense budget spend tax paid".split())
_STATES = frozenset("balance cumulative running stock inventory headcount member subscriber follower employee staff backlog occupancy capacity population level".split())  # how things stood, and not what a row added
_UNDONE = frozenset("reversal reversed reversing refund refunded cancelled canceled cancellation void voided returned correction corrected adjustment chargeback duplicate declined rejected bounced".split())  # rows that say this may undo others
_RATES = frozenset("rate percent percentage ratio score rating temperature age average avg mean median grade index per".split())
_PLAIN = frozenset("date day time timestamp datetime when at on utc gmt local transaction posting posted post value event of the".split())  # a date that says no more than when
_IDS = frozenset("id no nr number name code key ref reference".split())
_HOW_MANY = frozenset("number of no nr count total quantity qty how many".split())
_QUANTITY = frozenset("quantity qty unit piece pcs count".split())
_RANKS = frozenset("place rank ranking position".split())
_SCALES = frozenset("cent pence penny thousand k 000 million mio mn billion bn lakh crore hundred".split())  # Budget ($000)
_STATUS = frozenset("status stage phase".split())  # how things are now, not how they were on the day of the row
_FATES = _STATUS | frozenset("state outcome result attendance decision payment paid".split())  # what became of a row
_REMARKS = frozenset("remark note comment observation came happened".split())  # where somebody wrote what became of it in their own words
_THOUSANDS = re.compile(r"(?<![^\W_])(?:t|k|m|mm|mn|mio|mln|mil|bn|b|tsd\.?)\s?[$€£¥₹]|[$€£¥₹]\s?(?:k|m|mm|mn|mio|mln|mil|bn|b)(?![^\W_])|(?<![^\W_])(?:tsd|mln|1,?000s|000s)(?![^\W_])|x\s?1,?000", re.IGNORECASE)  # T€, $MM
_NOTHING = frozenset({"", "-", "--", "—", "–", ".", "?", "n/a", "na", "n.a.", "#n/a", "none", "null", "nil", "nan", "unknown", "missing", "blank", "(blank)", "empty", "not available", "not applicable", "tbd", "tbc"})
_OFF_BY = frozenset("late early overdue delayed lost left remaining over under behind ahead".split())  # 95 minutes late are no 95 minutes
_UNITS = frozenset("minute min hour hr h second sec s day week month km m cm mm mile kg g mg ton t l ml kwh mwh wh kw piece pcs unit".split())
_SUMS = frozenset("total totals subtotal subtotals sum sums overall".split())
_SUM = re.compile(r"(?:(?:opening|closing|beginning|ending|starting|previous|final) balance|(?:balance )?(?:brought|carried) forward|[bc]/f)\s*:?", re.IGNORECASE)
_MIDDLES = frozenset("average mean median avg".split())


def _cut(text: str) -> list[tuple[int, list[str]]]:
    """The lines of the file in cells, by the sign that cuts most lines into the same number of cells."""
    best: tuple[int, int, list[tuple[int, list[str]]]] = (0, 0, [])
    fault = ""
    for mark in ",;\t|":
        try:
            lines = [(n, line) for n, line in enumerate(csv.reader(io.StringIO(text), delimiter=mark, strict=True), 1) if any(c.strip() for c in line)]
        except csv.Error:
            fault = "A quotation mark in the table is never closed, or something follows it that should not."
            continue
        width, times = Counter(len(line) for _, line in lines).most_common(1)[0] if lines else (0, 0)
        if width > 1 and (times, width) > best[:2]:
            best = (times, width, lines)
    if fault and not best[2]:
        raise CannotRead(fault)
    return best[2] or [(n, [line]) for n, line in enumerate(text.split("\n"), 1) if line.strip()]


def read_table(text: str, *, day_first: bool | None = None, comma: bool | None = None, empty: Sequence[str] = (), not_rows: Sequence[int] = (), rows: Sequence[int] = ()) -> Table:
    """A CSV file: a line with the names of the columns, and rows. A line that is neither stops the check until somebody has
    said what it is, or a row with one comma too many would vanish without a word."""
    if len(text) > MAX_TABLE:
        raise CannotRead("The table is too large.")
    text = clean(text)
    lines = _cut(_UNSEEN.sub(" ", text))
    width = Counter(len(line) for _, line in lines).most_common(1)[0][0] if lines else 0

    def shown(line: Sequence[str]) -> str:
        return " ".join(c.strip() for c in line if c.strip())[:120]

    start = next((i for i, (_, line) in enumerate(lines) if len(line) == width and sum(bool(c.strip()) for c in line) * 2 > width), len(lines))
    if len(lines) < start + 2:
        raise CannotRead("I found no table: there must be a line with the names of the columns, and rows below it.")
    columns = tuple(c.strip() or f"Column {i}" for i, c in enumerate(lines[start][1], 1))
    twice = [c for c in columns if sum(_plain(c) == _plain(other) for other in columns) > 1]
    if twice:
        raise CannotRead(f'Two columns are called "{twice[0]}". Give each its own name.')
    record = next((c for c in columns if read_date(c) or (read_number(c) and not re.fullmatch(r"(?:19|20)[0-9]{2}", c))), None)
    if record is not None:
        raise CannotRead(f'The first line of the table holds "{record}", which looks like a record and not like the name of a column. Put a line with names above it.')
    notes = [f'Line {n} stands above the table: "{shown(line)}".' for n, line in lines[:start]]
    body, nothing, faults = list[tuple[int, tuple[str, ...]]](), {_plain(e) for e in empty}, list[str]()
    whole = [(n, line) for n, line in lines[start + 1 :] if len(line) == width]
    dated = any(read_date(c) or read_date(c, True) for _, line in whole for c in line)
    sums, notes_below = _sums_in(whole), _notes_in(whole)
    for n, line in lines[start + 1 :]:
        fits, is_sum = len(line) == width, n in sums or n in notes_below
        if n in not_rows:
            if any(read_date(c) or read_date(c, True) for c in line) if dated else fits and not is_sum:
                faults.append(f'Line {n} looks like a record, so it cannot be left out: "{shown(line)}".')
            notes.append(f'Line {n} is said to be no record: "{shown(line)}".')
        elif not fits:
            faults.append(f'Line {n} has {len(line)} cells and the table has {width}: "{shown(line)}". Repair it (a number such as 90,000.00 needs quotation marks), or say in the words that it is no record: "Not rows: {n}".')
        elif sums.get(n):
            faults.append(f'Line {n} is the sum of the lines above it, and no record: "{shown(line)}". Say it in the words: "Not rows: {n}".')
        elif is_sum and n not in rows:
            faults.append(f'Line {n} looks like a {"sum or an average" if n in sums else "note"} and not like a record: "{shown(line)}". Say in the words what it is: "Not rows: {n}" or "Rows: {n}".')
        else:
            notes += [f'Line {n} is said to be a record: "{shown(line)}".'] if n in rows else []
            body.append((n, tuple(c.strip() for c in line)))
    if faults:
        raise CannotRead("\n".join([*faults[:8], *([f"And {len(faults) - 8} more lines."] if len(faults) > 8 else [])]))
    if not body:
        raise CannotRead("The table has no rows.")
    semicolons, read = ";" in text.split("\n")[lines[start][0] - 1], list[tuple[str, str, list[Any], str]]()
    for i in range(width):
        without = ["" if _plain(cells[i]) in nothing else cells[i] for _, cells in body]
        body = [(n, (*cells[:i], new, *cells[i + 1 :])) for (n, cells), new in zip(body, without, strict=True)]
        read.append(_read_column(without, day_first, comma, semicolons))
    for i, column in enumerate(read):
        old = next((m[1] for _, cells in body if column[0] == "date" and (m := re.search(r"[-/. ]([3-9][0-9])(?:[T ]|$)", cells[i])) and not re.search(r"[0-9]{4}", cells[i])), None)
        notes += [f"In {columns[i]}, a year such as {old} was read as 19{old}."] if old else []
    return Table(columns, tuple(c[0] for c in read), tuple(Row(n, cells, tuple(column[2][k] for column in read)) for k, (n, cells) in enumerate(body)), tuple(notes), tuple(c[1] for c in read), tuple(c[3] for c in read))


def _sums_in(lines: Sequence[tuple[int, list[str]]]) -> dict[int, bool]:
    """Lines that add up others, and whether they say so. Where many lines speak of totals, as in a shop for Total Wine, only
    the numbers count. The first or the last line can be a sum without a word: "United Kingdom" below its countries."""
    named = {n for n, line in lines if any(_SUM.fullmatch(c.strip()) or (len(words := words_of(c)) <= 5 and _SUMS & set(words)) for c in line) or _plain(next((c for c in line if c.strip()), "")) in _MIDDLES}
    many, found = 5 * len(named) > max(5, 2 * len(lines)), dict[int, bool]()

    def adds(line: list[str], part: Sequence[list[str]]) -> bool:
        numbers = {i: number.value for i, c in enumerate(line) if (number := read_number(c)) is not None}
        return bool(numbers) and bool(part) and all(value == sum((x.value for other in part if (x := read_number(other[i])) is not None), Fraction(0)) for i, value in numbers.items()) and (len(numbers) > 1 or max(numbers.values()) >= 20)

    last = 0
    for n, line in lines:
        if n in named:
            above, since = ([other for k, other in lines if first < k < n and k not in named] for first in (0, last))
            proven, last = adds(line, above) or adds(line, since), n
            found |= {n: proven and len(since) > 1} if proven or not many else {}
    for n, line in (lines[0], lines[-1]) if len(lines) > 3 else ():
        if n not in found and not any(read_date(c) or read_date(c, True) for c in line) and adds(line, [other for k, other in lines if k != n and k not in found]):
            found[n] = False
    read = [[read_number(c) for c in line] for _, line in lines[:2_000]]
    counted = any(len(own := [x.value for x in column if x is not None]) > 3 and own[0] < own[-1] and all(a <= b for a, b in pairwise(own)) for column in zip(*read, strict=False))  # a table that numbers its rows
    for at, (n, line) in enumerate(lines[:2_000] if not counted else []):  # "Europe" below its countries, in two columns at least
        if n not in found and sum(read_number(c) is not None for c in line) > 1 and not any(read_date(c) or read_date(c, True) for c in line):
            if any(adds(line, [other for _, other in lines[first:at]]) for first in range(at - 2, max(-1, at - 13), -1) if all(k not in found for k, _ in lines[first:at])):
                found[n] = False
    return found


def _notes_in(lines: Sequence[tuple[int, list[str]]]) -> set[int]:
    """Lines such as "Printed by the finance team": one cell is filled, where others have several, and it is no date and no number."""
    filled = {n: [c for c in line if c.strip()] for n, line in lines}
    usual = sorted(map(len, filled.values()))[len(filled) // 2] if filled else 0
    return {n for n, cells in filled.items() if len(cells) == 1 and usual > 2 and read_number(cells[0]) is None and read_date(cells[0]) is None} if usual > 2 else set()


def _read_column(cells: Sequence[str], day_first: bool | None, comma: bool | None, semicolons: bool) -> tuple[str, str, list[Any], str]:
    """What the column holds, what has to be settled first, its values, and how the report settled what the table leaves open."""
    given = [c for c in cells if c]
    if given and all(read_date(c) or read_date(c, True) for c in given):
        pairs = [(int(m[1]), int(m[3]), c) for c in given if (m := _NUMERIC.fullmatch(c))]
        day_leads, month_leads = any(a > 12 for a, _, _ in pairs), any(b > 12 for _, b, _ in pairs)
        doubtful = next((c for a, b, c in pairs if a != b), "")
        if not (day_leads and month_leads):
            question = settled = ""
            if doubtful and not day_leads and not month_leads:
                one, other = read_date(doubtful) or date.min, read_date(doubtful, True) or date.min
                question = f'Does "{doubtful}" mean {say_day(one)} or {say_day(other)}? Say it in the words: "Dates: month first" or "Dates: day first".' if day_first is None else ""
                settled = "" if day_first is None else f'"{doubtful}" is {say_day(other if day_first else one)}, and not {say_day(one if day_first else other)}.'
            first = day_leads or (bool(day_first) and not month_leads)
            return "date", question, [read_date(c, first) if c else None for c in cells], settled
    ways = [[read_number(c, way) if c else None for c in cells] for way in (False, True)]
    good = [all(n is not None for n, c in zip(numbers, cells, strict=True) if c) and len({n.unit for n in numbers if n is not None and n.unit}) <= 1 for numbers in ways]
    if any(good):  # an empty column too: an account can have a month without deposits
        odd = semicolons or any("." in c or re.match(r"[^0-9]*0,[0-9]", c) for c in given)  # 1.500 is one and a half, or fifteen hundred
        two = next(((c, a, b) for c, a, b in zip(cells, *ways, strict=True) if all(good) and a != b and a and b), None) if comma is not None or odd else None
        question = f'Is the comma or the point in "{two[0]}" the decimal one? Say it in the words: "Numbers: decimal comma" or "Numbers: decimal point".' if two and comma is None else ""
        settled = f'"{two[0]}" is {say((two[2] if comma else two[1]).value)}, and not {say((two[1] if comma else two[2]).value)}.' if two and comma is not None else ""
        return "number", question, list(ways[1] if good[1] and (comma or not good[0]) else ways[0]), settled
    return "text", "", [c or None for c in cells], ""


# ── The words a report defines ───────────────────────────────────────────────────────────────────────────────────
#
# Cash deposits: Description begins with "CASH DEPOSIT", amount in Deposits, "at" in Description
#
# The judge knows no trade. What "cash deposits" means stands in the report itself, where its reader can see it. So
# that a definition cannot smuggle in a claim, a name is made of letters only and may hold none of the words that
# carry meaning in the language, and links and verbs come from short lists. A name that the table itself uses has to
# mean the same rows, and a verb such as "shipped" needs a table that speaks of it. Whether any other name is fair, no
# program can say: the reader is shown what stands behind it. Some names are settings, for what a table does not say
# about itself:
#
# Covers: February 1, 2025 to April 30, 2025   Currency: $   Dates: Posted, day first   Numbers: decimal comma   Empty: "N/A"

Test = Callable[[Row], bool | None]  # None: the row does not say, because a date or a number is missing
_LINKS = frozenset("at to from in by for via through with into against per near".split())
_VERBS = frozenset("made recorded listed entered booked posted placed sent received paid charged credited debited deposited withdrawn transferred issued drawn started ended finished opened closed created written ordered shipped delivered sold bought held run done logged measured taken".split())
_ALWAYS = frozenset({"made", "recorded", "listed"})  # these add nothing to "was"
_ACTS = frozenset("issued started ended finished opened closed created written shipped delivered".split())  # these say more than that there is a row
_STEMS = {"sent": "send", "paid": "pay", "sold": "sale", "bought": "purchas", "drawn": "draw", "withdrawn": "withdraw", "shipped": "ship", "transferred": "transfer", "logged": "log", "written": "writ", "taken": "take", "received": "recei"}
_DENIALS = frozenset("no not non without never denies denied".split())
_REFS = frozenset("ref inv invoice no nr num id po tx txn trn trace acct account auth conf seq key card chk order".split())  # before a number they end a name
_TAILS = frozenset("br branch fze llc ltd limited inc srl co company corp corporation gmbh sa ag nv bv plc lp llp pte pty spa sarl kg ab oy".split())  # may be left out behind a name
_FORMS_OF = {"ltd": "ltd", "limited": "ltd", "inc": "inc", "llc": "llc", "gmbh": "gmbh", "sa": "sa", "ag": "ag", "nv": "nv", "bv": "bv", "plc": "plc", "lp": "lp", "llp": "llp", "srl": "srl", "spa": "spa", "fze": "fze"}  # two firms can share a name
_ODD_ONES = {"people": "person", "men": "man", "women": "woman", "children": "child", "mice": "mouse", "feet": "foot", "teeth": "tooth", "geese": "goose"}


def meets(tests: Sequence[Test], row: Row) -> bool | None:
    """Whether a row meets all conditions. "Not known" is an answer of its own, and never counts as no."""
    known: bool | None = True
    for test in tests:
        found = test(row)
        if found is False:
            return False
        known = known if found else None
    return known


@dataclass(frozen=True)
class Word:
    name: str
    one: str  # the same in the singular
    line: str
    tests: tuple[Test, ...] = ()
    amount: int | None = None  # the column that says how much
    sign: int = 1
    links: tuple[tuple[str, int, str], ...] = ()  # ("to", column, "in" or "is")
    verbs: frozenset[str] = _ALWAYS
    about: frozenset[int] = frozenset()  # the columns its conditions look at
    seeks: tuple[tuple[int, tuple[str, ...]], ...] = ()  # the texts they look for
    limits: tuple[tuple[int, str], ...] = ()  # and the numbers: "is over 49"
    states: frozenset[str] = frozenset()  # verbs that a status such as Paid says of its rows, but no date

    def holds(self, row: Row) -> bool | None:
        return meets(self.tests, row)


@dataclass(frozen=True)
class Words:
    every: Word  # "rows": the whole table
    names: tuple[Word, ...]
    when: int | None = None  # the column that says when things happened
    covers: tuple[date, date] | None = None
    currency: str = ""
    money: frozenset[int] = frozenset()  # the columns it holds for
    things: tuple[tuple[Word, int], ...] = ()  # "Patients: each different Name", where one patient can have several rows


_CLAUSE = re.compile(r'(?:[^",;]|"[^"]*"|(?<=[0-9]),(?=[0-9]{3}))+')
_QUOTED = re.compile(r'"([^"]*)"')
_NAME = re.compile(r"[a-zà-öø-ÿ]+(?:['-][a-zà-öø-ÿ]+)*(?: [a-zà-öø-ÿ]+(?:['-][a-zà-öø-ÿ]+)*){0,3}")  # no letters of other alphabets that look the same
_HOW = (("does not begin with", "begins", False), ("begins with", "begins", True), ("does not end with", "ends", False), ("ends with", "ends", True),
        ("does not contain", "contains", False), ("contains", "contains", True), ("is not", "is", False), ("is", "is", True))
_THAN: dict[str, Callable[[Any, Any], bool]] = {"=": lambda a, b: a == b, "over": lambda a, b: a > b, "under": lambda a, b: a < b, "at least": lambda a, b: a >= b, "at most": lambda a, b: a <= b}


def singular(name: str) -> str:
    head, _, last = name.rpartition(" ")
    if last in _ODD_ONES:
        return f"{head} {_ODD_ONES[last]}".strip()
    for pattern, cut, end in ((r".{2}ies$", 3, "y"), (r"(?:ss|sh|ch|x|z)es$", 2, ""), (r"[^sui]s$", 1, "")):  # but status, analysis and address stay as they are
        if re.search(pattern, last):
            last = last[:-cut] + end
            break
    return f"{head} {last}".strip()


_SETTINGS = frozenset({"covers", "currency", "dates", "numbers", "empty", "rows", "not rows"})


@dataclass(frozen=True)
class Settings:
    day_first: bool | None = None
    comma: bool | None = None
    empty: tuple[str, ...] = ()
    not_rows: tuple[int, ...] = ()
    rows: tuple[int, ...] = ()


def _lines_named(text: str) -> tuple[int, ...] | None:
    """`6`, `48 to 50` or `6, 48 to 50 and 52`: numbers of lines."""
    found: list[int] = []
    for part in re.split(r",| and ", re.sub(r"^\s*(?:lines?|rows?)\b", "", text, flags=re.IGNORECASE)):
        m = re.fullmatch(r"([0-9]{1,7})(?: (?:to|-) ([0-9]{1,7}))?", part.strip())
        if m is None:
            return None
        found += range(int(m[1]), min(int(m[2] or m[1]), int(m[1]) + 10_000) + 1)
    return tuple(found)


def _settings(lines: Sequence[str]) -> Settings:
    """What the words say about reading the table itself: which comes first, day or month, whether decimals stand behind a
    comma, and what stands for an empty cell."""
    made = Settings()
    for line in lines:
        name, _, rest = line.translate(_SAME).partition(":")
        name = _plain(name)
        if name == "dates" and (m := re.search(r"\b(day|month) first\b", rest, re.IGNORECASE)):
            made = replace(made, day_first=m[1].lower() == "day")
        elif name == "numbers" and (m := re.search(r"\bdecimal (comma|point)\b", rest, re.IGNORECASE)):
            made = replace(made, comma=m[1].lower() == "comma")
        elif name == "empty":  # a value could be made to vanish this way, so only signs and words that say nothing will do
            if not re.fullmatch(r'\s*"[^"]+"(?:(?:\s*,\s*|\s+or\s+|\s+and\s+)"[^"]+")*\s*', rest) or not {_plain(q) for q in _QUOTED.findall(rest)} <= _NOTHING:
                raise CannotRead(f'I cannot read "{line.strip()}". Only signs and words that say nothing can stand for an empty cell. Write for example: Empty: "N/A", "-"')
            made = replace(made, empty=tuple(_QUOTED.findall(rest)))
        elif name in ("not rows", "rows"):
            numbers = _lines_named(rest)
            if numbers is None:
                raise CannotRead(f'I cannot read "{line.strip()}". Write for example: Not rows: 52')
            made = replace(made, not_rows=numbers) if name == "not rows" else replace(made, rows=numbers)
    return made


def read_words(lines: Sequence[str], table: Table) -> Words:
    """The definitions, one on each line. Whatever is not understood stops the check: a report rests on its words."""
    made: list[Word] = []
    things: list[tuple[Word, int]] = []
    dates = [i for i, k in enumerate(table.kinds) if k == "date"]
    when = dates[0] if len(dates) == 1 else None
    covers: tuple[date, date] | None = None
    currency, faults = "", list[str]()
    money = {i for i, k in enumerate(table.kinds) if k == "number" and not _measured(table.nouns[i]) and (table.looks[i][0] == 2 or table.nouns[i] & _MONEY)}
    for line in lines:
        name, colon, rest = line.translate(_SAME).partition(":")
        try:
            clauses = [c.strip() for c in _CLAUSE.findall(rest) if c.strip()]
            if not colon or not clauses:
                raise CannotRead(f'I cannot read this definition: "{line.strip()}". Write a name, a colon, and what it means.')
            if _plain(name) == "currency":
                currency, _, where = rest.strip().partition(" in ")
                if currency not in ("$", "€", "£", "¥", "₹"):
                    raise CannotRead(f'"{currency}" is not a currency sign I know. Write for example: Currency: $')
                if where:
                    named = [table.column(c) for c in re.split(r"\s*,\s*|\s+and\s+", where)]
                    money = {i for i in named if i is not None and table.kinds[i] == "number"}
                    if len(money) < len(named) or any(_measured(table.nouns[i]) for i in money):
                        raise CannotRead(f'I cannot read "{line.strip()}". Behind "in" come the names of columns of money.')
            elif _plain(name) == "covers":
                ends = [read_date(x) for x in re.split(r" (?:to|through) ", rest)]
                if len(ends) != 2 or ends[0] is None or ends[1] is None or ends[0] > ends[1]:
                    raise CannotRead(f'I cannot read "{line.strip()}". Write for example: Covers: February 1, 2025 to April 30, 2025')
                covers = (ends[0], ends[1])
            elif _plain(name) == "dates":
                for clause in clauses:
                    if _plain(clause) not in ("month first", "day first"):
                        when = table.column(clause)
                        if when is None or table.kinds[when] != "date":
                            when = None
                            raise CannotRead(f'"{clause}" is not a column of dates.')
            elif _plain(name) == "numbers":
                if [_plain(c) for c in clauses] not in (["decimal comma"], ["decimal point"]):
                    raise CannotRead(f'I cannot read "{line.strip()}". Write: Numbers: decimal comma')
            elif _plain(name) not in ("empty", "rows", "not rows"):
                word = _named(_plain(name), line.strip())
                each = re.fullmatch(r"each different (.+)", clauses[0], re.IGNORECASE) if len(clauses) == 1 else None
                for clause in clauses if each is None else ():
                    word = _with_clause(word, clause, table)
                if any({w.name, w.one} & {word.name, word.one} for w in (*made, *(x for x, _ in things))):
                    raise CannotRead(f'"{word.name}" is defined twice.')
                if each is not None:
                    index, left = _column_at_start(each[1], table)
                    if left or table.lists[index]:
                        raise CannotRead(_several(table.columns[index], table.lists[index]) if not left else f'I cannot read "{line.strip()}". Write for example: Patients: each different Name')
                    things.append((word, index))
                else:
                    made.append(word)
        except CannotRead as fault:
            faults.append(str(fault))
    for k, word in enumerate(made):
        try:
            made[k] = replace(word, states=_fits_the_table(word, table, when, money))
        except CannotRead as fault:
            faults.append(str(fault))
    if faults:
        raise CannotRead("\n".join(faults))
    every = Word("rows", "row", "")
    stated = {_CODES[c.lower()] for c in table.money.values() if c.lower() in _CODES}
    if currency and stated and stated != {currency}:
        raise CannotRead(f"The words say {currency}, and the table says {' and '.join(sorted(set(table.money.values()) - {''}))}.")
    if covers is not None and when is not None:
        outside = next((r for r in table.rows if isinstance(r.values[when], date) and not covers[0] <= r.values[when] <= covers[1]), None)
        if outside is not None:
            raise CannotRead(f"The table is said to cover {say_day(covers[0])} to {say_day(covers[1])}, but row {outside.number} is from {say_day(outside.values[when])}.")
    return Words(every, (*made, every), when, covers, currency, frozenset(money), tuple(things))


def _named(name: str, line: str) -> Word:
    m = re.fullmatch(r"(.+?) \((?:one: )?(.+)\)", name)
    many, one = (m[1], m[2]) if m else (name, singular(name))
    for text in (many, one):
        taken = [w for w in text.split() if w in RESERVED]
        if not _NAME.fullmatch(text) or taken or text in ("row", "rows"):
            raise CannotRead(f'"{text}" cannot be a name' + (f': "{taken[0]}" has a meaning of its own.' if taken else ". Use one to four ordinary words, such as: cash deposits."))
    last, single = many.split()[-1], one.split()[-1]
    if many.split()[:-1] != one.split()[:-1] or not (last == single or _ODD_ONES.get(last) == single or (last[:3] == single[:3] and abs(len(last) - len(single)) < 4)):
        raise CannotRead(f'"{one}" does not look like one of the "{many}". Only the last word may change, as in: Site visits (site visit).')
    return Word(many, one, line)


def _fits_the_table(word: Word, table: Table, when: int | None, money: Collection[int]) -> frozenset[str]:
    """A name and a verb may not say something else than the table does. Gives the verbs that only a status says."""
    rows = [r for r in table.rows if word.holds(r)]
    held, texts, states, noun = {r.number for r in rows}, [i for i, k in enumerate(table.kinds) if k == "text"], set[str](), word.one.split()[-1]
    days = [r.values[when] for r in rows if r.values[when] is not None] if when is not None else []
    if noun in ("day", "date") and len(set(days)) < len(days):
        raise CannotRead(f'"{word.name}": several of these rows are from the same day, so one row is not one of them. Call the rows what they are, such as "entries".')
    for i, column in enumerate(table.columns):  # is one row one of these things?
        name = _name_words(column)
        thing = [w for w in name if w not in _IDS and (table.kinds[i] != "number" or w not in _HOW_MANY)]
        if table.kinds[i] == "date" or not thing or singular(thing[-1]) != noun:
            continue
        if table.kinds[i] == "number" and word.name == word.one:
            raise CannotRead(f'"{word.name}" is an amount, and nothing that can be counted. Call the rows what they are, such as "sales" or "runs".')
        if table.kinds[i] == "number" and i not in money and (thing[-1] != noun or len(name) > len(thing)) and not set(name) & _IDS - _HOW_MANY and name[-1] not in _IDS:
            raise CannotRead(f'"{word.name}": {column} says how many there were, so one row is not one of them. Call the rows what they are, such as "days" or "runs", and put this name behind the number: "The runs totaled 512 {_plain(column)}." If it is money, say so in the words: "Currency: $ in {column}".')
        cells, seen = [_plain(r.cells[i]) for r in rows if r.cells[i]], dict[str, int]()
        twice = next((r for r in table.rows if r.cells[i] and seen.setdefault(_plain(r.cells[i]), r.number) != r.number), None)
        if i not in money and twice is not None:  # "closed tickets" in a log of what happened to tickets
            raise CannotRead(f'"{word.name}": {column} "{twice.cells[i]}" stands in rows {seen[_plain(twice.cells[i])]} and {twice.number}, so one row is not one of them. Call the rows what they are, such as "lines" or "visits", and count the others with "There were {len(set(cells))} different {column} values."')
    several = next(((r, i) for i, k in enumerate(table.kinds) if k == "number" and table.nouns[i] and table.nouns[i] <= _QUANTITY for r in rows if r.values[i] is not None and r.values[i].value != 1), None)
    if several is not None:  # Laptop, 5 pieces, is one sale and five laptops
        r, i = several
        if any(q in (words_of(word.name), words_of(word.one)) for _, q in word.seeks):
            raise CannotRead(f'"{word.name}": row {r.number} has {r.cells[i]} in {table.columns[i]}, so one row is not one of them. Call the rows what they are, such as "{word.one} sales" or "{word.one} orders".')
        if word.amount is not None and (table.nouns[word.amount] & {"price", "rate"} or _apiece(table.nouns[word.amount])):
            raise CannotRead(f'"{word.name}": {table.columns[word.amount]} is for one piece, and row {r.number} has {r.cells[i]} in {table.columns[i]}. So it is not what the row comes to.')
    for i, run in word.seeks:  # "contains fever" also finds "No cough or fever"
        for r in rows:
            if (denial := _denial(r.cells[i], run)) and not any(k == i and len(q) > len(run) and _places(q, table.texts[i][r.cells[i]]) for k, q in word.seeks):
                raise CannotRead(f'"{word.name}" also finds "{r.cells[i]}" in row {r.number}. Leave that out with: {table.columns[i]} does not contain "{denial}".')
    named = _called(word, table, [i for i in texts if i in word.about] or texts)
    single = {i: {t for t, said in table.texts[i].items() if said in (words_of(word.name), words_of(word.one))} for i in texts}
    calls = named if len(words_of(word.name)) > 1 else {i: called for i, called in single.items() if called}  # Type: Sale, Refund
    mixed = next((r for r in rows if not any(r.cells[i] in called for i, called in calls.items())), None) if calls else None
    if mixed is not None and any(r.cells[i] in called for r in rows for i, called in calls.items()):
        raise CannotRead(f'"{word.name}": the table calls some of these rows so, but not row {mixed.number}: "{" | ".join(mixed.cells[i] for i in calls if mixed.cells[i])}". Give that row a word of its own, or another name to both.')
    for r in table.rows:
        cell = next((r.cells[i] for i, called in named.items() if r.cells[i] in called), None) if r.number not in held else None
        if cell is not None:
            raise CannotRead(f'Row {r.number} says "{cell}", but your word "{word.name}" does not hold it. A name that the table uses must hold every row with it. If this row is something else, add to the name what sets yours apart, such as "settled {word.name}". If not, widen the word.')
    for verb in sorted(word.verbs - _ALWAYS):
        speak = [i for i, k in enumerate(table.kinds) if k == "date" and _speaks(verb, table.columns[i], word.one)]
        state = [i for i in texts if words_of(table.columns[i]) == (verb,) or any(verb in said and len(said) < 5 for said in table.texts[i].values())]
        states |= {verb} if state and when not in speak else set()
        if when in speak or _says(table, held, verb):
            continue
        if speak or state or verb in _ACTS:
            where = f'the table has "{table.columns[(speak or state)[0]]}" for that' + (f", and your dates are those of {table.columns[when]}" if speak and when is not None else "") if speak or state else "no column speaks of it"
            raise CannotRead(f'"{word.name}": the verb "{verb}" says more than these rows do: {where}. Use "made" or "recorded".')
    return frozenset(states)


def _apiece(nouns: Collection[str]) -> bool:
    """Whether a column says what one piece costs: "Unit cost"."""
    return "unit" in nouns and any(n in _MONEY for n in nouns)


def _measured(nouns: Collection[str]) -> bool:
    """Whether a column holds kilograms, points or numbers of things, and no money."""
    return any(n in _MEASURES for n in nouns if n != "unit" or not _apiece(nouns))


def _speaks(verb: str, column: str, things: str = "") -> bool:
    """Whether a column has its name from what the verb says, as Ship Date from "shipped", and from nothing else than the
    things: Expected delivery, Payment due and Ship by are plans."""
    names, own = _name_words(column), {singular(w) for w in things.split()}
    hit = {w for w in names if verb and w.startswith((verb, _STEMS.get(verb, verb.removesuffix("ed"))))}
    return bool(hit) and all(w in hit or w in _PLAIN or w == "actual" or singular(w) in own for w in names)


def _denial(text: str, run: tuple[str, ...]) -> str:
    """The words from a "no" up to what was sought, in one part of a sentence: "no cough or fever"."""
    for part in re.split(r"[.,;:!?()]|\bbut\b", text):
        words = words_of(part)
        for at in _places(run, words):
            begin = next((k for k in range(at) if words[k] in _DENIALS), None)
            if begin is not None:
                return " ".join(words[begin : at + len(run)])
    return ""


def _called(word: Word, table: Table, columns: Iterable[int]) -> dict[int, set[str]]:
    """The texts of the table that use this name: CASH DEPOSIT MILL POND for "cash deposits", OUTGOING WIRE for "wires", but not WIRE FEE, nor NO FEVER for "fevers"."""
    runs = (words_of(word.name), words_of(word.one))

    def so_called(words: tuple[str, ...]) -> bool:
        if len(runs[0]) > 1:
            return any(not at or words[at - 1] not in _DENIALS for run in runs for at in _places(run, words))
        kind = [w for w in words if not _figure(w)][:2]
        return bool(kind) and (kind[-1],) in runs and (len(kind) < 2 or kind[0] not in _DENIALS)

    return {i: {text for text, words in table.texts[i].items() if so_called(words)} for i in columns}


def _column_at_start(text: str, table: Table) -> tuple[int, str]:
    bare = " ".join(text.replace('"', " ", 2).split()) if text.startswith('"') else " ".join(text.split())
    names = [(name, i) for i, c in enumerate(table.columns) for name in {_plain(c), _plain(re.sub(r"\s*[(\[][^)\]]*[)\]]\s*$", "", c))} if name]
    fits = [(len(name), i) for name, i in names if re.match(re.escape(name) + r"(?!\w)", bare.lower())]
    if not fits:
        raise CannotRead(f'I find no column at the start of "{text}". The columns are: {", ".join(table.columns)}.')
    size, index = max(fits)
    return index, bare[size:].strip()


def _with_clause(word: Word, clause: str, table: Table) -> Word:
    low = _plain(clause)
    if low == "any row":
        return word
    if m := re.fullmatch(r"amount in (minus )?(.+)", clause, re.IGNORECASE):
        index, rest = _column_at_start(m[2], table)
        if rest or table.kinds[index] != "number":
            raise CannotRead(f'"{clause}": the amount must be in a column of numbers.{_why_no_numbers(table, index)}')
        if table.nouns[index] & _STATES:
            raise CannotRead(f'"{clause}": {table.columns[index]} says how things stood. Over time it must not be added up, and no program can tell a statement from a list of accounts. "The highest {table.columns[index]} was ..." needs no word.')
        return replace(word, amount=index, sign=-1 if m[1] else 1)
    if m := re.fullmatch(r'verbs? ((?:"[a-z]+"(?: or )?)+)', low):
        verbs = set(_QUOTED.findall(m[1]))
        if not verbs <= _VERBS:
            raise CannotRead(f'"{min(verbs - _VERBS)}" is not a verb I take. The verbs are: {", ".join(sorted(_VERBS))}.')
        return replace(word, verbs=word.verbs | verbs)
    if m := re.fullmatch(r'"([^"]+)" (in|is) (.+)', clause, re.IGNORECASE):
        index, rest = _column_at_start(m[3], table)
        if rest or _plain(m[1]) not in _LINKS:
            raise CannotRead(f'I cannot read "{clause}". Write for example: "at" in Description. The linking words are: {", ".join(sorted(_LINKS))}.')
        if any((_plain(m[1]),) == words_of(c) for k, c in enumerate(table.columns) if k != index):
            raise CannotRead(f'"{clause}": the table has a column "{m[1]}" of its own, so "{m[1]}" cannot mean {table.columns[index]}.')
        return replace(word, links=(*word.links, (_plain(m[1]), index, m[2].lower())))
    index, rest = _column_at_start(clause, table)
    quoted, shape = [words_of(q) for q in _QUOTED.findall(rest)], _plain(_QUOTED.sub('""', rest))
    if shape in ("is empty", "is not empty"):
        return replace(word, about=word.about | {index}, tests=(*word.tests, lambda r: (r.cells[index] == "") == (shape == "is empty")))
    for phrase, how, yes in _HOW:
        if all(quoted) and re.fullmatch(re.escape(phrase) + r' ""(?: or "")*', shape):
            seeks = word.seeks + tuple((index, q) for q in quoted if yes)
            test = _text_test(index, how, quoted, yes)
            torn = next((r.cells[index] for r in table.rows if test(r) is not yes and any(q in _answers(r.cells[index]) for q in quoted)), None) if table.lists[index] else None
            if torn is not None:  # who knows "SQL; Go" is one of the people who know SQL
                raise CannotRead(f'"{clause}": "{torn}" holds several answers at once, and this one is among them. Write: {table.columns[index]} {"contains" if yes else "does not contain"} "{_QUOTED.findall(clause)[0]}".')
            return replace(word, about=word.about | {index}, seeks=seeks, tests=(*word.tests, test))
    if (m := re.fullmatch(r"is(?: (over|under|at least|at most))? (\S+)", shape)) and (number := read_number(m[2])) and table.kinds[index] == "number":
        if table.unclear[index]:
            raise CannotRead(table.unclear[index])
        value, than = number.value, _THAN[m[1] or "="]
        limits = ((index, shape),) if value else ()  # over 0 is money in, and nobody asks
        return replace(word, about=word.about | {index}, limits=(*word.limits, *limits), tests=(*word.tests, lambda r: None if r.values[index] is None else than(r.values[index].value, value)))
    raise CannotRead(f'I cannot read "{clause}". Write for example: Description begins with "CASH DEPOSIT".')


def _answers(text: str) -> list[tuple[str, ...]]:
    """The answers in a cell that holds several at once, such as "Java; SQL"."""
    sign = next((s for s in (r"[;|]", ",", r"\s*[&+/]\s*|\s+and\s+") if re.search(s, text)), None)
    return [words_of(p) for p in re.split(sign, text)] if sign is not None else []


def _several(column: str, example: str) -> str:
    return f'Some cells of {column} hold several answers at once, such as "{example}". Define a word with: {column} contains "...".'


@dataclass(frozen=True)
class _Than:
    """`a Priority of at least 2`: a larger number is taken for more."""

    column: int
    test: Test
    more: bool = True  # or just this number: "Version 1.1"

    def __call__(self, row: Row) -> bool | None:
        return self.test(row)


def _text_test(index: int, how: str, runs: Sequence[tuple[str, ...]], yes: bool = True) -> Test:
    """Whole words, in capitals or not: "CASH" is not in "CASHIERS CHECK"."""
    known: dict[str, bool] = {}

    def fits(words: tuple[str, ...]) -> bool:
        if how == "contains":
            return any(_places(r, words) for r in runs)
        return any(words == r if how == "is" else words[: len(r)] == r if how == "begins" else words[-len(r) :] == r for r in runs)

    def test(row: Row) -> bool | None:
        cell = row.cells[index]
        if cell not in known:
            known[cell] = fits(words_of(cell))
        return known[cell] == yes if cell or yes else None  # a test without a result was not "not positive"

    return test


@dataclass(frozen=True)
class _Known:
    """A name that a sentence gives: `by Ana Ruiz`. An empty cell is no answer: "One store was in the North region" may be
    wrong when another has no region."""

    column: int
    test: Test

    def __call__(self, row: Row) -> bool | None:
        return self.test(row) if row.cells[self.column] else None


@dataclass(frozen=True)
class _Empty:
    """`had no Allergies`: the cell is empty, which can also mean that nobody asked."""

    column: int

    def __call__(self, row: Row) -> bool:
        return row.cells[self.column] == ""


def _why_no_numbers(table: Table, index: int) -> str:
    odd = next((r for r in table.rows if r.cells[index] and read_number(r.cells[index]) is None), None)
    return f' {table.columns[index]} holds "{odd.cells[index]}" in row {odd.number}.' if odd is not None else ""


# ── What a sentence says ─────────────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Said:
    """A number in a sentence, with the words that belong to it: `about 80 percent`, `more than $5,000`."""

    num: Num
    op: str = "="
    of: frozenset[int] | None = None  # the columns that can have this unit, when one stands behind it: "512.6 minutes", "90,637.1 kWh"

    def fits(self, actual: Fraction, *, derived: bool = False, share: bool = True) -> bool:
        """Averages and shares (`derived`) are written rounded, and so is "$1.5 million". Rounding may change a number by 5
        percent, and a share by a fifth, so that 1 percent is not half a percent. 99.6 percent is not all, nor 0.4 percent
        none. "About" allows one percent, or rounding: "about 50" for 49, but not "about $12,395.58" for $12,248.60."""
        value, off = self.num.value, abs(self.num.value - actual)
        if self.op not in ("=", "about"):
            return _THAN[self.op](actual, value)
        near, whole = 20 * off <= abs(actual), int(value * 10**self.num.places)
        step = self.num.step or (Fraction(10 ** (len(str(whole)) - len(str(whole).rstrip("0"))), 10**self.num.places) if self.op == "about" and whole else Fraction(0))
        fair = (value not in (0, 100) or not share) and (5 * off <= abs(actual) or 10 * off <= 1) if self.num.unit == "%" else near
        return not off or (derived and fair and rounded(actual, self.num.places) == value) or (self.op == "about" and 100 * off <= abs(actual)) or (near and 2 * off <= step)

    def __str__(self) -> str:
        return ("" if self.op == "=" and not self.num.step else "about " if self.op == "=" else self.op + " ") + say(self.num.value, self.num.places, self.num.unit)


@dataclass(frozen=True)
class Set:
    """Some rows, as a sentence names them: a word, and the conditions that follow it."""

    word: Word
    label: str
    tests: tuple[Test, ...] = ()
    shape: tuple[str, ...] = ()  # which conditions, in their order: ("at", "time")
    about: frozenset[int] = frozenset()  # the columns they look at, besides those of the word
    doubt: str = ""  # why a sentence about them shows nothing, even when it is true
    single: bool | None = None  # whether it was said in the singular, where that makes a difference
    each: bool = False  # "were all under $10,000"
    verb: str = ""  # "opened in March": which date is meant
    then: Word | None = None  # "were refunds over $100": the word that further conditions belong to


@dataclass(frozen=True)
class Check:
    """One comparison: what the sentence says, and what the table shows."""

    what: str
    said: str  # or "", when only what the table shows is worth a word
    found: str
    ok: bool


@dataclass(frozen=True)
class Told:
    """Some rows that a sentence counts, adds up or describes one by one."""

    rows: tuple[Row, ...]
    by: frozenset[int]  # the columns by which it chose them
    name: str  # what the report calls them
    said: str  # the same with its conditions, as the sentence says it
    much: bool = False  # whether it says how much they come to


@dataclass(frozen=True)
class Reading:
    checks: tuple[Check, ...]
    rows: tuple[Row, ...] = ()  # the rows it speaks of
    told: tuple[Told, ...] = ()  # the sets of rows it counts, adds up or describes one by one


Period = tuple[date | None, date | None, str]


@dataclass
class Trace:
    """What a proof made use of. From this follows everything that it takes for granted: see `_premises`."""

    sets: list[tuple[Word, str, bool, frozenset[int], tuple[int, ...]]] = field(default_factory=list)  # a word, its verb, whether a time chose its rows, the columns that did, and the rows
    called: set[str] = field(default_factory=set)  # the words it only used to say what rows are: "11 were refunds"
    amounts: set[str] = field(default_factory=set)  # the words whose amounts it used
    spoke: set[int] = field(default_factory=set)  # the columns whose numbers it used
    summed: set[int] = field(default_factory=set)  # those that it added up
    lows: set[int] = field(default_factory=set)  # those in which a number that stands for "no answer" would have changed the answer
    each: set[int] = field(default_factory=set)  # those of which it took an average or a favourite over all rows
    ranked: set[int] = field(default_factory=set)  # those in which it took a larger number for more
    ends: bool = False  # whether it relied on the order of the rows of one day
    after: str = ""  # "a return", when any of them would do
    none: set[int] = field(default_factory=set)  # those in which it took an empty cell for "there is none"
    picked: set[int] = field(default_factory=set)  # those of which it took one name: "by Ana Ruiz"
    texts: set[int] = field(default_factory=set)  # those whose texts it held to be different things
    named: dict[int, Word] = field(default_factory=dict)  # and what the words call these things
    exact: set[int] = field(default_factory=set)  # those in which it looked for one number: "Version 1.1"
    least: set[int] = field(default_factory=set)  # those of whose names it looked for the one with the fewest
    between: set[int] = field(default_factory=set)  # those of which it says something for the time between two rows


@dataclass
class World:
    """The table, the words, and the period a sentence opens with: `In March 2024, ...`."""

    table: Table
    words: Words
    frame: Period | None = None
    doubt: str = ""  # set while a sentence is read: see Set.doubt
    trace: Trace = field(default_factory=Trace)
    _cells: dict[tuple[str, int], set[tuple[str, ...]]] = field(default_factory=dict)
    _moves: dict[int, tuple[dict[int, Fraction], list[Callable[[Row, Fraction], bool]]]] = field(default_factory=dict)

    @cached_property
    def held(self) -> dict[str, frozenset[int]]:
        """The rows of every word."""
        return {w.name: frozenset(r.number for r in self.table.rows if w.holds(r)) for w in self.words.names}

    def hollow(self, word: Word) -> str:
        """A definition that finds no row has never been seen to find one: "there were no odd payments" would be true of any table."""
        return "" if self.held[word.name] else f'No row is a "{word.one}" as the report defines it. Whether the definition would find one is for a person.'

    def only_names(self, a: Word, b: Word) -> str:
        """"Every cash deposit was a daily taking" is no fact when the words were made so."""
        by_name = self.held[a.name] <= self.held[b.name] and (a.about & b.about or len(self.held[b.name]) == len(self.table.rows))
        return f'The report defines its words so that every "{a.one}" is a "{b.one}". That is a name for these rows, and nothing that the table shows.' if by_name else ""

    def undated(self, s: Set, *, order: bool = False, period: Period | None = None) -> str:
        """Why nobody can say what a time means for these rows. With tickets that were opened in March, "in April there were no
        tickets" is another question than "none was opened". With an order date and a ship date, "in March" can be either."""
        i, dates = self.words.when, [k for k, kind in enumerate(self.table.kinds) if kind == "date"]
        if i is None or self.shows(s.word, s.verb):
            return ""
        name, own = self.table.columns[i], {singular(w) for w in s.word.one.split()}
        if s.verb in s.word.states:
            return f'The table says that these were {s.verb}, but not when: {name} is another day. Write "recorded in March 2025".'
        about = s.word.about | s.about
        now = next((k for k in sorted(about) if self.table.nouns[k] & _STATUS or (k in dates and k != i) or (self.table.texts[k] and {_plain(t) for t in self.table.texts[k]} <= {"yes", "no", "y", "n", "true", "false"})), None)
        if now is not None and not s.verb and not order and not (period is not None and self.is_all(period)):  # a time that holds every row asks nothing of a status
            return f'{self.table.columns[now]} says how things are now, and {name} is an earlier day. Say what happened then: "{s.word.name} recorded in March 2025", or with a verb of your own such as "placed".'
        if s.word.tests and s.verb in {"", *_ALWAYS}:  # with "Visits: any row", a Visit Date is the day of every part of them
            own |= {singular(w) for x in self.words.names[:-1] if not x.tests for w in x.one.split()}
        # "two hires in March" says when they were hired, and "Date paid" when a payment was made
        plain = all(w in _PLAIN or any(x.startswith(_STEMS.get(w, w)) or w.startswith(x) for x in own if len(x) > 2) for w in _name_words(name))
        named = [k for k in dates if self.table.nouns[k] & own]
        if (plain or order) and (len(dates) == 1 or named == [i]):
            return ""
        verb = next((v for v in sorted(_VERBS) if _speaks(v, name, s.word.one)), "")
        thing = next((w for w in _name_words(name) if w not in _PLAIN), "")
        why = f"There are several dates: {', '.join(self.table.columns[k] for k in dates)}." if len(dates) > 1 else f'{name} says when something else was, or began, and not when these {s.word.name} were there.'
        return f'{why} Say what you mean: "with {name} in March 2025"' + (f', or "{verb} in March 2025", if you add verb "{verb}" to the word "{s.word.name}".' if verb else f'. If every row is one {thing}, say so in the words: "{thing.capitalize()}s: any row".' if thing and s.word.tests else ".")

    def shows(self, word: Word, verb: str) -> bool:
        """Whether the day of a row is the day when that was done to it: Ship Date for "shipped"."""
        return self.words.when is not None and _speaks(verb, self.table.columns[self.words.when], " ".join([word.one, *(x.one for x in self.words.names[:-1] if not x.tests)]))

    def fiscal(self, said: str, first: date | None, last: date | None) -> str:
        """A column of quarters or years can have others than the calendar. Then "in Q1 2025" means two things."""
        run, when = words_of(said)[1:], self.words.when
        for i, kind in enumerate(self.table.kinds):
            if when is not None and run and (run in self.table.texts[i].values() or (kind == "number" and self.table.nouns[i] & {"year", "quarter", "month", "period"})):
                own = {r.number for r in self.table.rows if words_of(r.cells[i]) == run}
                inside = {r.number for r in self.table.rows if (d := r.values[when]) is not None and (first is None or d >= first) and (last is None or d <= last)}
                if own and own != inside:
                    return f'{self.table.columns[i]} says "{" ".join(run).upper()}" in other rows than {self.table.columns[when]} does. Write "with {self.table.columns[i]} {" ".join(run).upper()}", or name the first and the last day.'
        return ""

    @cached_property
    def span(self) -> tuple[date, date] | None:
        """The first and the last day of the table."""
        days = [r.values[self.words.when] for r in self.table.rows if r.values[self.words.when] is not None] if self.words.when is not None else []
        return (min(days), max(days)) if days else None

    def is_all(self, period: Period) -> bool:
        """Whether a period holds every row of the table."""
        return self.span is not None and (period[0] is None or period[0] <= self.span[0]) and (period[1] is None or period[1] >= self.span[1])

    def dated(self, s: Set, *, order: bool = False) -> None:
        if problem := self.undated(s, order=order):
            raise CannotShow(problem)
        self.trace.sets.append((s.word, s.verb, True, frozenset(), ()))

    def below_zero(self, word: Word) -> str:
        """Is -45,000 over 10,000? Nobody asks that of a payment, so the words have to say which way the money went."""
        if word.amount is None:
            return ""
        low = next((r for r in self.table.rows if r.number in self.held[word.name] and r.values[word.amount] is not None and word.sign * r.values[word.amount].value < 0), None)
        return "" if low is None else f'As "{word.name}" is defined, row {low.number} comes to {self.show(word.sign * low.values[word.amount].value, word.amount)}, and "over", "largest" and "totaling" can mean two things below zero. Use "amount in minus ..." only for rows with a minus, and other words for the rest.'

    def added(self, column: int, numbers: Sequence[Fraction]) -> Fraction:
        nouns = self.table.nouns[column]
        if not any(w.amount == column for w in self.words.names) and not nouns & (_STATES | _RATES):
            raise CannotShow(f'Can {self.table.columns[column]} be added up? A price cannot, a payment can. If it can, say so in the words: "..., amount in {self.table.columns[column]}".')
        if nouns & (_STATES | _RATES) or self.unit(column) == "%" or _apiece(nouns) or ("price" in nouns and any(n & {"quantity", "qty", "unit"} for n in self.table.nouns)):
            raise CannotShow(f"To add up {self.table.columns[column]} means nothing.")
        self.trace.summed.add(column)
        return sum(numbers, Fraction(0))

    def in_order(self, column: int | None = None) -> list[tuple[tuple[date, int], Row]]:
        """The rows from the earliest to the latest, by the day and the clock. Nothing when the table is not in the order of its days."""
        i = self.words.when
        dated = [((day, read_clock(r.cells[i or 0])), r) for r in self.table.rows if (column is None or r.values[column] is not None) and (day := self.day(r)) is not None]
        moments = [at for at, _ in dated]
        up, down = moments == sorted(moments), moments == sorted(moments, reverse=True)
        return [] if not (up or down) or (up and down and len(dated) > 1) else dated if up else dated[::-1]

    def moves(self, column: int) -> tuple[dict[int, Fraction], list[Callable[[Row, Fraction], bool]]]:
        """By how much a column changes at every row, and what explains at least four of five of these steps: what another column
        says came in or went out, or what came in less what went out."""
        if column in self._moves:
            return self._moves[column]
        rows = [r for _, r in self.in_order(column)]
        flows = [i for i, k in enumerate(self.table.kinds) if k == "number" and i != column]
        steps = {b.number: b.values[column].value - a.values[column].value for a, b in pairwise(rows)}

        def moved(r: Row, i: int) -> Fraction:
            return r.values[i].value if r.values[i] is not None else Fraction(0)

        def explains(fits: Callable[[Row, Fraction], bool]) -> bool:
            may_miss = len(steps) // 5
            for r in rows[1:]:
                may_miss -= not fits(r, steps[r.number])
                if may_miss < 0:
                    return False
            return len(steps) > 1

        # one column without signs says how much and not which way; two of them, or one with signs, say both, and then both have to fit
        signs = {i for i in flows if any(r.values[i] is not None and r.values[i].value < 0 for r in rows)}
        ways: list[Callable[[Row, Fraction], bool]] = [
            *(partial(lambda r, step, i: abs(step) == moved(r, i), i=i) for i in flows if i not in signs),
            *(partial(lambda r, step, i, by: step == by * moved(r, i), i=i, by=by) for i in signs for by in (1, -1)),
            *(partial(lambda r, step, i, k: step == moved(r, i) - moved(r, k), i=i, k=k) for i in flows for k in flows if i != k),
            *(partial(lambda r, step, i, k, by: step == by * (moved(r, i) + moved(r, k)), i=i, k=k, by=by) for i in signs for k in flows if i != k for by in (1, -1))]
        self._moves[column] = steps, [fits for fits in ways if explains(fits)]
        return self._moves[column]

    def runs_on(self, column: int, only: Sequence[Row] = ()) -> bool:
        """Whether a column is a running balance: something explains how it moves from row to row. `only`: whether the same thing
        explains every step into these rows."""
        steps, ways = self.moves(column)
        return any(all(r.number not in steps or fits(r, steps[r.number]) for r in only) for fits in ways)

    def follows(self, column: int) -> bool:
        """Whether one thing explains every step of a balance, and in its direction. Then a day ends with what it began with and all
        that moved in it, in whatever order its rows stand. If not, a day may be turned round, and nobody can say how it ended.
        A row that holds an amount is not explained by a balance that stood still."""
        steps, rows = self.moves(column)[0], [r for _, r in self.in_order(column)][1:]
        flows = [i for i, k in enumerate(self.table.kinds) if k == "number" and i != column]

        def moved(r: Row, i: int) -> Fraction:
            return r.values[i].value if r.values[i] is not None else Fraction(0)

        sums = [*({i: by} for i in flows for by in (1, -1)), *({i: a, k: b} for i, k in combinations(flows, 2) for a in (1, -1) for b in (1, -1))]
        return any(all(steps[r.number] == sum((by * moved(r, i) for i, by in parts.items()), Fraction(0))
                       and (any(moved(r, i) for i in parts) or not any(moved(r, i) for i in flows)) for r in rows) for parts in sums)

    def two_ways(self, column: int) -> str:
        """In a column of money that also holds minus signs, "over $10,000" and "highest" can mean the number or its size."""
        low = next((r for r in self.table.rows if r.values[column] is not None and r.values[column].value < 0), None)
        if low is None or column not in self.words.money or self.table.nouns[column] & _STATES:
            return ""
        return f'Row {low.number} has {low.cells[column]} in {self.table.columns[column]}, so "over", "under", "highest" and "lowest" can mean two things. Define a word for the money in, and one for the money out with "amount in minus {self.table.columns[column]}".'

    def carried(self, column: int) -> list[tuple[Row, Fraction]]:
        """What a column said last before the period in front of the sentence. A balance is still so when the period begins."""
        start = self.frame[0] if self.frame is not None else None
        if start is None or any(w.amount == column for w in self.words.names):
            return []
        earlier = [(day, r) for r in self.table.rows if r.values[column] is not None and (day := self.day(r)) is not None and day < start]
        last = max((day for day, _ in earlier), default=None)
        return [(r, r.values[column].value) for day, r in earlier if day == last]

    def cells_of(self, word: Word, column: int) -> set[tuple[str, ...]]:
        """The texts of a column in the rows of one word."""
        key = (word.name, column)
        if key not in self._cells:
            self._cells[key] = {self.table.texts[column][t] for t in {r.cells[column] for r in self.table.rows if word.holds(r)} if t}
        return self._cells[key]

    def rows(self, s: Set, *more: Test) -> list[Row]:
        """The rows of a set. When a row does not say whether it belongs to it, nobody can count them."""
        when = self.words.when
        dated = ((lambda r: None if r.values[when or 0] is None else True),) if self.shows(s.word, s.verb) else ()  # what has no ship date was not shipped
        tests: tuple[Test, ...] = (*s.word.tests, *s.tests, *more, *dated, *((self.in_time(self.frame),) if self.frame is not None else ()))
        self.doubt = self.doubt or s.doubt
        if self.frame is not None and (problem := self.undated(s, period=self.frame)):
            raise CannotShow(problem)
        found = []
        for r in self.table.rows:
            known = meets(tests, r)
            if known is None:
                gaps = [self.table.columns[i] for i in sorted(s.about) if r.values[i] is None] or [c for c, k, v in zip(self.table.columns, self.table.kinds, r.values, strict=True) if v is None and k != "text"]
                raise CannotShow(f'Row {r.number} has no {" and no ".join(gaps[:3])}, so nobody can say whether it belongs to "{s.label}". If an empty cell means no, define a word for the rows where it "is not empty".' if gaps else f'Row {r.number} is in another currency, so it cannot be compared for "{s.label}".')
            if known:
                found.append(r)
        self.trace.sets.append((s.word, s.verb, bool(more) or self.frame is not None or "time" in s.shape, s.word.about | s.about, tuple(r.number for r in found)))
        self.trace.called |= {s.then.name} if s.then is not None else set()
        self.trace.picked |= {x.column for x in s.tests if isinstance(x, _Known)}
        self.trace.none |= {x.column for x in s.tests if isinstance(x, _Empty)}
        self.trace.ranked |= {x.column for x in s.tests if isinstance(x, _Than) and x.more}
        self.trace.exact |= {x.column for x in s.tests if isinstance(x, _Than) and not x.more}
        used = {x.column for x in s.tests if isinstance(x, _Than) and x.more} | ({s.word.amount} if "amount" in s.shape and s.word.amount is not None else set())
        self.trace.spoke |= used  # "over $1,000" takes the amount for what the invoice comes to, as "totaled" does
        self.trace.lows |= used
        self.trace.amounts |= {s.word.name} if s.word.amount in used else set()
        return found

    def in_time(self, period: Period, column: int | None = None) -> Test:
        def test(row: Row) -> bool | None:
            day = self.day(row, column)
            return None if day is None else (period[0] is None or day >= period[0]) and (period[1] is None or day <= period[1])
        return test

    def day(self, row: Row, column: int | None = None) -> date | None:
        i = self.words.when if column is None else column
        if i is None:
            several = [c for c, k in zip(self.table.columns, self.table.kinds, strict=True) if k == "date"]
            raise CannotShow(f'Which dates are meant? Say it in the words, for example "Dates: {several[0]}".' if several else "The table has no column of dates.")
        if self.table.unclear[i]:
            raise CannotShow(self.table.unclear[i])
        value = row.values[i]
        return value if isinstance(value, date) else None

    def day_of(self, row: Row) -> date:
        day = self.day(row)
        if day is None:
            raise CannotShow(f"Row {row.number} has no date.")
        return day

    def amounts(self, s: Set, rows: Sequence[Row]) -> list[Fraction]:
        if s.word.amount is None:
            raise CannotShow(f'Which column says how much? Say it in the words: "{s.word.name}: ..., amount in ...".')
        if problem := self.below_zero(s.word):
            raise CannotShow(problem)
        self.trace.amounts.add(s.word.name)
        return self.numbers(s.word.amount, rows, s.word.sign)

    def numbers(self, column: int, rows: Sequence[Row], sign: int = 1) -> list[Fraction]:
        if self.table.unclear[column]:
            raise CannotShow(self.table.unclear[column])
        units = sorted({self.table.money.get(r.number, "") for r in rows})
        if len(units) > 1:
            raise CannotShow(f"These rows are in {' and '.join(u or 'nothing that the table names' for u in units[:4])}, so their numbers cannot be added up or compared.")
        gap = next((r for r in rows if r.values[column] is None), None)
        if gap is not None:
            raise CannotShow(f'Row {gap.number} has no {self.table.columns[column]}. Define a word for the rows where it "is not empty".')
        self.trace.spoke.add(column)
        return [sign * r.values[column].value for r in rows]

    @cached_property
    def covers(self) -> tuple[date, date] | None:
        """The time the table speaks about: what the words say, or else from its first day to its last."""
        return self.words.covers or self.span

    def averaged(self, column: int | None) -> None:
        """A plain average of rates takes every row for as much as any other: 9% of two orders, and 1% of ninety."""
        if column is not None and (self.table.nouns[column] & _RATES or self.unit(column) == "%"):
            self.trace.each.add(column)

    def unit(self, column: int) -> str:
        """The sign of a column: as its cells or its name have it, or as the table or the words say for columns of money."""
        unit = self.table.looks[column][1]
        if not unit and self.scale(column):
            return ""
        named = next((_CODES[w] for w in words_of(self.table.columns[column]) if w in _CODES), "") or next((c for c in self.table.columns[column] if c in "$€£¥₹"), "")
        codes = {_CODES.get(c.lower(), c) for c in self.table.money.values() if c}
        return unit or named or ((codes.pop() if len(codes) == 1 else self.words.currency) if column in self.words.money else "")

    def scale(self, column: int) -> str:
        """Why the numbers of Budget ($000) or Amount (cents) are not dollars."""
        name = self.table.columns[column]
        nouns = {w.lstrip("$€£¥₹") for w in self.table.nouns[column]}
        scaled = nouns & _SCALES or _THOUSANDS.search(name) or any(n[:3] in _CODES and n[3:] in ("k", "m", "mn", "mio", "bn", "tn") for n in nouns) or ("m" in nouns and (any(c in name for c in "$€£¥₹") or nouns & _CODES.keys()))
        return f'The numbers of {name} are not whole ones. Write the name of the column behind them: "5,200 {name}".' if scaled else ""

    def unit_problem(self, said: Said, column: int | None) -> str:
        if said.of is not None and column not in said.of:
            return f"This is not a number of {self.table.columns[min(said.of)]}."
        if column is not None and said.of is None and (problem := self.scale(column)):
            return problem
        sign, unit = said.num.unit, self.unit(column) if column is not None else ""
        if not sign or sign == unit or (column is not None and len(set(self.table.money.values())) > 1):
            return ""  # where every row has its own currency, the condition on the row looks at it
        if sign == "%":
            return "The table does not give this in percent."
        if unit or column is None or _measured(self.table.nouns[column]):
            return f"The sentence says {sign} and the table says {unit}." if unit else f"The table does not give this in {sign}."
        return f'The table does not say in which currency {self.table.columns[column]} is. Say it in the words: "Currency: {sign}{"" if column in self.words.money else f" in {self.table.columns[column]}"}".'

    def compare(self, what: str, said: Said, actual: Fraction, column: int | None = None, *, derived: bool = False) -> Check:
        """The one place where a number in a sentence meets a number from the table."""
        if problem := self.unit_problem(said, column):
            raise CannotShow(problem)
        fits, found = said.fits(actual, derived=derived), self.show(actual, column, derived)
        if not fits and said.op == "about" and _nearly(said, actual):
            raise CannotShow(f'Exactly it is {found}. Whether that is "{said}" is for a person. Write the number.')
        if not fits and said.op == "=" and said.num.value and rounded(actual, said.num.places) == said.num.value and 100 * abs(actual - said.num.value) <= abs(actual):
            raise CannotShow(f'Exactly it is {found}. Write that, or "about {said}".')
        return Check(what, str(said), found, fits)

    def highest(self, column: int) -> None:
        if self.table.nouns[column] & _RANKS:
            raise CannotShow(f'Is the highest {self.table.columns[column]} the first or the last? Name the row: "with {self.table.columns[column]} 1".')
        if problem := self.two_ways(column):
            raise CannotShow(problem)

    def show(self, value: Fraction, column: int | None, derived: bool = False) -> str:
        places = self.table.looks[column][0] if column is not None else 0
        return say(rounded(value, max(places, 2)) if derived else value, places, self.unit(column) if column is not None else "")


def _nearly(said: Said, actual: Fraction) -> bool:
    """19 is about 20 to most people, and not to all of them."""
    return 100 * abs(actual - said.num.value) <= 15 * abs(actual)


def _count(rows: Sequence[Row], s: Set, said: Said) -> Check:
    n = Fraction(len(rows))
    if said.op == "about" and not said.fits(n) and _nearly(said, n):
        raise CannotShow(f'Exactly it is {len(rows):,}. Whether that is "{said}" is for a person. Write the number.')
    return Check(f"number of {s.label}", str(said), f"{len(rows):,}", said.fits(n))


def _total(w: World, rows: Sequence[Row], s: Set, said: Said) -> Check:
    amounts = w.amounts(s, rows)
    return w.compare(f"total of {s.label}", said, w.added(s.word.amount or 0, amounts), s.word.amount)


def _in_money_too(w: World, s: Set, by_number: bool, by_amount: Callable[[Callable[[Sequence[Row]], Fraction]], bool]) -> None:
    """"The North had the most sales" is said of their number and of the money. Both have to say the same, or the number has to stand there."""
    column = s.word.amount
    if column is None or w.below_zero(s.word) or w.table.nouns[column] & (_STATES | _RATES) or any(r.values[column] is None for r in w.table.rows if r.number in w.held[s.word.name]):
        return
    if by_amount(lambda rows: sum((abs(r.values[column].value) for r in rows if r.values[column] is not None), Fraction(0))) != by_number:
        raise CannotShow(f'By number or by {w.table.columns[column]}? The two do not say the same here. Say how many there were of each.')


def _as_many(rows: Sequence[Row], s: Set) -> Check | None:
    """"The cash deposit on March 13 totaled $16,650" speaks of one. When there were two, that is not so."""
    fits = s.single is None or not rows or (len(rows) == 1) == s.single
    return None if fits else Check(f"number of {s.label}", "one" if s.single else "several", f"{len(rows):,}", False)


def _reading(rows: Sequence[Row], *checks: Check | None, told: Set | None = None, much: bool = False) -> Reading:
    """A sentence about rows that do not exist proves nothing, so there have to be some."""
    some = () if rows else (Check("rows it speaks of", "some", "none", False),)
    return Reading((*some, *(c for c in checks if c is not None)), tuple(rows), _told(rows, told, much) if told else ())


def _told(rows: Sequence[Row], s: Set, much: bool = False) -> tuple[Told, ...]:
    return (Told(tuple(rows), s.word.about | s.about, s.word.name, s.label, much or (len(rows) == 1 and "amount" in s.shape)),) if rows else ()


def _exact(*said: Said | None) -> bool:
    """"Over $5,000" is true of $152,450 as well. A sentence accounts for its rows only when it says how many or how much."""
    return all(x is None or x.op in ("=", "about") for x in said)


# ── Slots: what may stand in a form ──────────────────────────────────────────────────────────────────────────────

Found = Iterator[tuple[Any, int]]
_ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS = {word: n * 10 for n, word in enumerate("twenty thirty forty fifty sixty seventy eighty ninety".split(), 2)}
_SPELLED = {**{w: n for n, w in enumerate(_ONES)}, **_TENS, **{f"{t}-{_ONES[k]}": n + k for t, n in _TENS.items() for k in range(1, 10)}}
_TIMES = {"thousand": 1_000, "million": 1_000_000, "billion": 1_000_000_000}
_OPS = (("about", "about"), ("more than", "over"), ("over", "over"), ("above", "over"), ("less than", "under"), ("fewer than", "under"), ("under", "under"), ("below", "under"), ("at least", "at least"),
        ("at most", "at most"), ("exactly", "="))
_CHOICES = {"middle": "average median", "which": "largest smallest longest shortest first last", "measure": "total average median highest lowest", "way": "amount number", "size": "more fewer", "turn": "rose fell",
            "rank": "most fewest", "edge": "highest lowest", "sum": "total average"}
_JOINTS = frozenset("& - / ' . , + @ # : ( )".split())
_YEAR = re.compile(r"(?:19|20)[0-9]{2}")
_IN_BOTH = "Some rows would be in two parts of this list, so it reads as if there were more. Write two sentences."
_EACH = 'Each of them, or all of them together? Write "were all over ..." or "Every ... had ...", or "totaled ...".'
_UNEVEN = "Give every part of the list the same conditions, or write several sentences."
_TWICE = "Two conditions of one kind cannot both hold for one row. Write two sentences."
_BOTH = 'The condition can belong to one of the two or to both. Put a time in front ("In March 2025, ..."), and give both the same kind of condition.'


class Slots:
    """Each method reads one kind of thing at a place in the sentence, and gives every way to read it."""

    def __init__(self, world: World, text: str, tokens: Sequence[Token]) -> None:
        self.w, self.text, self.t = world, text, tokens
        self.low = [t.low for t in tokens]
        self.far, self.hint = 0, ""  # how far any reading came, and why it went no further

    def reached(self, i: int, hint: str = "") -> None:
        if i > self.far or (i == self.far and hint and not self.hint):
            self.far, self.hint = i, hint

    def is_at(self, i: int, *phrases: str) -> int | None:
        for words in map(str.split, phrases):
            if self.low[i : i + len(words)] == words:
                return i + len(words)
        return None

    def runs(self, i: int) -> Found:
        """Every stretch of words that begins here. Between the words may stand signs that names have, as in "Cobb & Sons" or "Wait (min)"."""
        before, inside = tuple[str, ...](), 0
        for j in range(i, len(self.t)):
            sign, words = self.t[j].text, words_of(self.t[j].text)
            inside += (sign == "(") - (sign == ")")
            opens = j == i and sign in tuple("+-<>\u2264\u2265") and j + 1 < len(self.t) and _figure(self.t[j + 1].text)
            if inside < 0 or (not words and not opens and (j == i or sign not in _JOINTS)):
                return
            got = words_of(self.text[self.t[i].start : self.t[j].end])  # a sign can belong to the word before it: "A+"
            if got and not inside and (words or sign == ")" or got != before):
                yield got, j + 1
            before = got

    def run_at(self, i: int, name: tuple[str, ...]) -> int | None:
        for run, j in self.runs(i):
            if run == name:
                return int(j)
            if run[:-1] != name[: len(run) - 1]:
                return None
        return None

    def as_written(self, i: int, j: int) -> str:
        return self.text[self.t[i].start : self.t[j - 1].end].rstrip(".") if j > i else ""

    def choice(self, i: int, kind: str) -> Found:
        if i < len(self.t) and self.low[i] in _CHOICES[kind].split():
            yield self.low[i], i + 1

    # numbers

    def _op(self, i: int) -> tuple[str, int]:
        return next(((op, j) for phrase, op in _OPS if (j := self.is_at(i, phrase)) is not None), ("=", i))

    def _bare(self, i: int) -> Iterator[tuple[Num, int]]:
        number = read_number(self.t[i].text.rstrip(".")) if i < len(self.t) and re.match(r"[-+$€£¥₹0-9]", self.t[i].text) else None
        if number is not None:
            times = _TIMES.get(self.low[i + 1]) if i + 1 < len(self.t) else None
            yield (Num(number.value * times, 0, number.unit, Fraction(times, 10**number.places)), i + 2) if times else (number, i + 1)

    def num(self, i: int, env: Any = None) -> Found:
        """A number. The name of its column may follow as a unit, or the unit in it: `512.6 minutes`, `50 minutes late`, `90,637.1 kWh`."""
        op, j = self._op(i)
        for n, k in self._bare(j):
            yield Said(n, op), k
            units: dict[int, set[int]] = {}
            for index, names in enumerate(self.w.table.called):
                for run in (*names, *self.w.table.unit_in(index)) if self.w.table.kinds[index] == "number" else ():
                    if (end := self.run_at(k, run)) is not None:
                        units.setdefault(end, set()).add(index)
            yield from ((Said(n, op, frozenset(units[end])), end) for end in sorted(units))

    def cmp(self, i: int, env: Any = None) -> Found:
        """`over $10,000`: a comparison, never a bare number."""
        if self._op(i)[1] > i:
            yield from self.num(i)

    def count(self, i: int, env: Any = None) -> Found:
        op, j = self._op(i)
        if j < len(self.t) and self.low[j] in _SPELLED:
            yield Said(Num(Fraction(_SPELLED[self.low[j]])), op), j + 1
        yield from ((Said(n, op), k) for n, k in self._bare(j) if not n.unit and not n.places and n.value >= 0)

    def pct(self, i: int, env: Any = None) -> Found:
        op, j = self._op(i)
        for n, k in self._bare(j):
            if n.unit == "%":
                yield Said(n, op), k
            elif not n.unit and (after := self.is_at(k, "percent", "per cent")) is not None:
                yield Said(replace(n, unit="%"), op), after

    # dates

    def when(self, i: int, env: Any = None, column: int | None = None) -> Found:
        for (month, day, year), j in self._date(i):
            year = year if year is not None else self._only_year(column)
            if year is not None and (made := _day(year, month, day)):
                yield made, j

    def _date(self, i: int) -> Iterator[tuple[tuple[int, int, int | None], int]]:
        """`March 4, 2024`, `4 March 2024` or `2024-03-04`. The year may be missing."""
        low = [*self.low[i : i + 4], "", "", "", ""]
        if m := re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})", low[0]):
            yield (int(m[2]), int(m[3]), int(m[1])), i + 1
        for month, day, at, comma in ((low[0], low[1], 2, True), (low[1], low[0], 2, False)):
            if month in MONTHS and re.fullmatch(r"[0-9]{1,2}", day):
                at += comma and low[2] == "," and re.fullmatch(r"[0-9]{4}", low[3]) is not None
                year = low[at] if (at == 3 or not comma) and re.fullmatch(r"[0-9]{4}", low[at]) else ""
                yield (MONTHS[month], int(day), int(year) if year else None), i + at + bool(year)

    def _only_year(self, column: int | None) -> int | None:
        """A date without a year is clear when all dates of the column are from the same year."""
        i = self.w.words.when if column is None else column
        if i is None or self.w.table.unclear[i]:
            return None
        years = {r.values[i].year for r in self.w.table.rows if r.values[i] is not None} | {day.year for day in self.w.words.covers or () if i == self.w.words.when}
        return years.pop() if len(years) == 1 else None

    def period(self, i: int, env: Any = None) -> Found:
        """Only time that the table covers: a table that ends in April cannot show that nothing happened in May."""
        covers = self.w.covers
        for (a, b), j in self._period(i):
            if covers is None or ((a is None or covers[0] <= a <= covers[1]) and (b is None or covers[0] <= b <= covers[1])):
                if problem := self.w.fiscal(self.as_written(i, j), a, b):
                    self.reached(j, problem)
                elif a is None or b is None or a <= b:
                    yield (a, b, self.as_written(i, j)), j
            else:
                known, inside = f"{say_day(covers[0])} to {say_day(covers[1])}", (max(a or covers[0], covers[0]), min(b or covers[1], covers[1]))
                self.reached(j, f'"{self.as_written(i, j)}" reaches beyond the table. ' + (f"It covers {known}." if self.w.words.covers else f'Its rows are from {known}. If it covers more, say so in the words: "Covers: ... to ...".')
                             + (f' Or write "between {say_day(inside[0])} and {say_day(inside[1])}".' if inside[0] < inside[1] else ""))

    def _period(self, i: int, column: int | None = None) -> Iterator[tuple[tuple[date | None, date | None], int]]:
        one = timedelta(days=1)
        edges: tuple[tuple[str, Callable[[date], tuple[date | None, date | None]]], ...] = (
            ("on", lambda d: (d, d)), ("before", lambda d: (None, d - one)), ("after", lambda d: (d + one, None)), ("on or before", lambda d: (None, d)), ("on or after", lambda d: (d, None)))
        for phrase, make in edges:
            if (j := self.is_at(i, phrase)) is not None:
                yield from ((make(d), k) for d, k in self.when(j, column=column))
        for opening, middle in (("between", ("and",)), ("from", ("to", "through"))):
            if (j := self.is_at(i, opening)) is not None:
                for (month, day, year), k in self._date(j):
                    for last, end in self.when(self.is_at(k, *middle) or len(self.t), column=column):
                        if first := _day(year if year is not None else last.year, month, day):
                            yield (first, last), end
        if (j := self.is_at(i, "in")) is not None and j < len(self.t):
            yield from self._span(j, column)

    def _span(self, i: int, column: int | None = None) -> Iterator[tuple[tuple[date | None, date | None], int]]:
        """`March 2024`, `March, 2024`, `Q1 2024`, `2024`, or `March` when the table covers one year only."""
        if _YEAR.fullmatch(self.low[i]):
            yield (date(int(self.low[i]), 1, 1), date(int(self.low[i]), 12, 31)), i + 1
        behind = i + 1 + (self.is_at(i + 1, ",") is not None)
        given = behind < len(self.t) and _YEAR.fullmatch(self.low[behind]) is not None
        year = int(self.low[behind]) if given else self._only_year(column)
        quarter = re.fullmatch(r"q([1-4])", self.low[i])
        last = MONTHS.get(self.low[i]) or (int(quarter[1]) * 3 if quarter else None)
        if year is not None and last is not None:
            yield (date(year, last - 2 if quarter else last, 1), date(year, last, monthrange(year, last)[1])), behind + 1 if given else i + 1

    # columns and their values

    def col(self, i: int, env: Any = None) -> Found:
        for index, names in enumerate(self.w.table.called):
            yield from ((index, j) for j in (self.run_at(i, name) for name in names) if j is not None)

    def thing(self, i: int, env: Any = None) -> Found:
        """`patients`, where the words say which column tells them apart."""
        yield from ((x, j) for x in self.w.words.things for j in (self.is_at(i, x[0].name, x[0].one),) if j is not None)

    def numcol(self, i: int, env: Any = None) -> Found:
        for index, j in self.col(i):
            if index in self.w.table.tells_apart and any(self.is_at(i, x.name, x.one) == j and x.amount != index for x in self.w.words.names):
                continue  # "the average invoice" is not the average of the numbers in a column called Invoice
            if self.w.table.kinds[index] == "number" and not self.w.table.unclear[index]:
                yield index, j
            elif self.w.table.unclear[index]:
                self.reached(j, self.w.table.unclear[index])
            else:
                self.reached(j, f"{self.w.table.columns[index]} is not a column of numbers.{_why_no_numbers(self.w.table, index)}")

    def _value(self, i: int, column: int, how: str, word: Word | None = None, link: str = "") -> Iterator[tuple[tuple[str, ...], int]]:
        """A text of this column: a whole cell for "is", for "in" a name that stands inside the cells. A name the table
        does not know is never read, or a slip of the pen would turn "there were no wires to Quayside Frieght" green."""
        sought, links = [run for k, run in word.seeks if k == column] if word is not None else [], {x for x, _, _ in word.links} if word is not None else set[str]()
        name, cells = self.w.table.columns[column], set(self.w.table.texts[column].values())
        quoted = i < len(self.t) and self.t[i].text.startswith('"')
        longest = max((len(c) for c in cells), default=0)
        for run, j in self.runs(i):
            if len(run) > longest or (quoted and j > i + 1) or (not quoted and links & set(run)):  # "from Checking to Savings" are two names
                break
            if how == "is":
                if run in cells and self.w.table.lists[column]:
                    self.reached(j, _several(name, self.w.table.lists[column]))
                elif run in cells:
                    yield run, j
                continue
            hits = {c: at for c in cells if (at := _places(run, c))}
            if hits:  # in the rows of the word the name has to stand as a whole; other rows only show that there is such a name
                own = self.w.cells_of(word, column) & hits.keys() if word is not None else set[tuple[str, ...]]()
                part = sorted(c for c in own or hits if not any(_is_whole(c, at, run, link if own else None, sought) for at in hits[c]))
                firms = sorted({_FORMS_OF[c[at + len(run)]] for c in own or hits for at in hits[c] if at + len(run) < len(c) and c[at + len(run)] in _FORMS_OF})
                if len(firms) > 1:
                    self.reached(j, f'"{self.as_written(i, j)}" can be {" or ".join(f.upper() for f in firms)}. Write the whole name.')
                elif not part or (not own and len(part) < len(hits)):
                    yield run, j
                else:
                    self.reached(j, f'"{self.as_written(i, j)}" is not the whole name in "{" ".join(part[0]).upper()}". ' + ("Write the whole name, or let the word begin with all that stands before it." if sought else f'Use a word that begins with what stands before it, or, if each cell of {name} is one name, say in the words: "{link}" is {name}.'))
        self.reached(i, f'No {name} {"is" if how == "is" else "contains"} "{self.as_written(i, min(i + 3, len(self.t)))}".')

    def group(self, i: int, env: Any = None) -> Found:
        """`North region`: a value, and the name of its column."""
        for index, kind in enumerate(self.w.table.kinds):
            if kind == "text":
                cells = set(self.w.table.texts[index].values())
                for run, j in self.runs(i):
                    for end in [end for name in self.w.table.called[index] if (end := self.run_at(j, name)) is not None] if run in cells else []:
                        if example := self.w.table.lists[index]:
                            self.reached(end, _several(self.w.table.columns[index], example))
                        else:
                            yield (index, run), end

    # sets of rows

    def set(self, i: int, env: Any = None, one: bool | None = None) -> Found:
        """`cash deposits`, `cash deposits at Station Plaza`, `cash deposits made at Station Plaza`."""
        for word in self.w.words.names:
            for name, single in ((word.name, False), (word.one, True)):
                if (j := self.is_at(i, name)) is not None and (one is None or one == single or word.name == word.one):
                    s = Set(word, self.as_written(i, j), doubt=self.w.hollow(word), single=None if word.name == word.one else single)
                    yield from self._filters(j, s)
                    for verb, k in self.verb(j, {"s": s}):
                        yield from self._filters(k, replace(s, verb=verb, label=self.as_written(i, k)))

    def one(self, i: int, env: Any = None) -> Found:
        yield from self.set(i, env, one=True)

    def more(self, i: int, env: Any) -> Found:
        """Conditions behind a verb belong to the rows named before it."""
        yield from ((s, j) for s, j in self._filters(i, replace(env["s"], verb=env.get("v") or env["s"].verb)) if j > i)

    def verb(self, i: int, env: Any) -> Found:
        if i < len(self.t) and self.low[i] in env["s"].word.verbs:
            yield self.low[i], i + 1

    def so(self, i: int, env: Any) -> Found:
        """What can follow "were" at once: conditions, or another word, as in `were repairs`."""
        yield from self.more(i, env)
        at, s = self.is_at(i, "a", "an") or i, env["s"]
        for word in self.w.words.names[:-1]:
            for name in {word.name, word.one}:
                if (j := self.is_at(at, name)) is not None:
                    yield from self._filters(j, replace(self._with(s, word.holds, "is", word.about, i, j), then=word, doubt=s.doubt or self.w.hollow(word) or self.w.only_names(s.word, word)))

    def did(self, i: int, env: Any, all_of_them: bool = False) -> Found:
        """`were made at Westgate`, `was over $9,000`, `were repairs`, `had Status Returned`."""
        if (j := self.is_at(i, "was", "were")) is not None:
            every = self.is_at(j, "all") if all_of_them else None
            k, inner = (j, env) if every is None else (every, {**env, "s": replace(env["s"], each=True)})
            yield from self.so(k, inner)
            for verb, end in self.verb(k, inner):
                yield from self.more(end, {**inner, "v": verb})
        if (j := self.is_at(i, "had")) is not None:
            for test, column, k in self._having(j):
                yield self._with(env["s"], test, f"had {column}", frozenset({column}), i, k), k

    def all_did(self, i: int, env: Any) -> Found:
        yield from self.did(i, env, all_of_them=True)

    def _with(self, s: Set, test: Test, shape: str, about: frozenset[int], i: int, j: int) -> Set:
        return replace(s, label=f"{s.label} {self.as_written(i, j)}", tests=(*s.tests, test), shape=(*s.shape, shape), about=s.about | about)

    def _filters(self, i: int, s: Set, before: int | None = None) -> Found:
        before = len(s.shape) if before is None else before
        yield s, i
        self.reached(i)
        at = i + 1 if s.shape and self.is_at(i, ",") else i
        for test, shape, about, j in self._filter(at, s):
            if shape in s.shape[before:]:
                self.reached(j, _TWICE)
            else:
                yield from self._filters(j, self._with(s, test, shape, about, at, j), before)

    def _filter(self, i: int, s: Set) -> Iterator[tuple[Test, str, frozenset[int], int]]:
        nowhere, word = frozenset[int](), s.then or s.word
        for period, end in self.period(i):
            if problem := self.w.undated(s, period=period):
                self.reached(end, problem)
            else:
                yield self.w.in_time(period), "time", nowhere, end
        for link, column, how in word.links:
            for after in (self.is_at(i, link), self.is_at(i, f"{link} the")):
                if after is not None:
                    yield from ((_Known(column, _text_test(column, "is" if how == "is" else "contains", [run])), f"{link} {column}", frozenset({column}), k) for run, k in self._value(after, column, how, word, link))
        after = self.is_at(i, "in the")
        if after is not None:
            yield from ((_Known(column, _text_test(column, "is", [cell])), f"column {column}", frozenset({column}), k) for (column, cell), k in self.group(after))
        after = self.is_at(i, "with", "whose")
        if after is not None:
            yield from ((test, f"with {column}", frozenset({column}), k) for test, column, k in self._having(after, whose=self.low[i] == "whose"))
        if word.amount is not None:
            after, problem = self.is_at(i, "of"), self.w.below_zero(word)
            for test, k in self._numbers(self.num(after) if after is not None else self.cmp(i), word.amount, word.sign):
                if problem:
                    self.reached(k, problem)
                else:
                    yield test, "amount", nowhere, (after is not None and self.is_at(k, "each")) or k

    def _having(self, i: int, whose: bool = False) -> Iterator[tuple[Test, int, int]]:
        """`Status Returned`, `a Quantity of 5`, `over 10,000 lines added`, `Ship Date in March 2024`, `no Refund`."""
        after = None if whose else self.is_at(i, "no")
        for column, k in self.col(after) if after is not None else ():
            nothing = next((r.cells[column] for r in self.w.table.rows if (isinstance(r.values[column], Num) and not r.values[column].value) or (r.cells[column] and (_plain(r.cells[column]) in _NOTHING or words_of(r.cells[column])[:1] in {("no",), ("none",), ("not",), ("nil",), ("without",)}))), None)
            if nothing is not None:
                self.reached(k, f'Some rows have "{nothing}" in {self.w.table.columns[column]}. Is that none? Define a word with "{self.w.table.columns[column]} is empty" or "{self.w.table.columns[column]} is {nothing if self.w.table.kinds[column] == "number" else chr(34) + nothing + chr(34)}".')
            else:
                yield _Empty(column), column, k
        if not whose:
            op, at = self._op(i)
            for n, k in self._bare(at):
                for column, end in self.col(k):
                    if self.w.table.kinds[column] == "number":
                        yield from ((test, column, j) for test, j in self._numbers(iter([(Said(n, op, frozenset({column})), end)]), column, by_name=True))
        for column, j in self.col(i if whose else self.is_at(i, "a", "an") or i):
            k = self.is_at(j, "is", "was") or len(self.t) if whose else self.is_at(j, "of") or j
            if self.w.table.kinds[column] == "text":
                yield from ((_Known(column, _text_test(column, "is", [run])), column, end) for run, end in self._value(k, column, "is"))
            elif self.w.table.kinds[column] == "number":
                named = ((replace(said, of=frozenset({column})) if said.of is None else said, end) for said, end in self.num(k))
                yield from ((test, column, end) for test, end in self._numbers(named, column, by_name=True))
            else:
                spans = (((p[0], p[1]), end) for p, end in self.period(k)) if column == self.w.words.when else self._period(k, column)
                yield from ((self.w.in_time((a, b, ""), column), column, end) for (a, b), end in spans)


    def _numbers(self, found: Found, column: int, sign: int = 1, by_name: bool = False) -> Iterator[tuple[Test, int]]:
        """A condition on a number of the row. A number in another currency is no condition at all."""
        codes = self.w.table.money
        mixed = len(set(codes.values())) > 1

        def test(said: Said) -> Test:
            """A missing number is not "under $10,000", and yen are not dollars: then the row does not say."""
            return lambda r: None if r.values[column] is None or (mixed and _CODES.get(codes[r.number].lower(), codes[r.number]) != said.num.unit) else said.fits(sign * r.values[column].value)

        for said, end in found:
            if problem := self.w.table.unclear[column] or self.w.unit_problem(said, column) or (self.w.two_ways(column) if by_name and said.op != "=" else ""):
                self.reached(end, problem)
            else:
                yield _Than(column, test(said), said.op != "=") if by_name else test(said), end

    def there(self, i: int, env: Any) -> Found:
        """Conditions on the rows that hold a highest or lowest number: `on March 9, 2026`."""
        base = env.get("s") or Set(self.w.words.every, "row")
        yield from ((s, j) for s, j in self._filters(self.is_at(i, ",") or i, base) if j > i + 1)

    def cell(self, i: int, env: Any) -> Found:
        yield from self._value(i, env["c"], "is")

    def all(self, i: int, env: Any = None) -> Found:
        if (j := self.is_at(i, "all")) is not None:
            yield True, j

    def times(self, i: int, env: Any = None) -> Found:
        """A count behind the name of a month: in "March, 2025" the number is a year."""
        yield from ((n, j) for n, j in self.count(i) if not _YEAR.fullmatch(self.low[i]))

    def month(self, i: int, env: Any = None) -> Found:
        yield from (((a, b, self.as_written(i, j)), j) for (a, b), j in (self._span(i) if i < len(self.t) and self.low[i] in MONTHS else ()))

    # lists

    def tally(self, i: int, env: Any = None) -> Found:
        """`110 repairs, 83 new features and 23 tests`, each with its total or none."""
        yield from self._listed(i, self._counted)

    def _counted(self, i: int) -> Iterator[tuple[tuple[Said, Said | None, Set], int]]:
        for n, j in self.count(i):
            for s, k in self.set(j):
                yield (n, None, s), k
                yield from (((n, x, s), end) for x, end in (self.num(k + 1) if self.is_at(k, "totaling", "totalling") else ()))

    def items(self, i: int, env: Any) -> Found:
        """`$20,300 on February 14 and $15,000 on February 28`: an amount with its conditions, again and again."""
        yield from self._listed(i, lambda k: (((said, s), end) for said, j in self.num(k) for s, end in self._filters(j, env["s"])))

    def parts(self, i: int, env: Any) -> Found:
        """`nine totaling $67,200 were made at Station Plaza, seven totaling $52,250 at Larkspur and four totaling $33,000 at Mill Pond`."""
        for first, j in self._part(i, env):
            yield from self._even(first, j, partial(self._part, env={**env, "v": first[-1].verb}))

    def named_parts(self, i: int, env: Any = None) -> Found:
        """The same, when the first part names the rows: `Nine cash deposits were made at Station Plaza and seven at Larkspur`."""
        for n, j in self.count(i):
            for s, k in self.set(j):
                if not s.shape:
                    same = {"s": s}
                    for first, m in self._part_after(n, k, same, must_be=True):
                        yield from self._even(first, m, partial(self._part, env={**same, "v": first[-1].verb}))

    def _part(self, i: int, env: Any) -> Iterator[tuple[tuple[Said, Said | None, Set], int]]:
        for n, j in self.count(i):
            yield from self._part_after(n, j, env)

    def _part_after(self, n: Said, i: int, env: Any, must_be: bool = False) -> Iterator[tuple[tuple[Said, Said | None, Set], int]]:
        totals: list[tuple[Said | None, int]] = [(None, i), *(self.num(i + 1) if self.is_at(i, "totaling", "totalling") else ())]
        for total, j in totals:
            be = self.is_at(j, "were", "was")
            if be is not None or not must_be:
                yield from (((n, total, s), end) for s, end in self.so(be or j, env))
            elif (had := self.is_at(j, "had")) is not None:
                yield from (((n, total, self._with(env["s"], test, f"had {column}", frozenset({column}), j, end)), end) for test, column, end in self._having(had))
            if be is not None or not must_be:
                for verb, k in self.verb(be or j, env):
                    yield from (((n, total, s), end) for s, end in self.more(k, {**env, "v": verb}))

    def _listed(self, i: int, item: Callable[[int], Iterator[tuple[Any, int]]]) -> Found:
        for first, j in item(i):
            yield from self._even(first, j, item)

    def _even(self, first: Any, i: int, item: Callable[[int], Iterator[tuple[Any, int]]]) -> Found:
        """The rest of a list. `$20,300 on February 14 and $15,000`: nobody can tell whether the second is from that day
        too, so all parts need the same conditions."""
        for rest, end in self._rest(i, item):
            if len({(part[-1].shape, part[1] is None) for part in (first, *rest)}) == 1:
                yield [first, *rest], end
            else:
                self.reached(end, _UNEVEN)

    def _rest(self, i: int, item: Callable[[int], Iterator[tuple[Any, int]]]) -> Iterator[tuple[list[Any], int]]:
        """`, x, y and z`: a list ends with "and"."""
        if (j := self.is_at(i, ", and", "and")) is not None:
            yield from (([x], k) for x, k in item(j))
        elif (j := self.is_at(i, ",")) is not None:
            yield from (([x, *rest], end) for x, k in item(j) for rest, end in self._rest(k, item))


def _is_whole(cell: tuple[str, ...], at: int, run: tuple[str, ...], link: str | None, sought: Sequence[tuple[str, ...]]) -> bool:
    """Whether a name stands in a text as a whole. "Mexico" does not in NEW MEXICO SUPPLY CO, and nothing goes "to Checking"
    in TRANSFER FROM CHECKING TO SAVINGS. Before it may stand what the word was found by, the linking word or a number;
    behind it a number, a reference such as REF 88123, another linking word, or a tail such as FZE."""
    left, rest = cell[:at], cell[at + len(run) :]
    figures = next((k for k, x in enumerate(rest) if _figure(x)), len(rest))
    begins = link is None or not left or left[-1] == link or _figure(left[-1]) or any(left[-len(q) :] == q for q in sought)
    return begins and (not figures or rest[0] in _LINKS or (figures == 1 and len(rest) > 1 and rest[0] in _REFS) or run[-1] in _TAILS or all(x in _TAILS for x in rest[:figures]))


# ── Matching a sentence with a form ──────────────────────────────────────────────────────────────────────────────

Meaning = Callable[..., Reading]


@dataclass(frozen=True)
class Form:
    pattern: str
    example: str
    means: str
    parts: tuple[Any, ...]
    meaning: Meaning


FORMS: list[Form] = []


def form(pattern: str, example: str, means: str) -> Callable[[Meaning], Meaning]:
    """`a|b` is a choice without a difference, `[...]` may be left out, and `{n:count}` is read by `Slots.count` and called `n`."""
    def add(meaning: Meaning) -> Meaning:
        FORMS.append(Form(pattern, example, means, tuple(tuple(p[1:-1].split()) if p.startswith("[") else p for p in re.findall(r"\[[^\]]*\]|\S+", pattern)), meaning))
        return meaning
    return add


def _match(slots: Slots, parts: Sequence[Any], i: int, env: dict[str, Any]) -> Iterator[tuple[dict[str, Any], int]]:
    if not parts:
        yield env, i
        return
    head, rest = parts[0], parts[1:]
    if isinstance(head, tuple):
        yield from _match(slots, rest, i, env)
        for inner, j in _match(slots, head, i, env):
            yield from _match(slots, rest, j, inner)
    elif head.startswith("{"):
        name, _, kind = head[1:-1].partition(":")
        for value, j in slots.choice(i, kind) if kind in _CHOICES else getattr(slots, kind)(i, env):
            slots.reached(j)
            yield from _match(slots, rest, j, {**env, name: value})
    elif i < len(slots.t) and slots.low[i] in head.split("|"):
        slots.reached(i + 1)
        yield from _match(slots, rest, i + 1, env)


# ── The language ─────────────────────────────────────────────────────────────────────────────────────────────────
#
# {s:set} is a word of the report with the conditions behind it, such as "cash deposits at Station Plaza in March".
# {m:did} says more about the same rows: "were made at Station Plaza". Numbers are exact unless the sentence says
# "about", "over", "at least" and so on.


@form("there was|were {n:count} {s:set} [totaling|totalling {x:num}]", "There were 20 cash deposits totaling $152,450.",
      "There are exactly so many, and together they come to exactly that.")
def _(w: World, n: Said, s: Set, x: Said | None = None) -> Reading:
    rows = w.rows(s)
    if n.op == "=" and not n.num.value and x is None:
        return _none(w, rows, s, n)
    return _reading(rows, _count(rows, s, n), _total(w, rows, s, x) if x else None, told=s if _exact(n, x) else None, much=x is not None)


@form("there was|were {l:tally}", "There were 20 cash deposits totaling $152,450, five outgoing wires totaling $91,000 and three checks totaling $4,440.",
      "Each number is exact.")
def _(w: World, l: list[tuple[Said, Said | None, Set]]) -> Reading:
    held = [({r.number for r in w.rows(s)}, x is not None) for _, x, s in l]
    if any(a == b or (a & b and both and with_sum) for k, (a, both) in enumerate(held) for b, with_sum in held[:k] if a):
        raise CannotShow(_IN_BOTH)  # "two refunds of $30 and two returned orders of $30", when they are the same two
    return _parts(w, l)


@form("there was|were no {s:set}", "There were no cash deposits after April 9, 2025.",
      "There is none.")
def _(w: World, s: Set) -> Reading:
    return _none(w, w.rows(s), s, Said(Num(Fraction(0))))


def _none(w: World, rows: Sequence[Row], s: Set, n: Said) -> Reading:
    """That there is none. With two times, "In March there were none in April", it would always be true."""
    if w.frame is not None and "time" in s.shape:
        raise CannotShow(_TWICE)
    return Reading((_count(rows, s, n),), tuple(rows))


@form("there was a|an {s:one}", "There was an incoming wire of $18,500 on March 27, 2025.",
      "There is at least one.")
def _(w: World, s: Set) -> Reading:
    rows = w.rows(s)
    return _reading(rows, Check(f"number of {s.label}", "at least 1", str(len(rows)), bool(rows)), told=s if len(rows) == 1 else None)


@form("{n:count} {s:set} [totaling|totalling {x:num}] {m:did}", "Nine cash deposits totaling $67,200 were made at Station Plaza.",
      "Exactly so many of them are so, and those come to exactly that.")
def _(w: World, n: Said, s: Set, m: Set, x: Said | None = None) -> Reading:
    rows = w.rows(m)
    if n.op == "=" and not n.num.value and x is None:
        return _none(w, rows, m, n)
    return _reading(rows, _count(rows, m, n), _total(w, rows, m, x) if x else None, told=m if _exact(n, x) else None, much=x is not None)


@form("a|an {s:one} {m:did}", "A cash deposit of $9,600 was made at Station Plaza on March 13, 2025.",
      "At least one is so.")
def _(w: World, s: Set, m: Set) -> Reading:
    rows = w.rows(m)
    return _reading(rows, Check(f"number of {m.label}", "at least 1", str(len(rows)), bool(rows)), told=m if len(rows) == 1 else None)


@form("[the] [{n:count}] {s:set} totaled|totalled {x:num}", "Cash deposits totaled $152,450.",
      "All of them together come to exactly that, and there are exactly so many.")
def _(w: World, s: Set, x: Said, n: Said | None = None) -> Reading:
    rows = w.rows(s)
    return _reading(rows, _count(rows, s, n) if n else _as_many(rows, s), _total(w, rows, s, x), told=s if _exact(n, x) else None, much=True)


@form("[{every:all}] the [{n:count}] {s:set} {m:all_did}", "The outgoing wires were all sent on or after February 14, 2025.",
      "Every one of them is so.")
def _(w: World, s: Set, m: Set, n: Said | None = None, every: bool = False) -> Reading:
    rows = w.rows(s)
    sizes = [x for x in m.shape[len(s.shape) :] if x == "amount" or (x.startswith("had ") and w.table.kinds[int(x[4:])] == "number" and not w.table.nouns[int(x[4:])] & _RATES)]
    if sizes and not (every or m.each or s.single):
        raise CannotShow(_EACH)
    return _reading(rows, _count(rows, s, n) if n else _as_many(rows, s), _share_that(w, s, m, len(rows)), told=s if n and _exact(n) else None)


@form("every|each {s:one} {m:did}", "Every cash deposit was under $10,000.",
      "There are some, and every one is so.")
def _(w: World, s: Set, m: Set) -> Reading:
    rows = w.rows(s)
    return _reading(rows, _share_that(w, s, m, len(rows)))


@form("no {s:one} {m:did}", "No cash deposit was over $10,000.",
      "None of them is so.")
def _(w: World, s: Set, m: Set) -> Reading:
    rows = w.rows(s)
    if not rows:
        raise CannotShow(f'There is no "{s.label}" at all, so to say that none was so would mislead. Write "There were no ...".')
    return _reading(rows, _share_that(w, s, m, 0))


@form("none of the [{n:count}] {s:set} {m:did}", "None of the 20 cash deposits was over $10,000.",
      "There are some, and none is so.")
def _(w: World, s: Set, m: Set, n: Said | None = None) -> Reading:
    rows = w.rows(s)
    return _reading(rows, _count(rows, s, n) if n else None, _share_that(w, s, m, 0), told=s if n and _exact(n) else None)


def _share_that(w: World, s: Set, m: Set, wanted: int) -> Check:
    """How many of the rows the rest of the sentence is true of, when it should be all of them or none."""
    if wanted and len(m.shape) - len(s.shape) > 1 and "time" in m.shape[len(s.shape) :]:
        raise CannotShow('Put the time first: "In March 2025, every ...". Behind the verb it can mean two things.')
    rows, fitting = w.rows(s), {r.number for r in w.rows(m)}
    odd = next((r.number for r in rows if (r.number in fitting) != bool(wanted)), None)
    return Check(m.label, "all" if wanted else "none", f"{len(fitting):,} of {len(rows):,}" + (f"; look at row {odd}" if odd else ""), len(fitting) == wanted)


@form("{k:count} of the [{n:count}] {s:set} {m:did}", "Four of the 20 cash deposits were over $9,000.",
      "Exactly so many of them are so.")
def _(w: World, k: Said, s: Set, m: Set, n: Said | None = None) -> Reading:
    rows, fitting = w.rows(s), w.rows(m)
    return Reading((*_reading(rows, _count(rows, s, n) if n else None).checks, _count(fitting, m, k)), tuple(fitting), _told(fitting, m) if _exact(k) else ())


@form("{p:pct} of the {n:count} {s:set} {m:did}", "45 percent of the 20 cash deposits were made at Station Plaza.",
      "That share of them, by number, is so. The number has to stand there, so that nobody takes it for a share of the money.")
def _(w: World, p: Said, n: Said, s: Set, m: Set) -> Reading:
    rows, fitting = w.rows(s), w.rows(m)
    share = Fraction(100 * len(fitting), len(rows) or 1)
    return replace(_reading(rows, _count(rows, s, n), Check(f"share of {m.label}", str(p), say(rounded(share, 2), 0, "%"), p.fits(share, derived=True))), rows=tuple(fitting))


@form("of the {n:count} {s:set} , {k:count} {m:did}", "Of the 20 cash deposits, four were over $9,000.",
      "Exactly so many of them are so.")
def _(w: World, n: Said, s: Set, k: Said, m: Set) -> Reading:
    rows, fitting = w.rows(s), w.rows(m)
    return Reading((*_reading(rows, _count(rows, s, n)).checks, _count(fitting, m, k)), tuple(fitting), _told(fitting, m) if _exact(k) else ())


@form("{p:named_parts}", "Nine cash deposits were made at Station Plaza, seven at Larkspur Ave and four at Mill Pond.",
      "Each number is exact. It does not say that these are all of them.")
def _(w: World, p: list[tuple[Said, Said | None, Set]]) -> Reading:
    return _parts(w, p)


@form("of the {n:count} {s:set} , {p:parts}", "Of the 20 cash deposits, nine were made at Station Plaza, seven at Larkspur Ave and four at Mill Pond.",
      "Each number is exact, and the parts hold every one of them once.")
def _(w: World, n: Said, s: Set, p: list[tuple[Said, Said | None, Set]]) -> Reading:
    rows, reading = w.rows(s), _parts(w, p)
    inside = [r.number for *_, part in p for r in w.rows(part)]
    whole = Check(f"{s.label} in these parts", f"each of the {len(rows):,} once", f"{len(set(inside)):,} of {len(rows):,}, {len(inside) - len(set(inside))} of them twice", sorted(inside) == [r.number for r in rows])
    if not whole.ok and len(inside) == len(set(inside)) and set(inside) < {r.number for r in rows} and all(c.ok for c in (_count(rows, s, n), *reading.checks)):
        raise CannotShow(f'Each number is right, but these parts hold {len(inside):,} of the {len(rows):,}. Say what the others were, or write it without "Of the {len(rows):,} {s.label},".')
    return replace(reading, checks=(_count(rows, s, n), whole, *reading.checks))


def _parts(w: World, parts: Sequence[tuple[Said, Said | None, Set]]) -> Reading:
    sets = [(n, x, s, w.rows(s)) for n, x, s in parts]
    checks = [c for n, x, s, rows in sets for c in (_count(rows, s, n), _total(w, rows, s, x) if x else None) if c is not None]
    return Reading(tuple(checks), tuple(r for *_, rows in sets for r in rows), tuple(t for n, x, s, rows in sets if _exact(n, x) for t in _told(rows, s, x is not None)))


@form("the {pick:which} {s:one} was {x:num} [,] [{v:verb}] [{m:more}]", "The largest cash deposit was $9,850 on March 5, 2025.",
      "No other is larger, smaller, earlier or later. With a day or a place behind it, there is only one such.")
def _(w: World, pick: str, s: Set, x: Said, v: str = "", m: Set | None = None) -> Reading:
    chosen = _picked(w, s, pick)
    inside = [r for r in chosen if r in w.rows(m)] if m is not None else chosen
    if len({*w.amounts(s, chosen)}) != 1 or (m is not None and inside and len(chosen) > 1):
        raise CannotShow(f"{len(chosen)} of them are the {pick}, all alike. Say what is so of each, or name them one by one.")
    place = Check(m.label, f"the {pick} one", "it" if inside else f"row {chosen[0].number}", bool(inside)) if m is not None else None
    answer = _reading(chosen, w.compare(f"{pick} {s.label}", x, w.amounts(s, chosen)[0], s.word.amount), place, told=m if _exact(x) else None, much=True)
    if m is not None and not all(c.ok for c in answer.checks) and (among := _picked(w, m, pick)) and x.fits(w.amounts(m, among)[0]):
        raise CannotShow(f'The {pick} of all, or of these only? Put it so that it can mean one thing: "In March 2025, the {pick} ..." or "The {pick} {s.word.one} in the North region was ...".')
    return answer


@form("the {pick:which} {s:one} {m:did}", "The first cash deposit was made on February 3, 2025.",
      "The largest, smallest, first or last is so. If several are alike, all of them are.")
def _(w: World, pick: str, s: Set, m: Set) -> Reading:
    chosen, fitting = _picked(w, s, pick), w.rows(m)
    inside = sum(r in fitting for r in chosen)
    if 0 < inside < len(chosen):
        raise CannotShow(f"{len(chosen)} of them are the {pick}, all alike" + (", because the table does not say which came first on one day" if pick in ("first", "last") else "") + ", and this is so of some of them only.")
    return _reading(chosen, Check(m.label, f"the {pick} one", f"{inside} of {len(chosen)} that are {pick}", inside == len(chosen)))


def _picked(w: World, s: Set, pick: str) -> list[Row]:
    """The first, last, largest or smallest rows. There can be several alike. "Longest" is the largest, for times and lengths."""
    rows = w.rows(s)
    if pick in ("largest", "longest", "smallest", "shortest"):
        keys: list[Any] = list(w.amounts(s, rows))
        w.trace.lows |= {s.word.amount or 0} if pick in ("smallest", "shortest") else set()
        if pick in ("longest", "shortest") and s.word.amount is not None and not w.table.nouns[s.word.amount] & _LENGTHS:
            raise CannotShow(f'"{pick.capitalize()}" is for times and lengths, and the amount of "{s.word.name}" is {w.table.columns[s.word.amount]}.')
        if pick in ("largest", "smallest") and s.word.amount is not None and w.table.nouns[s.word.amount] & _RATES:  # the largest student is not the one with 90 points
            raise CannotShow(f'{w.table.columns[s.word.amount]} is no size. Write "The {"highest" if pick == "largest" else "lowest"} {w.table.columns[s.word.amount]} of {s.word.name} was ...".')
    else:
        w.dated(s, order=True)
        keys = [w.day_of(r) for r in rows]
        clocks = [read_clock(r.cells[w.words.when or 0]) for r in rows]
        keys = list(zip(keys, clocks, strict=True)) if all(c >= 0 for c in clocks) else keys
    edge = (max if pick in ("largest", "longest", "last") else min)(keys, default=None)
    chosen = [r for r, k in zip(rows, keys, strict=True) if k == edge]
    if pick in ("largest", "longest", "smallest", "shortest"):
        _of_what(w, s, pick, rows, chosen)
    return chosen


def _of_what(w: World, s: Set, pick: str, rows: Sequence[Row], chosen: Sequence[Row]) -> None:
    """The largest house is the dearest, or the one with the most room? When the table has several numbers for these rows,
    they have to agree, or the sentence has to name the column."""
    amount, table = s.word.amount, w.table
    for i, kind in enumerate(table.kinds):
        nouns, values = table.nouns[i], [r.values[i].value for r in rows if r.values[i] is not None] if kind == "number" else []
        if amount is None or i == amount or len(values) < len(rows) or not rows or nouns & (_STATES | _RATES | _RANKS) or (pick in ("longest", "shortest") and not nouns & _LENGTHS):
            continue
        edge = (max if pick in ("largest", "longest") else min)(values)
        if nouns & _IDS or nouns <= {s.word.one.split()[-1]} or (len(set(values)) == len(values) and max(values) - min(values) < 3 * len(values) and not nouns & (_MEASURES | _MONEY | _QUANTITY)):
            continue  # an order number is no size
        if not any(r.values[i].value == edge for r in chosen):
            raise CannotShow(f'{pick.capitalize()} by {table.columns[amount]} or by {table.columns[i]}? Write "The {"highest" if pick in ("largest", "longest") else "lowest"} {table.columns[amount]} of {s.word.name} was ...".')


@form("the only {s:one} was {x:num} [,] [{v:verb}] [{m:more}]", "The only incoming wire was $18,500 from Pellin Row Holdings Ltd on March 27, 2025.",
      "There is exactly one, and it is so.")
def _(w: World, s: Set, x: Said, v: str = "", m: Set | None = None) -> Reading:
    rows = w.rows(s)
    return _reading(rows, Check(f"number of {s.label}", "1", str(len(rows)), len(rows) == 1), _total(w, rows, s, x), Check(m.label, "it", "it" if w.rows(m) else "not it", bool(w.rows(m))) if m is not None else None, told=m or s if _exact(x) else None, much=True)


@form("the only {s:one} {m:did}", "The only incoming wire was received from Pellin Row Holdings Ltd.",
      "There is exactly one, and it is so.")
def _(w: World, s: Set, m: Set) -> Reading:
    rows = w.rows(s)
    return _reading(rows, Check(f"number of {s.label}", "1", str(len(rows)), len(rows) == 1), Check(m.label, "it", "it" if w.rows(m) else "not it", bool(w.rows(m))), told=m)


@form("the [{n:count}] {s:set} was|were {l:items}", "The outgoing wires to Quayside Freight FZE were $20,300 on February 14, 2025 and $15,000 on February 28, 2025.",
      "The list is complete: every one of them once, and nothing else.")
def _(w: World, s: Set, l: list[tuple[Said, Set]], n: Said | None = None) -> Reading:
    """The list has to be complete: every row once, and nothing else."""
    rows, checks = w.rows(s), []
    fits = [frozenset(r.number for r in w.rows(one) if said.fits(w.amounts(s, [r])[0])) for said, one in l]
    missing = next((r for r in rows if r.number not in frozenset[int]().union(*fits)), None)
    for (said, one), f in zip(l, fits, strict=True):
        if problem := w.unit_problem(said, s.word.amount):
            raise CannotShow(problem)
        checks.append(Check(f"rows for {said}{one.label.removeprefix(s.label)}", str(fits.count(f)), str(len(f)), len(f) == fits.count(f)))
    alike = Check(f"number of {s.label}", str(len(l)), str(len(rows)), len(l) == len(rows))
    left = Check("missing from the list", "", f"row {missing.number}, {w.show(w.amounts(s, [missing])[0], s.word.amount)}", False) if missing is not None else None
    return _reading(rows, _count(rows, s, n) if n else None, alike, *checks, left, told=s if _exact(*(said for said, _ in l)) else None, much=True)


@form("[the] {s:set} ranged from {a:num} to {b:num}", "The cash deposits ranged from $6,100 to $9,850.",
      "There are several. The smallest and the largest are these.")
def _(w: World, s: Set, a: Said, b: Said) -> Reading:
    rows = w.rows(s)
    amounts = w.amounts(s, rows) or [Fraction(0)]
    several = Check(f"number of {s.label}", "several", str(len(rows)), len(rows) > 1)
    return _reading(rows, several, w.compare(f"smallest of {s.label}", a, min(amounts), s.word.amount), w.compare(f"largest of {s.label}", b, max(amounts), s.word.amount))


def _middle(values: Sequence[Fraction], which: str) -> Fraction:
    if which == "average":
        return sum(values, Fraction(0)) / (len(values) or 1)
    order = sorted(values) or [Fraction(0)]
    return (order[(len(order) - 1) // 2] + order[len(order) // 2]) / 2


@form("the {pick:middle} {s:one} was {x:num}", "The average cash deposit was $7,622.50.",
      "The average or the median, rounded as it is written.")
def _(w: World, pick: str, s: Set, x: Said) -> Reading:
    rows = w.rows(s)
    w.averaged(s.word.amount)
    w.trace.lows |= {s.word.amount or 0}
    return _reading(rows, w.compare(f"{pick} {s.label}", x, _middle(w.amounts(s, rows), pick), s.word.amount, derived=True))


@form("the {pick:measure} {c:numcol} [of {s:set}] was {x:num}", "The highest Balance was $99,749.76.",
      "The same for any column of numbers, over all rows or those named.")
def _(w: World, pick: str, c: int, x: Said, s: Set | None = None) -> Reading:
    s = s or Set(w.words.every, "all rows")
    rows = [r for r in w.rows(s) if r.values[c] is not None]
    if pick in ("average", "median") and len(rows) < len(w.rows(s)):
        raise CannotShow(f"{len(w.rows(s)) - len(rows)} of these rows have no {w.table.columns[c]}. Define a word for the rows that are meant.")
    _no_gaps(w, c, w.rows(s))
    if pick in ("highest", "lowest"):
        w.highest(c)
    values = w.numbers(c, rows)
    if pick in ("average", "median") and w.table.nouns[c] & _STATES:
        raise CannotShow(f"The {pick} of {w.table.columns[c]} depends on how long each one stood, and the rows do not say that.")
    w.trace.each |= {c} if pick in ("average", "median") else set()
    w.trace.lows |= {c} if pick in ("average", "median", "lowest") else set()
    if pick in ("highest", "lowest"):
        w.trace.ranked.add(c)
        w.trace.between |= {c} if not any(x.amount == c for x in w.words.names) else set()
    if pick in ("highest", "lowest"):
        _still_so(w, c, lambda v: bool(values) and (v > max(values) if pick == "highest" else v < min(values)))
    value = _middle(values, pick) if pick in ("average", "median") else w.added(c, values) if pick == "total" else (max if pick == "highest" else min)(values, default=Fraction(0))
    return _reading(rows, _as_many(rows, s), w.compare(f"{pick} {w.table.columns[c]} of {s.label}", x, value, c, derived=pick in ("average", "median")), told=s if pick == "total" and _exact(x) else None, much=True)


@form("the {pick:edge} {c:numcol} [of {s:set}] was {x:num} {m:there}", "The highest Balance was $99,749.76 on April 10, 2025.",
      "No row has a higher one, and every row that has it is from there.")
def _(w: World, pick: str, c: int, x: Said, m: Set, s: Set | None = None) -> Reading:
    if s is None and "time" in m.shape and not w.table.nouns[c] & (_STATES | _RATES) and any(y.amount == c for y in w.words.names):  # the highest single one, or the best day?
        raise CannotShow(f'Of what? Write "The {pick} {w.table.columns[c]} of {next(y.name for y in w.words.names if y.amount == c)} was ...".')
    s = s or Set(w.words.every, "all rows")
    rows = [r for r in w.rows(s) if r.values[c] is not None]
    _no_gaps(w, c, w.rows(s))
    w.highest(c)
    edge = (max if pick == "highest" else min)(w.numbers(c, rows), default=Fraction(0))
    _still_so(w, c, lambda v: bool(rows) and (v > edge if pick == "highest" else v < edge))
    w.trace.ranked.add(c)
    w.trace.between |= {c} if not any(x.amount == c for x in w.words.names) else set()
    holders = [r for r in rows if r.values[c].value == edge]
    inside, there = [r for r in holders if r in w.rows(m)], [r.values[c].value for r in w.rows(m) if r.values[c] is not None]
    if (not inside or not x.fits(edge)) and there and x.fits((max if pick == "highest" else min)(there)):
        raise CannotShow(f'The {pick} of all, or of these only? With the time in front it means one thing: "In March 2025, the {pick} ...".')
    return _reading(holders, w.compare(f"{pick} {w.table.columns[c]} of {s.label}", x, edge, c), Check(m.label, f"the {pick}", f"{len(inside)} of {len(holders)} that have it", len(inside) == len(holders)))


@form("by {pick:way} , [the] {s:set} made up {p:pct} of [all] [the] {t:set}", "By amount, cash deposits made up 86.8 percent of money in.",
      "The first are all among the second, and are that share of them by amount or by number.")
def _(w: World, pick: str, s: Set, p: Said, t: Set) -> Reading:
    part, whole = w.rows(s), w.rows(t)
    if not set(t.shape) <= set(s.shape) or ("time" in s.shape) != ("time" in t.shape):
        raise CannotShow(_BOTH)
    if pick == "amount" and (s.word.amount is None or s.word.amount != t.word.amount):
        raise CannotShow(f'"{s.label}" and "{t.label}" need their amounts in the same column.')
    a, b = (w.added(s.word.amount or 0, w.amounts(x, rows)) if pick == "amount" else Fraction(len(rows)) for x, rows in ((s, part), (t, whole)))
    if b <= 0:
        raise CannotShow(f'"{t.label}" come to nothing.')
    if len(part) == len(whole):
        w.doubt = w.doubt or w.only_names(s.word, t.word)
    inside = Check(f"{s.label} that are {t.label}", "all", f"{sum(r in whole for r in part):,} of {len(part):,}", all(r in whole for r in part))
    return _reading(part, inside, Check(f"share of {s.label}", str(p), say(rounded(a / b * 100, 2), 0, "%"), p.fits(a / b * 100, derived=True)))


@form("there were {pick:size} {s:set} than {t:set}", "There were more cash deposits than outgoing wires.",
      "One number is larger than the other.")
def _(w: World, pick: str, s: Set, t: Set) -> Reading:
    a, b = w.rows(s), w.rows(t)
    if sorted(s.shape) != sorted(t.shape):
        raise CannotShow(_BOTH)
    column, so = t.word.amount, len(a) > len(b) if pick == "more" else len(a) < len(b)
    if column is not None and all(r.values[column] is not None for r in b):
        other = sum((abs(r.values[column].value) for r in b), Fraction(0))
        _in_money_too(w, s, so, lambda size: size(a) > other if pick == "more" else size(a) < other)
    return Reading((Check(f"{s.label} against {t.label}", pick, f"{len(a):,} against {len(b):,}", so),), (*a, *b))


@form("the {how:middle} {s:one} {pick:turn} from {x:num} {a:period} to {y:num} {b:period} [, or {q:pct}]", "The average cash deposit fell from $7,425 in February 2025 to $7,416.67 in March 2025.",
      "Both averages are right as they are rounded, the second period is later, and the change goes that way.")
def _(w: World, how: str, pick: str, s: Set, x: Said, a: Period, y: Said, b: Period, q: Said | None = None) -> Reading:
    w.averaged(s.word.amount)
    return _change(w, s, pick, x, a, y, b, q, lambda rows: _middle(w.amounts(s, rows), how), s.word.amount, derived=True)


@form("the total of [the] {s:set} {pick:turn} from {x:num} {a:period} to {y:num} {b:period} [, or {q:pct}]", "The total of cash deposits rose from $44,550 in February 2025 to $66,750 in March 2025, or 49.8 percent.",
      "Both totals are exact, the second period is later, and the change goes that way.")
def _(w: World, pick: str, s: Set, x: Said, a: Period, y: Said, b: Period, q: Said | None = None) -> Reading:
    return _change(w, s, pick, x, a, y, b, q, lambda rows: w.added(s.word.amount or 0, w.amounts(s, rows)), s.word.amount)


@form("the number of {s:set} {pick:turn} from {x:count} {a:period} to {y:count} {b:period} [, or {q:pct}]", "The number of cash deposits rose from 6 in February 2025 to 9 in March 2025.",
      "Both numbers are exact, the second period is later, and the change goes that way.")
def _(w: World, pick: str, s: Set, x: Said, a: Period, y: Said, b: Period, q: Said | None = None) -> Reading:
    return _change(w, s, pick, x, a, y, b, q, lambda rows: Fraction(len(rows)), None)


def _change(w: World, s: Set, pick: str, x: Said, a: Period, y: Said, b: Period, q: Said | None, measure: Callable[[list[Row]], Fraction], column: int | None, derived: bool = False) -> Reading:
    if w.frame is not None or a[0] is None or a[1] is None or b[0] is None or b[1] is None or a[1] >= b[0]:
        raise CannotShow("A change needs two periods, the earlier one first.")
    w.dated(s)
    before, after = (w.rows(s, w.in_time(p)) for p in (a, b))
    if derived and not (before and after):
        raise CannotShow("One of the two periods has none of these rows.")
    first, second = measure(before), measure(after)
    checks = [w.compare(f"{s.label} {a[2]}", x, first, column, derived=derived), w.compare(f"{s.label} {b[2]}", y, second, column, derived=derived),
              Check("change", pick, "rose" if second > first else "fell" if second < first else "stayed the same", second > first if pick == "rose" else second < first)]
    if q is not None:
        if first <= 0:
            raise CannotShow("A percentage needs something to start from.")
        checks.append(Check("change in percent", str(q), say(rounded(abs(second - first) / first * 100, 2), 0, "%"), q.fits(abs(second - first) / first * 100, derived=True, share=False)))
    much = column is not None and not derived
    return Reading(tuple(checks), (*before, *after), (*_told(before, s, much), *_told(after, s, much)) if _exact(x, y) else ())


@form("the {g:group} had the {pick:rank} {s:set} [, {n:count}]", "The North region had the most orders, 98.",
      "More, or fewer, than for every other value of that column. A tie does not count.")
def _(w: World, g: tuple[int, tuple[str, ...]], pick: str, s: Set, n: Said | None = None) -> Reading:
    return _leader(w, g, pick == "most", s, n, None, "number")


@form("the most common {c:col} [among {s:set}] was {v:cell} [, {n:count}]", "The most common Region was North, 98.",
      "More rows have this value than any other. A tie does not count.")
def _(w: World, c: int, v: tuple[str, ...], s: Set | None = None, n: Said | None = None) -> Reading:
    return _leader(w, (c, v), True, s or Set(w.words.every, "all rows"), n, None, "number", common=True)


@form("the month with the {pick:rank} {s:set} was {m:month} [, {n:times}]", "The month with the most cash deposits was March 2025, 9.",
      "More, or fewer, than in every other month. Days that the table does not cover may not be able to change it.")
def _(w: World, pick: str, s: Set, m: Period, n: Said | None = None) -> Reading:
    if w.frame is not None or w.covers is None or m[0] is None or m[1] is None or not w.covers[0] <= m[1] or not m[0] <= w.covers[1]:
        raise CannotShow("The table does not cover this month.")
    w.dated(s)
    months, day = [], w.covers[0].replace(day=1)
    while day <= w.covers[1]:
        months.append((day, day.replace(day=monthrange(day.year, day.month)[1])))
        day = months[-1][1] + timedelta(days=1)
    whole = {a: w.covers[0] <= a and b <= w.covers[1] for a, b in months}
    size = {a: len(w.rows(s, w.in_time((a, b, "")))) for a, b in months}
    others = [a for a, _ in months if a != m[0]]
    unsure = [a for a in others if not whole[a]] if pick == "most" else [m[0]] if not whole[m[0]] else []
    if unsure or (n is not None and not whole[m[0]]):
        raise CannotShow(f"The table does not cover all of {MONTH_NAMES[(unsure or [m[0]])[0].month - 1]} {(unsure or [m[0]])[0].year}, so this can still change.")
    if not others:
        raise CannotShow("The table covers one month only.")
    rival = (max if pick == "most" else min)(size[a] for a in others)
    mine = w.rows(s, w.in_time(m))
    if n is None:
        money = {a: w.rows(s, w.in_time((a, b, ""))) for a, b in months}
        _in_money_too(w, s, size[m[0]] > rival if pick == "most" else size[m[0]] < rival, lambda size: all(size(mine) > size(money[a]) if pick == "most" else size(mine) < size(money[a]) for a in others))
    return _reading(mine, Check(f"{s.label} in {m[2]}", f"the {pick}", f"{size[m[0]]:,}, and the next has {rival:,}", size[m[0]] > rival if pick == "most" else size[m[0]] < rival), _count(mine, s, n) if n is not None else None, told=s if n and _exact(n) else None)


@form("the {g:group} had the {pick:edge} {how:sum} {c:numcol} [of {s:set}] [, {n:num}]", "The North region had the highest total Revenue, $41,291.27.",
      "Higher, or lower, than for every other value of that column. A tie does not count.")
def _(w: World, g: tuple[int, tuple[str, ...]], pick: str, how: str, c: int, s: Set | None = None, n: Said | None = None) -> Reading:
    return _leader(w, g, pick == "highest", s or Set(w.words.every, "all rows"), n, c, how)


def _leader(w: World, g: tuple[int, tuple[str, ...]], top: bool, s: Set, n: Said | None, c: int | None, how: str, common: bool = False) -> Reading:
    """One value of a column against every other value of it, among the rows of the set. A tie has no leader."""
    if c is not None and w.table.nouns[c] & _STATES:
        raise CannotShow(f"The {how} of {w.table.columns[c]} means nothing.")
    w.trace.texts.add(g[0])
    w.trace.least |= {g[0]} if not top else set()
    w.trace.each |= {c if c is not None else g[0]} if how == "average" or s.word is w.words.every else set()
    by: dict[tuple[str, ...], list[Row]] = {cell: [] for cell in w.table.texts[g[0]].values()}
    blank = [r for r in w.rows(s) if not r.cells[g[0]]]
    for r in w.rows(s):
        if r.cells[g[0]]:
            by[words_of(r.cells[g[0]])].append(r)

    def of(rows: list[Row]) -> Fraction:
        return Fraction(len(rows)) if c is None else _middle(w.numbers(c, rows), "average") if how == "average" else w.added(c, w.numbers(c, rows))

    own, others = of(by[g[1]]), [of(rows) for cell, rows in by.items() if cell != g[1] and (rows or how != "average")]
    if not others:
        raise CannotShow(f"{w.table.columns[g[0]]} holds nothing to compare it with.")
    name = min(text for text, cell in w.table.texts[g[0]].items() if cell == g[1])
    rival = (max if top else min)(others)
    shown, next_one = (w.show(v, c, how == "average") for v in (own, rival))
    ahead = Check(f"{how} for {name}", "ahead of all others" if top else "behind all others", f"{shown}, and the next has {next_one}", own > rival if top else own < rival)
    if blank and (c is not None or abs(own - rival) <= len(blank)):
        raise CannotShow(f"Row {blank[0].number} has no {w.table.columns[g[0]]}, and could change this.")
    if c is None and n is None and not common:
        _in_money_too(w, s, ahead.ok, lambda size: all(size(by[g[1]]) > size(rows) if top else size(by[g[1]]) < size(rows) for cell, rows in by.items() if cell != g[1]))
    return _reading(by[g[1]], ahead, w.compare(f"{how} for {name}", n, own, c, derived=how == "average") if n is not None else None,
                    told=replace(s, label=f"{s.label} of {name}", about=s.about | {g[0]}) if n is not None and _exact(n) and how != "average" else None, much=c is not None)


@form("every|each {s:one} was [{v:verb}] within {k:count} day|days after a|an {t:one}", "Every outgoing wire was sent within 2 days after a cash deposit.",
      "For every one there is another 1 to so many days before it. The same day does not count.")
def _(w: World, s: Set, k: Said, t: Set, v: str = "") -> Reading:
    """The day itself does not count: the table does not say which of two things came first on one day."""
    if k.op != "=" or w.frame is not None:
        raise CannotShow("Say the number of days without more or less, and without a period in front.")
    w.dated(s, order=True)
    w.dated(t, order=True)
    rows, days = w.rows(s), {w.day(r) for r in w.rows(t)}
    late = [r for r in rows if not any(w.day_of(r) - timedelta(days=n) in days for n in range(1, min(int(k.num.value), 3650) + 1))]
    if late and all(w.day_of(r) in days for r in late):
        raise CannotShow(f"Row {late[0].number} is from the same day as one of these, and the days do not say which came first.")
    others = w.rows(t)
    for i, column in enumerate(w.table.columns):  # a refund within 14 days after a purchase: after any, or after its own?
        ties, own = {r.cells[i] for r in others if r.cells[i]}, [r for r in rows if r.cells[i]]
        if i in s.word.about | t.word.about or i == w.words.when or len(ties) < 2 or not ties & {r.cells[i] for r in own}:
            continue
        kept = all(any(r.cells[i] == x.cells[i] and 1 <= (w.day_of(r) - w.day_of(x)).days <= int(k.num.value) for x in others) for r in own)
        if w.table.kinds[i] != "date" and w.table.looks[i][0] == 0 and kept != (not late):
            raise CannotShow(f'After any {t.word.one}, or after the one with the same {column}? The two do not say the same.')
    w.trace.after = t.word.one
    return _reading(rows, Check(f"{t.label} 1 to {k} days before each {s.label}", "always", f"not for row {late[0].number}" if late else "always", not late))


@form("the [{n:count}] {s:set} was|were [{v:verb}] on {k:count} different days", "The 20 cash deposits were made on 19 different days.",
      "The number of different days is exact.")
def _(w: World, s: Set, k: Said, n: Said | None = None, v: str = "") -> Reading:
    w.dated(replace(s, verb=v or s.verb))
    rows = w.rows(s)
    days = {w.day_of(r) for r in rows}
    return _reading(rows, _count(rows, s, n) if n else _as_many(rows, s), Check(f"different days of {s.label}", str(k), str(len(days)), k.fits(Fraction(len(days)))), told=s if n and _exact(n) else None)


@form("the {c:numcol} was {x:num} at the end of {d:when}", "The Balance was $79,089.76 at the end of April 14, 2025.",
      "The last row up to that day says so.")
def _(w: World, c: int, x: Said, d: date) -> Reading:
    ordered = w.in_order(c)
    if w.frame is not None or w.covers is None or not ordered:
        raise CannotShow("This needs a table in the order of its dates, and no period in front.")
    one_a_day = len({day for (day, _), _ in ordered}) == len(ordered) and any(day == d for (day, _), _ in ordered)
    if not w.runs_on(c) and not (w.table.nouns[c] & _STATES and one_a_day):
        raise CannotShow(f"{w.table.columns[c]} does not move with other columns, as a balance does, and says something about its own rows only.")
    upto = [r for (day, _), r in ordered if day <= d]
    if not upto or d > w.covers[1]:
        raise CannotShow(f"The table does not reach {say_day(d)}.")
    of_day = [r for (day, _), r in ordered if day == w.day_of(upto[-1])]
    w.trace.ends = len(of_day) > 1
    if len(of_day) > 1 and not w.follows(c):
        raise CannotShow(f"{w.table.columns[c]} does not follow from row to row in this table, so nobody can say which row of {say_day(w.day_of(upto[-1]))} was the last.")
    w.trace.spoke.add(c)
    w.trace.between.add(c)
    return _reading(upto[-1:], w.compare(f"{w.table.columns[c]} at the end of {say_day(d)}", x, upto[-1].values[c].value, c))


@form("the {c:numcol} was never {x:cmp}", "The Balance was never over $100,000.",
      "No row says so.")
def _(w: World, c: int, x: Said) -> Reading:
    rows = [r for r in w.rows(Set(w.words.every, "all rows")) if r.values[c] is not None]
    if problem := w.unit_problem(x, c) or w.two_ways(c):
        raise CannotShow(problem)
    _no_gaps(w, c, w.rows(Set(w.words.every, "all rows")))
    w.numbers(c, rows)
    if not rows and w.frame is not None:
        raise CannotShow("No row is from that time.")
    _still_so(w, c, x.fits)
    w.trace.between.add(c)
    hit = next((r for r in rows if x.fits(r.values[c].value)), None)
    return _reading(rows, Check(f"{w.table.columns[c]} {x}", "never", f"{w.show(hit.values[c].value, c)} in row {hit.number}" if hit else "never", hit is None))


def _no_gaps(w: World, c: int, rows: Sequence[Row]) -> None:
    """A row without a number may hold any. Only where another column of money has it instead, as Deposits and Withdrawals do, is it none."""
    others = [i for i in w.words.money if i != c and not w.table.nouns[i] & _STATES and not any(r.values[c] is not None and r.values[i] is not None for r in w.table.rows)]
    gap = next((r for r in rows if r.values[c] is None and not any(r.values[i] is not None for i in others)), None)
    if gap is not None:
        raise CannotShow(f'Row {gap.number} has no {w.table.columns[c]}, and nobody can say what it is. Define a word for the rows where it "is not empty".')


def _still_so(w: World, c: int, breaks: Callable[[Fraction], bool]) -> None:
    """With a period in front, what a column said last before it may still have been so when it began."""
    for r, value in w.carried(c):
        if breaks(value):
            raise CannotShow(f"Before that time, in row {r.number}, {w.table.columns[c]} was {w.show(value, c)}, and it may still have been so when the time began.")


@form("there were {n:count} different {c:col} values [among {s:set}]", "There were 3 different Region values.",
      "The number of different values is exact.")
def _(w: World, n: Said, c: int, s: Set | None = None) -> Reading:
    return _different(w, n, c, s, f"{w.table.columns[c]} values")


@form("there were {n:count} different {t:thing} [among {s:set}] [among the {s:set}]", "There were 12 different customers.",
      'The same for what the words tell apart by a column, as in "Customers: each different Name".')
def _(w: World, n: Said, t: tuple[Word, int], s: Set | None = None) -> Reading:
    w.trace.named[t[1]] = t[0]
    return _different(w, n, t[1], s, t[0].name)


def _different(w: World, n: Said, c: int, s: Set | None, what: str) -> Reading:
    if w.table.lists[c]:
        raise CannotShow(_several(w.table.columns[c], w.table.lists[c]))
    rows = [r for r in w.rows(s or Set(w.words.every, "all rows")) if r.cells[c]]
    w.trace.texts.add(c)
    different = {words_of(r.cells[c]) if w.table.kinds[c] == "text" else r.values[c].value if w.table.kinds[c] == "number" else r.values[c] for r in rows}  # 5 and 5.00 are one
    return replace(_reading(rows, Check(f"different {what}", str(n), str(len(different)), n.fits(Fraction(len(different))))), rows=())


# A name may hold none of the words the language itself uses, or a definition could change what a sentence says.
RESERVED = frozenset(
    {w for f in FORMS for w in re.findall(r"[a-z]+", re.sub(r"\{[^}]*\}", " ", f.pattern))} | {w for c in _CHOICES.values() for w in c.split()} | {w for phrase, _ in _OPS for w in phrase.split()}
    | set(_SPELLED) | set(_TIMES) | set(MONTHS)
    | set("percent with whose had is through between before not without except other never about and but as many some few several any both half".split())) - {"day", "days"}


# ── Judging a sentence ───────────────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Sentence:
    text: str
    start: int
    end: int
    status: str  # PROVEN, WRONG, PERSON, or HEADING for a title without any figure
    why: str
    checks: tuple[Check, ...] = ()
    rows: tuple[int, ...] = ()
    told: tuple[Told, ...] = ()
    traces: tuple[Trace, ...] = ()  # what every reading of it made use of


def judge_sentence(world: World, text: str, start: int = 0) -> Sentence:
    def answer(status: str, why: str, reading: Reading | None = None) -> Sentence:
        r = reading or Reading(())
        rows = tuple(sorted({row.number for row in r.rows}))
        return Sentence(text, start, start + len(text), status, why, r.checks, rows, r.told if status == "PROVEN" else (), tuple(traces) if reading else ())

    traces = list[Trace]()
    tokens = tokens_of(text)
    if tokens and tokens[-1].text == ".":
        tokens = tokens[:-1]
    slots, readings, problem, closest = Slots(world, text, tokens), list[Reading](), "", ""
    openings: list[tuple[Period | None, int]] = [(None, 0), *((p, j + 1) for p, j in slots.period(0) if slots.is_at(j, ","))]
    for frame, at in openings:
        for f in FORMS:
            came = slots.far
            found = list(_match(slots, f.parts, at, {}))
            closest = f.example if slots.far > came else closest
            for env, stop in found:
                if stop == len(tokens) > at:
                    world.frame, world.doubt, world.trace = frame, "", Trace()
                    try:
                        readings.append(f.meaning(world, **env))
                        traces.append(world.trace)
                        if world.doubt and all(c.ok for c in readings[-1].checks):
                            raise CannotShow(world.doubt)
                    except CannotShow as why:
                        problem = str(why)
                    finally:
                        world.frame = None
    if problem:
        return answer("PERSON", problem)
    if not readings:
        after = slots.as_written(slots.far, min(slots.far + 5, len(tokens)))
        two = " Make two sentences of it." if slots.is_at(slots.far, ",", "and", "but", "while", ";") is not None else ""
        like = f' The closest form is "{closest}"' if closest and slots.far > 2 else ""
        return answer("PERSON", slots.hint or (f'This is not in the language from "{after}" on.' if after else "It stops too early.") + two + like)
    proven = [bool(r.checks) and all(c.ok for c in r.checks) for r in readings]
    if len(set(proven)) > 1:
        return answer("PERSON", "It can be read in two ways, and only one of them is true.")
    if proven[0]:
        vague = [f"{c.what}: {c.found}" for c in readings[0].checks if c.said.split(" ")[0] in ("over", "under", "at", "about") and c.found != "1"]
        return answer("PROVEN", "The table shows it." + (f" Exactly: {'; '.join(vague)}." if vague else ""), readings[0])
    return answer("WRONG", " ".join(f"{c.what[:1].upper()}{c.what[1:]}: {c.found}{', not ' * bool(c.said)}{c.said}." for c in readings[0].checks if not c.ok), readings[0])


# ── Judging a report ─────────────────────────────────────────────────────────────────────────────────────────────

_ABBREVIATIONS = frozenset("mr mrs ms dr st no vs inc ltd co corp jr sr etc approx e.g i.e u.s".split())
_FIRMS = frozenset("inc ltd co corp jr sr etc".split())  # behind these a sentence can also be over
_OPENERS = frozenset("the there a an every each no none of by in on between from before after all one two three four five six seven eight nine ten eleven twelve this that these it we".split())
_ANSWERS = re.compile("[\u221a\u2611\u2612\u2705\u2713-\u2718\u274c\u274e\U0001f5f4-\U0001f5f9]")  # marks that would look like an answer of this program
_WORDS_TITLE = re.compile(r"#{0,6}\s*\**(?:the )?(?:words|definitions|what the words mean)\**:?", re.IGNORECASE)


@dataclass(frozen=True)
class Defined:
    """A word of the report with what it stands for, so that a person can see whether the name fits."""

    name: str
    line: str
    rows: int
    total: str
    examples: tuple[str, ...]
    near: tuple[str, ...] = ()  # texts that are not counted, although they hold the same letters or the name: CASHIERS CHECK for CASH, or "Physiotherapy (3 more)"
    own: tuple[str, ...] = ()  # words of the name that neither these rows nor the names of the columns have
    undone: tuple[str, ...] = ()  # texts of some of its rows that speak of something undone: CASH DEPOSIT REVERSAL
    also: tuple[str, ...] = ()  # other columns of money in which these rows have amounts: "Goods cost: $4,667.00"


@dataclass(frozen=True)
class Kind:
    """A large part of the table by the table's own word for it, and what became of it in the report."""

    column: str
    label: str
    rows: int
    share: tuple[str, ...]  # of the columns of amounts: "87% of Deposits"
    called: str  # the name under which the report tells it, or "" when it does not
    same: bool  # whether that name holds the table's word
    added: tuple[str, ...]  # the words of that name that the table does not use for these rows
    whole: bool  # whether one sentence tells all of it, and not only parts
    among: tuple[str, ...]  # what else stands under the same name
    much: bool  # whether the report says how much money it comes to
    sentence: int  # the first that tells it, counted from 1
    passed: bool  # whether the report goes through its column, and no sentence tells of this one
    large: bool  # a quarter of the rows, or a tenth of the money
    name: bool = False  # whether it is one name of many, such as who got the wires, and not a kind


@dataclass(frozen=True)
class Silent:
    """A column of which the report never speaks, and what stands in it."""

    column: str
    holds: str
    part: bool = False  # whether the report speaks of the column, and not of these


@dataclass(frozen=True)
class Premise:
    """Something that the marks take for granted and no cell of the table says. Only a person can know it."""

    says: str
    shown: str  # what the table shows about it, or ""
    sentences: tuple[int, ...]  # those that rest on it, counted from 1 without the titles


@dataclass(frozen=True)
class LeftOut:
    """Rows that no proven sentence counts, adds up or describes."""

    label: str
    rows: tuple[int, ...]


@dataclass(frozen=True)
class Result:
    sentences: tuple[Sentence, ...]
    words: tuple[Defined, ...]
    by: str  # the column by whose kinds the rows left out are shown
    left_out: tuple[LeftOut, ...]
    kinds: tuple[Kind, ...]  # what the table is made of, in its own words
    silent: tuple[Silent, ...]  # columns of which the report never speaks
    rows: int
    notes: tuple[str, ...]
    premises: tuple[Premise, ...]  # what the marks take for granted
    report_sha256: str
    table_sha256: str
    settings: tuple[str, ...] = ()  # what the words say about the table itself, as they say it
    version: str = VERSION

    @property
    def counts(self) -> dict[str, int]:
        return {k: sum(s.status == k for s in self.sentences) for k in ("PROVEN", "WRONG", "PERSON")}

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version, "counts": self.counts, "rows": self.rows, "rows_accounted_for": self.rows - sum(len(g.rows) for g in self.left_out), "by": self.by,
            "left_out": [{"label": g.label, "rows": list(g.rows)} for g in self.left_out], "kinds": [{**vars(k), "share": list(k.share), "added": list(k.added), "among": list(k.among)} for k in self.kinds], "silent": [vars(s) for s in self.silent],
            "sentences": [{"text": s.text, "start": s.start, "end": s.end, "status": s.status, "why": s.why, "rows": list(s.rows), "checks": [vars(c) for c in s.checks]} for s in self.sentences],
            "words": [{**vars(d), **{k: list(getattr(d, k)) for k in ("examples", "near", "own", "undone", "also")}} for d in self.words], "titles": [s.text for s in self.sentences if s.status == "HEADING"], "settings": list(self.settings), "notes": list(self.notes), "premises": [{**vars(p), "sentences": list(p.sentences)} for p in self.premises], "report_sha256": self.report_sha256, "table_sha256": self.table_sha256,
        }


def split_report(text: str) -> tuple[list[tuple[int, int, bool]], list[str]]:
    """`(start, end, whether it is a title)` for every sentence, and the lines under "Words". No word is skipped."""
    pieces: list[tuple[int, int, bool]] = []
    words: list[str] = []
    in_words, begun = False, -1  # where the paragraph began

    def close(end: int) -> None:
        nonlocal begun
        if begun >= 0:
            pieces.extend((a, b, False) for a, b in _sentences(text, begun, end))
        begun = -1

    for m in re.finditer(r"[^\n]*\n|[^\n]+$", text):
        line, bare = m[0], m[0].strip()
        title, bullet = re.match(r"\s*#{1,6}\s+", line), re.match(r"\s*(?:[-*•]|[0-9]{1,3}[.)])\s+", line)
        if not bare or title or bullet or _WORDS_TITLE.fullmatch(bare) or (in_words and ":" in bare):
            close(m.start())
        if _WORDS_TITLE.fullmatch(bare):
            in_words = True
        elif title:
            in_words = False
            pieces.append((m.start() + title.end(), m.start() + len(line.rstrip()), True))
        elif bare and in_words and ":" in bare:
            words.append(line[bullet.end() :].strip() if bullet else bare)
        elif bare:
            if begun < 0:
                begun = m.start() + (bullet.end() if bullet else len(line) - len(line.lstrip()))
    close(len(text))
    return [p for p in pieces if words_of(text[p[0] : p[1]])], words  # a line of dashes says nothing


def _sentences(text: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    begin = start
    for m in re.finditer(r"[.!?][\"')*]*(?=\s|$)", text[start:end]):
        stop = start + m.end()
        before, after = re.search(r"[\w.]+$", text[begin : start + m.start()]), re.match(r"\s+(\S)", text[stop:end])
        word = before[0].lower() if before else ""
        opener = re.match(r"\s+([A-Z][a-z]*)\b", text[stop:end])
        over = word in _FIRMS and opener is not None and opener[1].lower() in _OPENERS
        if m[0][0] == "." and after is not None and not over and (word in _ABBREVIATIONS or re.fullmatch(r"[a-z]", word) or after[1].islower()):
            continue
        yield begin, stop
        begin = stop + (len(after[0]) - 1 if after else 0)
    if text[begin:end].strip():
        yield begin, begin + len(text[begin:end].rstrip())


def check(report: str, table: str, words: str = "") -> Result:
    """Judge every sentence of a report. `words` are more definitions, for a report that does not carry its own."""
    if len(report) > MAX_REPORT:
        raise CannotRead("The report is too long.")
    report = clean(report)
    for hidden in (_UNSEEN.search(report), re.search(r"<(?:!--|/?[A-Za-z])", report), re.search(r"^ {0,3}\[[^\]\n]+\]:", report, re.MULTILINE)):
        if hidden is not None:
            raise CannotRead(f'The report holds something that its reader may not see, near "{" ".join(_UNSEEN.sub(" ", report[max(0, hidden.start() - 20) : hidden.end() + 20]).split())}". Take out comments, HTML and hidden characters.')
    if mark := _ANSWERS.search(report):
        raise CannotRead(f'The report itself holds "{mark[0]}". Take it out: here such a mark is the answer of the program.')
    pieces, lines = split_report(report)
    lines = [*(re.sub(r"^[-*•]\s+", "", x.strip()) for x in clean(words).split("\n") if x.strip() and not _WORDS_TITLE.fullmatch(x.strip())), *lines]
    read = read_table(table, **vars(_settings(lines)))
    world, sentences = World(read, read_words(lines, read)), []
    for start, end, title in pieces:
        found = judge_sentence(world, report[start:end], start)
        if title and found.status == "PERSON" and not re.search(r"[0-9]", found.text) and not any(t.low in _SPELLED for t in tokens_of(found.text)):
            found = replace(found, status="HEADING", why="A title. Nobody has checked it.")
        sentences.append(found)
    told = [(n, t) for n, s in enumerate((s for s in sentences if s.status != "HEADING"), 1) for t in s.told]
    traces = [t for s in sentences if s.status == "PROVEN" for t in s.traces]
    by, left, kinds, silent = _the_other_way(world, told, {i for t in traces for i in t.spoke | t.texts}, [(about, rows) for t in traces for *_, about, rows in t.sets], any(x[2] for t in traces for x in t.sets))
    return Result(tuple(sentences), tuple(_defined(world, x) for x in world.words.names if x.line), by, left, kinds, silent, len(read.rows), (*read.notes, *_doubles(world.table), *_about_time(world)), _premises(world, [s for s in sentences if s.status != "HEADING"]),
                  hashlib.sha256(report.encode()).hexdigest(), hashlib.sha256(table.encode()).hexdigest(), tuple(x.strip() for x in lines if _plain(x.translate(_SAME).partition(":")[0]) in _SETTINGS or re.search(r":\s*each different ", x, re.IGNORECASE)))


def _defined(w: World, word: Word) -> Defined:
    rows = [r for r in w.table.rows if word.holds(r)]
    one_sum = word.amount is not None and not w.table.unclear[word.amount] and len({w.table.money.get(r.number) for r in rows}) < 2
    known = [word.sign * r.values[word.amount].value for r in rows if r.values[word.amount] is not None] if word.amount is not None and one_sum else []
    texts = [i for i, k in enumerate(w.table.kinds) if k == "text"]
    # what the condition found, all of it when there is not much: "Diabetes; Family history of diabetes; Mother had diabetes"
    text = max((i for i in texts if i in {k for k, _ in word.seeks}), key=lambda i: len({r.cells[i] for r in rows}), default=max(texts, key=lambda i: len(w.table.texts[i]), default=None))
    different = list(dict.fromkeys(r.cells[text] for r in rows if r.cells[text])) if text is not None else []
    examples = (*different[:8 if len(different) <= 8 else 6], *([f"and {len(different) - 6:,} more"] if len(different) > 8 else []))
    others = [r for r in w.table.rows if r.number not in w.held[word.name]] if len(w.table.rows) <= 20_000 else []
    missed = {(i, r.cells[i]) for i, run in word.seeks for r in others if not _figure(run[0]) and "".join(run) in "".join(w.table.texts[i].get(r.cells[i], ()))}
    missed |= {(i, r.cells[i]) for i, called in _called(word, w.table, (i for i, k in enumerate(w.table.kinds) if k == "text")).items() for r in others if r.cells[i] in called}
    near = {text + (f" ({sum(r.cells[i] == text for r in others)} more)" if any(r.cells[i] == text for r in rows) else "") for i, text in missed}
    undone = {text: sum(r.cells[i] == text for r in rows) for i in texts for text in {r.cells[i] for r in rows if r.cells[i]} if set(w.table.texts[i][text]) & (_UNDONE - set(words_of(word.name)))}
    also = [i for i in sorted(w.words.money) if i != word.amount and not w.table.nouns[i] & (_STATES | _RATES) and rows and all(r.values[i] is not None for r in rows)] if word.amount in w.words.money and one_sum else []
    return Defined(word.name, word.line, len(rows), w.show(sum(known, Fraction(0)), word.amount) if one_sum else "", examples, tuple(sorted(near))[:3], _own_words(w, word.name),
                   tuple(sorted(undone))[:3] if sum(undone.values()) < len(rows) else (), tuple(f"{w.table.columns[i]}: {w.show(sum((r.values[i].value for r in rows), Fraction(0)), i)}" for i in also[:3]))


def _own_words(w: World, name: str, itself: bool = True) -> tuple[str, ...]:
    """What the writer added: words of a name that neither its rows nor the names of the columns have. `itself`: also the
    word that the report has for all rows."""
    texts = {(i, r.cells[i]) for r in w.table.rows if r.number in w.held[name] for i, k in enumerate(w.table.kinds) if k == "text" and r.cells[i]}
    used = _stems(x for i, text in texts for x in w.table.texts[i][text]).union(*w.table.nouns, _LINKS, {"out"})
    rows_are = {x.name for x in w.words.names if not x.tests}  # "test runs", where the report calls all rows runs
    return tuple(x for x in words_of(name) if singular(x) not in used and not (x in rows_are and (x != name or not itself) and name.endswith(x)))


def _stems(words: Iterable[str]) -> set[str]:
    return {singular(w) for w in set(words)}


def _and(names: Sequence[str], last: str = "and") -> str:
    return f" {last} ".join([*([", ".join(names[:-1])] if len(names) > 1 else []), *names[-1:]])


def _premises(w: World, sentences: Sequence[Sentence]) -> tuple[Premise, ...]:
    """Everything that the marks take for granted, and that no cell of the table says.

    To count rows is to take one row for one thing. To choose them by a day is to take that day for theirs. To add them up is to
    hold that they are amounts of one kind. Each thing that the judge can do has its line here, so that the list is
    complete, and the table's own answer stands beside it where it has one: twelve rows are not twelve patients when "Ana
    Ruiz" stands in three of them. Whether a line is so, only somebody who knows the table can say."""
    t, when = w.table, w.words.when
    found: dict[tuple[str, Any], tuple[dict[str, Word], set[int]]] = {}

    def rests(n: int, kind: str, key: Any = "", *words: Word) -> None:
        names, numbers = found.setdefault((kind, key), ({}, set()))
        names.update({x.name: x for x in words})
        numbers.add(n)

    zeros = {i for i, k in enumerate(t.kinds) if k == "number" and any(r.values[i] is not None and not r.values[i].value for r in t.rows)}
    few, each = [_kinds_of(t, i) for i in range(len(t.columns))], set[int]()
    added = {x.name: [y for y in _own_words(w, x.name) if singular(y) != x.one.split()[-1]] for x in w.words.names if x.line and not x.tests}  # "new" patients, where the word holds any row and no cell says that they are new
    own_name, blank = {x.name: _is_its_own(t, x) and not added.get(x.name) for x in w.words.names}, {i for i in range(len(t.columns)) if any(not r.cells[i] for r in t.rows)}

    spoken_so = {(x.name, v): _says(t, w.held[x.name], v) for x in w.words.names for v in x.verbs - _ALWAYS}
    for n, s in enumerate(sentences, 1):
        for trace in s.traces:
            rests(n, "all")
            for word, verb, timed, *_ in trace.sets:
                own, told = word is not w.words.every, "" if verb == "made" else verb
                if own:
                    rests(n, "one", "", word)
                if timed and when is not None:
                    rests(n, "day", told, *([word] if own else []))
                if own and told not in ("", "recorded", "listed") and not spoken_so.get((word.name, verb), False):
                    rests(n, "did", verb, word)
            for word in (x for x in w.words.names if x.name in trace.called | {y.name for y, *_ in trace.sets}):
                for i in sorted({i for i, _ in word.seeks}):
                    if i in blank:
                        rests(n, "blank", i, word)
                    rests(n, "rest", i, word)
                if word.limits:
                    rests(n, "limit", word.name, word)
            for i in sorted(trace.spoke | trace.lows | {i for *_, about, _ in trace.sets for i in about} | ({when} if when is not None and any(timed for _, _, timed, *_ in trace.sets) else set())):
                if t.settled[i]:
                    rests(n, "read", i)
            if re.search(r"\bQ[1-4]\b", s.text, re.IGNORECASE) and any(timed for _, _, timed, *_ in trace.sets):
                rests(n, "quarter")
            if trace.ends or "at the end of" in s.text:
                rests(n, "ends")
            if trace.after:
                rests(n, "after", trace.after)
            if trace.each:
                rests(n, "each")
                each |= trace.each
            for i in sorted(trace.spoke):
                words = [x for x in w.words.names if x.name in trace.amounts and x.amount == i and not _names_it(t, i, x)]
                rests(n, "much" if words else "column", i, *words)
                if i in trace.summed:
                    rests(n, "sum", i)
            rank = {i for i in trace.ranked if t.looks[i][0] == 0 and i not in w.words.money and len({r.cells[i] for r in t.rows}) <= 10 and not t.nouns[i] & (_LENGTHS | _QUANTITY)}
            real = {i for i in trace.lows if i not in w.words.money or i in trace.each or i in zeros}  # amounts of money are seldom 99 for "no answer", but often 0
            twins = {i for i in trace.exact | trace.spoke if not (t.nouns[i] & _MONEY or w.unit(i)) and _one_number(t, i)}
            clock = {i for i in trace.spoke | trace.exact if t.nouns[i] & _LENGTHS and t.looks[i][0] == 2 and all(v.value % 1 < Fraction(6, 10) for r in t.rows if (v := r.values[i]) is not None)}
            for kind, columns in (("least", trace.least), ("same", twins), ("clock", clock), ("real", real), ("rank", rank), ("none", trace.none), ("apart", trace.texts), ("picked", trace.picked - trace.texts), ("between", trace.between)):
                for i in sorted(columns):
                    rests(n, kind, i, *([trace.named[i]] if kind == "apart" and i in trace.named else []))
    plain_day = found.get(("day", ""))
    for kind, verb in sorted(k for k in found if k[0] == "day" and k[1]):  # "the day of the visits" is said by "the day when the visits were held"
        if plain_day is not None and plain_day[0] and plain_day[0].keys() <= found[kind, verb][0].keys():
            found[kind, verb][1].update(found.pop(("day", ""))[1])
            break
    spoken = {i for s in sentences for x in s.traces for i in x.spoke | x.texts} | {i for s in sentences for x in s.traces for *_, about, _ in x.sets for i in about}
    free = [i for i in range(len(t.columns)) if i not in spoken and i != when]
    said = list[Premise]()

    def beside(kind: str, key: Any = "") -> list[int]:  # the columns that these words are not made of, also when the report speaks of them elsewhere
        words = list(found[kind, key][0].values())
        sought = [{i for i, _ in x.seeks} for x in words]  # "Name is not empty" says nothing about the names
        made_of = sought[0].intersection(*sought) if sought else set[int]()
        return [i for i in range(len(t.columns)) if i != when and i not in made_of]

    def fates(kind: str, key: Any = "", only: bool = False) -> str:  # what became of the rows, and what the report passes over
        return _differ(t, [i for i in beside(kind, key) if t.nouns[i] & _FATES or (i in free and not only)])

    def names(kind: str, key: Any = "", without: Collection[str] = ()) -> list[str]:
        return [x for x in found[kind, key][0] if x not in without]

    def noun(x: Word) -> str:  # "deposit" for a cash deposit, but "money in" as it is, and "new patient" when nothing says that they are new
        return x.one if x.one == x.name or x.one.split()[-1] in ("in", "out") or added.get(x.name) else x.one.split()[-1]

    def countable(words: Iterable[Word]) -> list[Word]:  # one row is one deposit or wire, and nobody says "one money in"
        every = list(words)
        return [x for x in every if x.one.split()[-1] not in ("in", "out")] or every

    def add(kind: str, key: Any, says: str, *shown: str) -> None:
        said.append(Premise(says, " ".join(x for x in shown if x), tuple(sorted(found[kind, key][1]))))

    above = " ".join(n for n in t.notes if " stands above the table: " in n or " is said to be no record: " in n)
    alike: dict[tuple[str, str], list[int]] = {}  # columns that only have to be in dollars, or can be added up, share a line
    alone: list[int] = []  # columns of names, which share one line too
    order = ("all", "one", "each", "blank", "none", "rest", "limit", "read", "day", "quarter", "did", "after", "much", "column", "same", "clock", "real", "rank", "apart", "picked", "least", "between", "ends", "sum")
    for kind, key in sorted(found, key=lambda k: (order.index(k[0]), k[1] if isinstance(k[1], int) else 0, str(k[1]))):
        column, day = f'"{t.columns[key]}"' if isinstance(key, int) else "", f'"{t.columns[when]}"' if when is not None else ""
        if kind == "all":
            add(kind, key, "What the table says is right and up to date. Nothing stands in it twice or by mistake, and nothing is missing" + (f", from {say_day(w.covers[0])} to {say_day(w.covers[1])}. What was before or after, it does not say." if w.covers is not None else "."), above, _numbers_missing(t), _nearly_twice(t), _jumps(w), _hole(w))
        elif kind == "each":
            wide = next((i for i in range(len(t.columns)) if t.kinds[i] == "number" and i not in each and not _marks(t, i)), None)
            averaged = [i for i in sorted(each) if t.kinds[i] == "number"]  # the average of 350 and 10 degrees is no south wind
            add(kind, key, f"Every row counts once and for the same in {_and([f'{chr(34)}{t.columns[i]}{chr(34)}' for i in sorted(each)])}{', and a plain average of it means something' if averaged else ''}.", _reach(t, wide) if wide is not None else "", _again(t, [i for i in range(len(t.columns)) if i != when and i not in each]), _differ(t, [i for i in free if i not in each]))
        elif kind == "rest":
            held = {r for x in found[kind, key][0].values() for r in w.held[x.name]}
            named = few[key] if 1 < len(set(few[key].values())) <= 6 else _names_of(t, key)
            rest = sorted({k for n, k in named.items() if n not in held} - {k for n, k in named.items() if n in held} - {"(empty)"})
            many = [f'"{k if len(k) <= 60 else k[:57] + "..."}"' for k in (rest if len(rest) <= 10 else rest[:8])] + ([f"one of {len(rest) - 8:,} others"] if len(rest) > 10 else [])
            if rest:
                add(kind, key, f"What says {_and(many, 'or')} in {column} is not one of the {_and(names(kind, key), 'or')}.")
        elif kind == "limit":
            limits = [x for word in found[kind, key][0].values() for x in word.limits]
            met = [f'"{t.columns[i]}" {_and([how for k, how in limits if k == i])}' for i in dict.fromkeys(i for i, _ in limits)]
            add(kind, key, f"The {key} are those of which {_and(met)}, and no others.")
        elif kind == "read":
            add(kind, key, f"In {column}, {t.settled[key]}")
        elif kind == "least":
            add(kind, key, f"Every one that there is stands in {column}, also one that had none.")
        elif kind == "same":
            add(kind, key, f"{' and '.join(_one_number(t, key))} are the same number in {column}, and not two names.")
        elif kind == "clock":
            add(kind, key, f"In {column}, 1.30 is one and three tenths, and not 1 hour and 30 minutes.")
        elif kind == "quarter":
            add(kind, key, "Quarters are those of the calendar: Q1 is January to March.")
        elif kind == "ends":
            add(kind, key, "The rows of one day stand in the order in which things happened, and the last one says how the day ended.")
        elif kind == "after":
            add(kind, key, f'"After" means after any {key}, by the calendar and not by the clock. Whether the two belong together is not said.', _differ(t, free))
        elif kind == "rank":
            add(kind, key, f"A larger number in {column} means more, or higher.", _reach(t, key))
        elif kind == "one":
            part = _in_part(t, beside(kind))
            fate, unsure = " ".join(x for x in (fates(kind, only=True), part) if x), [x for x in found[kind, key][0].values() if not own_name[x.name]]
            things = list(dict.fromkeys(noun(x) for x in countable(found[kind, key][0].values())))
            # that one row is one order the table shows itself when no Order ID comes twice, but not that a failed payment is one
            counts = f"One row is one {_and(things, 'or')}, and each of them counts, whatever became of it." if unsure else f"Each {_and(things, 'or')} counts, whatever became of it."
            if things:
                spelled = " ".join(line for i, c in enumerate(t.columns) if (line := _names_in(t, i, every=False)) and any(singular(y) == x.one.split()[-1] for x in unsure for y in _name_words(c)))
                add(kind, key, counts, *((spelled, _again(t, beside(kind), _stems(x.split()[-1] for x in things)), _several_in(w, free)) if unsure else ()), *((fates(kind), part) if unsure else (fate,)), _remarks(t, free))
        elif kind == "none":
            add(kind, key, f"An empty {column} means that there is none.", f"It is empty in {sum(not r.cells[key] for r in t.rows):,} of {len(t.rows):,} rows.")
        elif kind == "blank":
            empty = [r.number for r in t.rows if not r.cells[key]]
            add(kind, key, f"An empty {column} means that a row is not one of the {_and(names(kind, key), 'or')}.", f"It is empty in {len(empty):,} of {len(t.rows):,} rows.")
        elif kind == "real":
            low = [r.number for r in t.rows if r.values[key] is not None and not r.values[key].value]
            add(kind, key, f"Every number in {column} is a real one, and none stands for a missing answer.", _reach(t, key), f"It is 0 in row {low[0]}{f' and {len(low) - 1:,} more' if len(low) > 1 else ''}." if low else "")
        elif kind == "day" and when is not None:
            other = _other_days(t, when, beside(kind, key))
            # that an Order Date is the day of the orders needs no word, unless there is also a Ship Date. That it is the day of the returned orders does
            sure = [x.name for x in found[kind, key][0].values() if not key and not other and not x.tests and t.nouns[when] & {singular(x.one.split()[-1])}]
            of = _and(names(kind, key, sure)) or ("every row" if not sure else "")
            if of:
                add(kind, key, f"{day} is the day when the {of} were {key}." if key else f"{day} is the day of {'the ' if of != 'every row' else ''}{of}.", other, (fates(kind, key, only=True) or fates(kind, key)) if key else "")
        elif kind == "did":
            said_so = [x for x in names(kind, key) if ("day", key) in found and x in found["day", key][0]]  # "is the day when they were sent" says that they were
            left = names(kind, key, said_so)
            rows = {r for x in left for r in w.held[x]}
            if left:
                add(kind, key, f"The {_and(left)} were {key}, all {len(rows):,} of them.", fates(kind, key, only=True) or fates(kind, key))
        elif kind in ("much", "column"):
            words, unit = countable(found[kind, key][0].values()), w.unit(key)
            given = t.looks[key][1]  # a sign in the cells, and not only in the name: "Budget (T€)" is in thousands
            what = [x.one for x in words] if len(words) < 5 else list(dict.fromkeys(noun(x) for x in words))
            # "Consumption kWh" and "Wait (min)" name their unit, and "Glucose" does not
            one = not unit and not given and not t.nouns[key] & _UNITS and not (key in w.words.money and w.words.currency)
            said_of = f"is in {unit}" if unit and not given else "has one unit in all rows" if one else "", "can be added up" if ("sum", key) in found else ""
            if kind == "much":
                others = [t.columns[i] for i in free if i in w.words.money]
                add(kind, key, f"{column} is what each {_and(what, 'or')} comes to{f', in {unit}' if unit and not given else ', in one unit' if one else ''}{', and can be added up' if said_of[1] else ''}.", f"There is also {_and(others)}." if others else "", _several_in(w, free, _RATES | _STATES), _in_units(t, free) if said_of[0] else "", above if said_of[0] else "")
            elif any(said_of) and ("much", key) not in found:
                alike.setdefault(said_of, []).append(key)
        elif kind == "apart" and found[kind, key][0]:
            for x in found[kind, key][0].values():
                add(kind, key, f"Names in {column} are always written the same way, and one name is one {x.one}." if t.kinds[key] == "text" else f"One value of {column} is one {x.one}.", _names_in(t, key))
        elif kind in ("apart", "picked"):
            alone.append(key)
        elif kind == "between":
            add(kind, key, f"Between two rows, {column} was not higher or lower than they say, and it is always the {column} of the same thing.", _differ(t, beside(kind, key)))
    if alone:
        said.append(Premise(f"Names in {_and([f'{chr(34)}{t.columns[i]}{chr(34)}' for i in sorted(alone)])} are always written the same way, one name is one thing, and it belongs to its row in the way the report says.",
                            " ".join(line for i in sorted(alone) if (line := _names_in(t, i, every=("apart", i) in found))), tuple(sorted({n for i in alone for k in ("apart", "picked") if (k, i) in found for n in found[k, i][1]}))))
    for (unit, sums), same in alike.items():
        of = _and([f'"{t.columns[i]}"' for i in same])
        said.append(Premise(f"{of} {_and([x for x in (unit.replace('is in', 'are in').replace('has', 'have') if len(same) > 1 else unit, sums) if x])}.", " ".join(x for x in (_several_in(w, free, _RATES | _STATES) if sums else "", _in_units(t, free) if unit else "", above if unit else "") if x),
                            tuple(sorted({n for i in same for n in found["column", i][1]}))))
    return tuple(said)


def _is_its_own(t: Table, word: Word) -> bool:
    """Whether the table itself shows that one row is one of them: by a column that is named for them and never says the same twice."""
    for i, column in enumerate(t.columns):
        thing = [x for x in _name_words(column) if x not in _IDS]
        numbered = _marks(t, i) if t.kinds[i] == "number" else any(x in _IDS for x in _name_words(column)) or all(re.search(r"[0-9]", r.cells[i]) for r in t.rows)  # a name can be written two ways
        if thing and numbered and t.kinds[i] != "date" and singular(thing[-1]) == word.one.split()[-1]:
            cells = [r.cells[i] for r in t.rows]
            if all(cells) and len(set(cells)) == len(cells):
                return True
    return False


def _names_it(t: Table, i: int, word: Word) -> bool:
    """Whether a column of numbers is named for these rows, as Wait (min) is for waits."""
    return singular(word.one.split()[-1]) in t.nouns[i]


def _says(t: Table, rows: Collection[int], verb: str) -> bool:
    """Whether a cell of each of these rows begins with the verb: "Paid in full", but not "Not paid", nor "Part paid"."""
    return any(kind == "text" and rows and all(t.texts[i].get(r.cells[i], ())[:1] == (verb,) for r in t.rows if r.number in rows) for i, kind in enumerate(t.kinds))


def _marks(t: Table, i: int) -> bool:
    """Whether the numbers of a column only tell things apart, as 44120 does for a patient, or 1, 2, 3 for the orders."""
    if t.kinds[i] != "number" or t.looks[i][0]:
        return False
    cells, values = [r.cells[i] for r in t.rows if r.cells[i]], [r.values[i].value for r in t.rows if r.values[i] is not None]
    code = len({len(c) for c in cells}) == 1 and len(cells[0]) > 3 and all(c.isascii() and c.isdigit() for c in cells) and len(set(cells)) < len(cells) and any(v % 10 for v in values)
    return bool(t.nouns[i] & _IDS or code or (len(values) > 3 and all(a < b for a, b in pairwise(values)) and values[-1] - values[0] <= 2 * len(values)))


def _numbers_missing(t: Table) -> str:
    """Invoices 1041 to 1050 without 1044: the plainest sign that a row is missing."""
    for i, column in enumerate(t.columns):
        cells = [m for r in t.rows if (m := re.fullmatch(r"(.*?)([0-9]{1,15})", r.cells[i]))]
        numbers = {int(m[2]) for m in cells}
        if t.kinds[i] != "date" and not t.looks[i][0] and len(cells) == len(t.rows) == len(numbers) > 4 and len({m[1] for m in cells}) == 1:
            gone = [n for n in range(min(numbers), max(numbers) + 1) if n not in numbers] if max(numbers) - min(numbers) < 2 * len(numbers) else []
            if gone and 3 * len(gone) <= len(numbers):
                return f"{column} goes from {min(numbers)} to {max(numbers)}, without {_and([*map(str, gone[:4]), *([f'{len(gone) - 4} more'] if len(gone) > 4 else [])])}."
    return ""


def _nearly_twice(t: Table) -> str:
    """The same bill under two numbers: rows that differ in nothing but what tells every row apart."""
    apart = [i for i, k in enumerate(t.kinds) if k != "date" and len({r.cells[i] for r in t.rows}) == len(t.rows) and (_marks(t, i) or t.nouns[i] & _IDS or all(re.search(r"[0-9]", r.cells[i]) for r in t.rows) and k == "text")]
    first = dict[tuple[str, ...], int]()
    for r in t.rows if apart and len(t.columns) - len(apart) > 2 else ():
        rest = tuple(c for i, c in enumerate(r.cells) if i not in apart)
        if first.setdefault(rest, r.number) != r.number:
            return f"Rows {first[rest]} and {r.number} differ in nothing but {_and([t.columns[i] for i in apart])}."
    return ""


def _jumps(w: World) -> str:
    """A balance that changes by more than its rows say: something in between is not in the file."""
    if w.words.when is None or w.table.unclear[w.words.when] or len(w.table.rows) > 20_000:
        return ""
    for i, column in enumerate(w.table.columns):
        if w.table.kinds[i] == "number" and w.table.nouns[i] & _STATES and w.runs_on(i):
            odd = next((r for r in w.table.rows if r.values[i] is not None and not w.runs_on(i, [r])), None)
            if odd is not None:
                return f"In row {odd.number}, {column} does not change as the row says."
    return ""


def _hole(w: World) -> str:
    """Days in the middle of a daily log for which there is no row."""
    days = sorted({d for r in w.table.rows if (d := r.values[w.words.when]) is not None}) if w.words.when is not None and not w.table.unclear[w.words.when] else []
    gaps = sorted(((b - a).days, a) for a, b in pairwise(days))
    if len(gaps) < 7 or gaps[-1][0] < 4 or gaps[-1][0] < 2 * gaps[-2][0]:
        return ""
    return f"There is no row between {say_day(gaps[-1][1])} and {say_day(gaps[-1][1] + timedelta(days=gaps[-1][0]))}, and nowhere else are there more than {gaps[-2][0]} days between two."


def _again(t: Table, free: Collection[int], things: Collection[str] = ()) -> str:
    """A name that stands in several rows, in the column that comes closest to one for each row: "Ana Ruiz" among many. Where most
    texts say what the row is, as CASH DEPOSIT STATION PLAZA does for deposits, that they come again is no reason to doubt."""
    best: tuple[int, str, str, int] | None = None
    for i in free:
        cells = Counter(r.cells[i] for r in t.rows if r.cells[i]) if t.kinds[i] == "text" or _marks(t, i) else Counter[str]()
        named = _marks(t, i) or any(c.isalpha() for c in "".join(cells))  # 13:10 is no name
        named = named and not (t.kinds[i] == "text" and 2 * sum(bool(_stems(t.texts[i][c]) & set(things)) for c in cells) >= len(cells) > 0)
        if named and 6 < len(cells) < cells.total() <= 4 * len(cells) and (best is None or len(cells) > best[0]):
            best = (len(cells), t.columns[i], *cells.most_common(1)[0])
    return f'{best[1]} "{best[2]}" stands in {best[3]} rows.' if best is not None else ""


def _remarks(t: Table, free: Collection[int]) -> str:
    """What somebody wrote by hand about a row, the odd one first: "nobody home - went back", among parcels that were signed for."""
    for i in free:
        texts = [r.cells[i] for r in t.rows if r.cells[i]]
        if t.kinds[i] == "text" and t.nouns[i] & _REMARKS and texts:
            if differ := _differ(t, [i]):
                return differ
            first = Counter(t.texts[i][x][:1] for x in texts)
            odd = sorted(dict.fromkeys(texts), key=lambda x: first[t.texts[i][x][:1]])
            return f"{t.columns[i]} says {_and([f'{chr(34)}{x[:60]}{chr(34)}' for x in odd[:3]] + ([f'{len(odd) - 3:,} other things'] if len(odd) > 3 else []))}."
    return ""


def _several_in(w: World, free: Collection[int], never: Collection[str] = _LENGTHS | _RATES | _STATES) -> str:
    """A column that may say that one row stands for several: Party size, or How many."""
    t = w.table
    for i in free:
        if t.kinds[i] == "number" and i not in w.words.money and not _marks(t, i) and not t.nouns[i] & frozenset(never):
            r = next((r for r in t.rows if r.values[i] is not None and r.values[i].value > 1), None)
            if r is not None:
                return f"{t.columns[i]} says {r.cells[i]} in row {r.number}."
    return ""


def _differ(t: Table, free: Collection[int]) -> str:
    """How the rows differ in what the report never says: "Status says Settled (3), Overdue (2) and Open (1)"."""
    said = []
    for i in free:
        cells = Counter(r.cells[i] or "(empty)" for r in t.rows) if t.kinds[i] == "text" or _marks(t, i) else Counter[str]()
        kinds = cells if len(cells) <= 6 else Counter(_kinds_of(t, i).values())
        if 1 < len(kinds) <= 6 and len(kinds) < len(t.rows):
            said.append((not t.nouns[i] & _FATES, -len(kinds), i, f"{t.columns[i]} says {_and([f'{k} ({n:,})' for k, n in sorted(kinds.items(), key=lambda x: (-x[1], x[0]))])}."))
    return " ".join(line for *_, line in sorted(said)[:4])


def _other_days(t: Table, when: int, free: Collection[int]) -> str:
    """What speaks against taking one day for the whole of it: another date, or a number of nights."""
    others = [t.columns[i] for i in free if t.kinds[i] == "date"]
    long = next(((i, r) for i in free if t.kinds[i] == "number" and t.nouns[i] & {"night", "day", "week", "month", "year", "duration", "term"} for r in t.rows if r.values[i] is not None and r.values[i].value > 1), None)
    return " ".join([*([f"There is also {_and(others)}."] if others else []), *([f"{t.columns[long[0]]} says {long[1].cells[long[0]]} in row {long[1].number}."] if long is not None else [])])


def _in_part(t: Table, free: Collection[int]) -> str:
    """A date that only some rows have: seven employees, and three of them left."""
    some_ = [f"{t.columns[i]} is filled in {n:,} of {len(t.rows):,} rows" for i in free if t.kinds[i] == "date" and 0 < (n := sum(bool(r.cells[i]) for r in t.rows)) < len(t.rows)]
    return f"{_and(some_)}." if some_ else ""


def _in_units(t: Table, free: Collection[int]) -> str:
    """A column that says in what the numbers are: "Units says mmol/L (3) and mg/dL (2)"."""
    return _differ(t, [i for i in free if t.nouns[i] & {"unit", "per", "currency", "ccy", "uom", "measure"}])


def _one_number(t: Table, i: int) -> tuple[str, ...]:
    """Two texts of a column that are one number: 1.1 and 1.10, or 44 and 0044."""
    first = dict[Fraction, str]()
    for r in t.rows if t.kinds[i] == "number" else ():
        if r.values[i] is not None and first.setdefault(r.values[i].value, r.cells[i]) != r.cells[i]:
            return first[r.values[i].value], r.cells[i]
    return ()


def _names_in(t: Table, i: int, every: bool = True) -> str:
    """The names of a column when they are few, or else those that look like one another: "Ana Ruiz, A. Ruiz and Anna Ruiz"."""
    texts = sorted(t.texts[i]) if t.kinds[i] == "text" else []
    if every and 1 < len(texts) <= 8:
        return f'"{t.columns[i]}" has {_and(texts)}.'
    shared: dict[str, list[str]] = {}
    for text in texts if len(texts) <= 5_000 else ():
        words = t.texts[i][text]
        for word in dict.fromkeys(words) if len(words) < 4 else ():
            if len(word) > 2 and not _figure(word):
                shared.setdefault(word, []).append(text)
    pairs = [[a, b] for a, b in pairwise(texts) if len(a) > 1 and len(t.texts[i][b]) < 4 and b.lower().startswith(a.lower())]
    groups = list(dict.fromkeys(tuple(names) for names in [*shared.values(), *pairs] if 1 < len(names) < 5 and len({tuple(w for w in t.texts[i][x] if not _figure(w)) for x in names}) > 1))[:3]  # check 3111 and check 3115 are two
    return " ".join(f'"{t.columns[i]}" has {_and(names)}.' for names in groups)


def _reach(t: Table, i: int) -> str:
    """From where to where the values of a column go."""
    values = [r for r in t.rows if r.values[i] is not None]
    low, high = (pick(values, key=lambda r: r.values[i].value if t.kinds[i] == "number" else r.values[i]).cells[i] for pick in (min, max))
    return f"{t.columns[i]} goes from {low} to {high}."


def _doubles(t: Table) -> tuple[str, ...]:
    """Rows that say the same, and numbers of one thing that come twice. With one of them too many, every count and sum is wrong."""
    said, first = list[str](), dict[tuple[str, ...], int]()
    twice = [(first[r.cells], r.number) for r in t.rows if first.setdefault(r.cells, r.number) != r.number]
    if twice:
        said.append(f"Rows {twice[0][0]} and {twice[0][1]} are the same in every cell{f', and so are {len(twice) - 1} more' if len(twice) > 1 else ''}. Nobody can tell from the table whether that was one thing or two.")
    for i, column in enumerate(t.columns):
        if t.nouns[i] & {"id", "no", "nr", "number", "ref", "reference"}:
            own, seen = [r for r in t.rows if r.cells[i]], dict[str, int]()
            again = [(r.cells[i], seen[r.cells[i]], r.number) for r in own if seen.setdefault(r.cells[i], r.number) != r.number]
            if again and 5 * len(seen) >= 4 * len(own):
                said.append(f"{column} {again[0][0]} stands in rows {again[0][1]} and {again[0][2]}{f', and {len(again) - 1} more come again' if len(again) > 1 else ''}.")
    return tuple(said)


def _about_time(w: World) -> tuple[str, ...]:
    """That the table covers more than its rows show is said by the report, so the rows are shown beside it."""
    days = sorted({d for r in w.table.rows if (d := r.values[w.words.when]) is not None}) if w.words.covers and w.words.when is not None and not w.table.unclear[w.words.when] else []
    if not w.words.covers or not days or w.words.covers == (days[0], days[-1]):
        return ()
    beyond, gap = max((days[0] - w.words.covers[0]).days, (w.words.covers[1] - days[-1]).days), max(((b - a).days for a, b in pairwise(days)), default=0)
    said = f"The report says that the table covers {say_day(w.words.covers[0])} to {say_day(w.words.covers[1])}. Its rows are from {say_day(days[0])} to {say_day(days[-1])}."
    return (said + (f" That leaves {beyond} days without a row, and nowhere else are there more than {gap} between two rows. Ask whether the file is complete." if beyond > gap else ""),)


# ── The other way: every row against the sentences ───────────────────────────────────────────────────────────────


def _the_other_way(w: World, told: Sequence[tuple[int, Told]], spoke: Collection[int], met: Sequence[tuple[frozenset[int], tuple[int, ...]]], timed: bool) -> tuple[str, tuple[LeftOut, ...], tuple[Kind, ...], tuple[Silent, ...]]:
    """Every sentence was held against the rows. Now every row is held against the sentences.

    A sentence accounts for its rows only when it says which ones it means: chosen by a column, and of three kinds of
    that column at most, and not of all kinds there are. "There were 47 transactions" says how many there are, and
    nothing about any of them, unless the table has no kinds. What is left is shown by kinds, and so are the columns of
    which the report never speaks.

    A report can account for every row and still hide what they are, by calling them something else. So the large parts
    of the table are listed in its own words, whatever the report says, with the name that the report gives them.
    """
    table = w.table
    kinds = [_kinds_of(table, i) for i in range(len(table.columns))]
    many = [len(set(k.values())) for k in kinds]
    groups_of = [{frozenset(rows) for rows in _grouped(k).values()} for k in kinds]
    covered, spoken, clear = set[int](), Counter[int](), list[tuple[int, int, Told]]()
    for n, t in told:
        own = frozenset(r.number for r in t.rows)
        for i in (i for i, n_ in enumerate(many) if n_ > 1 and i not in t.by and own in groups_of[i]):  # "receipts" by the column Paid in, and the table calls the same rows Income
            covered |= own
            spoken[i] += len(own)
            clear.append((i, n, t))
        if max(many, default=0) < 2:  # nothing divides the rows, so to count them all is all there is to say
            covered |= {r.number for r in t.rows}
        for i in sorted(t.by):
            few = len({kinds[i][r.number] for r in t.rows}) <= min(3, many[i] - 1) if kinds[i] else table.kinds[i] == "text" and 2 * len(t.rows) <= len(table.rows)
            if few:
                covered |= {r.number for r in t.rows}
                spoken[i] += len(t.rows)
                clear.append((i, n, t))
    by = max((i for i, n in enumerate(many) if n > 1), key=lambda i: (spoken[i], many[i]), default=None)
    groups: dict[str, list[int]] = {}
    for r in table.rows:
        if r.number not in covered:
            groups.setdefault(kinds[by][r.number] if by is not None else "rows", []).append(r.number)
    left = tuple(sorted((LeftOut(kind, tuple(rows)) for kind, rows in groups.items()), key=lambda g: (-len(g.rows), g.label)))
    sets = [*((t.by, tuple(r.number for r in t.rows)) for _, t in told), *met]
    mentioned = {i for _, t in told for i in t.by} | {i for about, _ in met for i in about} | set(spoke)
    silent = tuple(Silent(c, holds, i in mentioned) for i, c in enumerate(table.columns) if (i != w.words.when or not timed)
                   and (holds := _holds(w, i) if i not in mentioned else _untold(w, i, sets)))
    order = sorted((i for i, n in enumerate(many) if n > 1), key=lambda i: (i != by, i))
    listed = [k for i in order for k in _large_kinds(w, i, kinds[i], [(n, t) for c, n, t in clear if c == i], [rows for by_, rows in met if i in by_])]
    for i, column in enumerate(table.columns):
        untold = {k.label for k in listed if k.column == column and not k.sentence} if i in mentioned else set[str]()  # when the wires are not told at all, nobody asks for their names
        large, rest = _unnamed(w, i, kinds[i], sets, {n for n, kind in kinds[i].items() if kind in untold})
        listed += large if i in mentioned else [k for k in large if k.passed and k.share]  # of a column that is never spoken of the list below says what it holds
        silent += (Silent(table.columns[i], rest, True),) if rest and i in mentioned else ()
    return table.columns[by] if by is not None else "", left, tuple(listed), silent


def _grouped(kind_of: dict[int, str]) -> dict[str, list[int]]:
    """The rows of each kind or name."""
    groups: dict[str, list[int]] = {}
    for n, kind in kind_of.items():
        groups.setdefault(kind, []).append(n)
    return groups


def _shares(w: World, groups: dict[str, list[int]]) -> dict[str, dict[int, Fraction]]:
    """What part every group of rows holds of each column of money, and of the times and lengths that the words use."""
    t = w.table
    amounts = {i: {r.number: abs(r.values[i].value) for r in t.rows if r.values[i] is not None} for i, k in enumerate(t.kinds)
               if k == "number" and not t.nouns[i] & (_STATES | _RATES) and i not in t.tells_apart and (i in w.words.money or (t.nouns[i] & _LENGTHS and any(x.amount == i for x in w.words.names)))}
    wholes = [(i, values, whole) for i, values in amounts.items() if (whole := sum(values.values(), Fraction(0)))]
    return {name: {i: sum((values[n] for n in rows if n in values), Fraction(0)) / whole for i, values, whole in wholes} for name, rows in groups.items()}


def _unnamed(w: World, i: int, kind_of: dict[int, str], sets: Sequence[tuple[frozenset[int], tuple[int, ...]]], untold: set[int]) -> tuple[list[Kind], str]:
    """Whom or what the report does not name, where a column holds more names than kinds: that wires went out is told, and not to whom.

    A name is told by a sentence about its rows alone. Those with a tenth of the money, or a quarter of the rows where there is
    no money, are shown one by one. The smaller ones are counted, with what they come to together, or named when they are few
    and have no kinds."""
    t, groups, kinds = w.table, _grouped(_names_of(w.table, i)), {frozenset(rows) for rows in _grouped(kind_of).values()}
    if len(groups) < 2:
        return [], ""
    named = [(i in by, set(rows)) for by, rows in sets if rows]
    left = {name: rows for name, rows in groups.items() if frozenset(rows) not in kinds and not untold >= set(rows) and not any(told == set(rows) or (mine and told <= set(rows)) for mine, told in named)}
    parts = _shares(w, left)

    def shares(part: dict[int, Fraction]) -> tuple[str, ...]:
        return tuple(f"{say(rounded(100 * much, 0))}% of {t.columns[c]}" for much, c in sorted(((x, c) for c, x in part.items()), key=lambda x: (-x[0], x[1]))[:2] if much)

    much = {name: max(parts[name].values(), default=Fraction(len(rows), len(t.rows))) for name, rows in left.items()}
    large = [name for name in sorted(left, key=lambda x: (-much[x], x)) if much[name] >= (Fraction(1, 10) if parts[name] else Fraction(1, 4))]
    small = {name: rows for name, rows in left.items() if name not in large}
    each, rows = sorted(small, key=lambda x: (-len(small[x]), x)), [n for x in small for n in small[x]]
    rest = _and([f"{x} ({len(small[x]):,})" for x in each]) if not kinds and len(groups) <= 20 else f"{len(small):,} smaller name{'s' * (len(small) != 1)} with {_and(shares(_shares(w, {'': rows})[''])) or f'{len(rows):,} rows'}" if small else ""
    return [Kind(t.columns[i], name, len(left[name]), shares(parts[name]), "", False, (), False, (), False, 0, 4 * much[name] >= 1, True, True) for name in large], rest


def _without_figures(text: str) -> str:
    return " ".join(x for x in text.split() if not re.search(r"[0-9]", x))


def _names_of(t: Table, column: int) -> dict[int, str]:
    """The name in every row by this column: its text without the words that hold figures, so that WIRE ORDELL SRL REF 4417 and
    REF 9023 are one. Nothing when most of its texts are figures."""
    if t.kinds[column] == "number" and column in t.tells_apart and not t.nouns[column] & {"year", "month", "quarter", "week", "day"}:  # customer 1044, in three rows
        cells = {r.number: r.cells[column] for r in t.rows if r.cells[column]}
        return {n: f"{t.columns[column]} {x}" for n, x in cells.items()} if len(set(cells.values())) < len(cells) else {}
    if t.kinds[column] != "text":
        return {}
    names, first = {text: _without_figures(text) for text in t.texts[column]}, dict[str, str]()
    if 2 * sum(bool(x) for x in names.values()) < len(names):
        return {}
    for text, name in names.items():
        first.setdefault(_plain(name or text), name or text)
    return {r.number: first[_plain(names[r.cells[column]] or r.cells[column])] for r in t.rows if r.cells[column]}


def _large_kinds(w: World, column: int, kind_of: dict[int, str], told: Sequence[tuple[int, Told]], met: Sequence[tuple[int, ...]]) -> Iterator[Kind]:
    """The kinds that hold a quarter of the rows, or a tenth of a column of amounts, and every other one of which no
    sentence tells, or only under a name from another column, however small it is: two deaths among 44 incidents. Where most
    cells are empty the filled ones count: "Fraud: yes" in 3 rows of 500 is all that such a column has to say."""
    table, groups = w.table, dict[str, list[Row]]()
    for r in table.rows:
        groups.setdefault(kind_of[r.number], []).append(r)
    parts = _shares(w, {label: [r.number for r in rows] for label, rows in groups.items()})
    held = [{kind_of[r.number] for r in t.rows} for _, t in told] + [{kind_of[n] for n in rows} for rows in met]
    held = [kinds for kinds in held if len(kinds) < len(groups)]  # who speaks of all of them speaks of none
    alone = {kind for kinds in held for kind in kinds if len(kinds) == 1}
    # told, but not when it only hides in a wider group ("all but children") whose others have sentences of their own
    spoken = {kind for kinds in held for kind in kinds if len(kinds) == 1 or not kinds - {kind} <= alone}
    elsewhere = {kind_of[t.rows[0].number] for _, t in told if column not in t.by} - {kind for kinds in [{kind_of[r.number] for r in t.rows} for _, t in told if column in t.by] if len(kinds) == 1 for kind in kinds}
    filled = len(table.rows) - len(groups.get("(empty)", ()))
    through = 2 * sum(len(rows) for label, rows in groups.items() if label in spoken - {"(empty)"}) >= filled
    for label, rows in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0])):
        own = {r.number for r in rows}
        share = parts[label]
        large = 4 * len(rows) >= (filled if label != "(empty)" else len(table.rows)) or any(10 * part >= 1 for part in share.values())
        if not large and label in (spoken - elsewhere) | {"(empty)"}:
            continue
        sets = [(n, t, {r.number for r in t.rows}) for n, t in told if any(r.number in own for r in t.rows)]
        stems = _stems(words_of(label))
        # by its own name first, then the sentence that tells most of it with the fewest others
        best = min(sets, key=lambda x: (not stems <= _stems(words_of(f"{x[1].name} {x[1].said}")), -len(x[2] & own), len(x[2]), x[0]), default=None)
        counted = set[int]().union(*(held for _, t, held in sets if t.much and held <= own))
        paid = any(r.values[i] is not None and r.values[i].value for i in share if i in w.words.money for r in rows)
        yield Kind(table.columns[column], label, len(rows), tuple(f"{say(rounded(100 * part, 0))}% of {table.columns[i]}" for i, part in share.items() if part),
                   best[1].name if best else "", best is not None and stems <= _stems(words_of(f"{best[1].name} {best[1].said}")), _own_words(w, best[1].name, itself=False) if best else (), best is not None and own <= best[2],
                   tuple(sorted({kind_of[n] for n in best[2]} - {label})) if best else (), not paid or own <= counted, best[0] if best else 0, through and label not in spoken | {"(empty)"}, large)


def _untold(w: World, i: int, sets: Sequence[tuple[frozenset[int], tuple[int, ...]]]) -> str:
    """What the report passes over in a column of numbers that it speaks of: Severity 5."""
    cells = Counter(r.cells[i] for r in w.table.rows if r.cells[i])
    own = [rows for by, rows in sets if i in by and len(rows) < len(w.table.rows)]
    if not own or w.table.kinds[i] != "number" or w.table.looks[i][0] or not 1 < len(cells) <= 10:
        return ""
    spoken = {n for rows in own for n in rows}
    left = Counter(r.cells[i] for r in w.table.rows if r.cells[i] and r.number not in spoken)
    return _and([f"{k} ({n:,})" for k, n in sorted(left.items(), key=lambda x: (-x[1], x[0]))])


def _holds(w: World, i: int) -> str:
    """What stands in a column of which the report never speaks. Nothing, when it only gives every row a name of its own."""
    t = w.table
    filled, names = [r for r in t.rows if r.cells[i]], _names_of(t, i) if t.kinds[i] == "number" else {}  # customer 1044, in three rows
    if not filled:
        return "nothing"
    each = t.kinds[i] == "text" and len({r.cells[i] for r in filled}) == len(t.rows)  # an Order ID, or notes, which can hold anything
    if (_marks(t, i) and not names) or (each and sum(len(t.texts[i][r.cells[i]]) for r in filled) < 3 * len(filled)):
        return ""
    some_ = f", in {len(filled):,} of {len(t.rows):,} rows" if len(filled) < len(t.rows) else ""
    if t.kinds[i] != "text" and not names:
        return _reach(t, i).split(" goes from ")[1].rstrip(".") + some_
    named = names or _kinds_of(t, i) or {r.number: r.cells[i] for r in filled}
    shown = sorted(Counter(named[r.number] for r in filled).items(), key=lambda x: (-x[1], x[0]))
    parts = [(part, name, c) for name, own in _shares(w, _grouped({r.number: names.get(r.number) or r.cells[i] for r in filled})).items() for c, part in own.items() if c in w.words.money]
    share, most, c = min(parts, key=lambda x: (-x[0], x[1], x[2]), default=(Fraction(0), "", 0))
    much = f', and "{most}" has {say(rounded(100 * share, 0))}% of {t.columns[c]}' if 10 * share >= 1 else ""
    if len(shown) <= 20 and not each:
        return _and([f"{k} ({n:,})" for k, n in shown]) + (much if len(shown) > 2 and 4 * share >= 1 else "") + some_
    return f"{len(shown):,} different ones, such as {_and([f'{k} ({n:,})' for k, n in shown[:3]])}{much}{some_}"


def _kinds_of(table: Table, column: int) -> dict[int, str]:
    """The kind of every row by this column: a short text such as "Left before seen", or else its first two words without
    figures, such as CASH DEPOSIT, and all of its name when the kind has only one. Nothing when there are too many kinds."""
    if table.kinds[column] != "text":
        return {}
    short = len(table.texts[column]) <= 12 and all(len(words) <= 4 for words in table.texts[column].values())
    kinds = {text: text if short else " ".join(re.findall(r"[^\W\d_]+", text)[:2]) or text for text in table.texts[column]}
    names, whole = {_plain(kind): kind for kind in kinds.values()}, dict[str, dict[str, str]]()
    if len(names) > max(2, min(20, len(table.rows) // 2)):
        return {}
    for text, kind in kinds.items():
        name = _without_figures(text)
        whole.setdefault(_plain(kind), {})[_plain(name)] = name
    names |= {kind: name for kind, held in whole.items() if len(held) == 1 for name in held.values() if not short and 0 < len(name.split()) <= 6}
    return {r.number: names[_plain(kinds[r.cells[column]])] if r.cells[column] else "(empty)" for r in table.rows}
