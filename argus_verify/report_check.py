"""Check any written report, sentence by sentence, against bank records.

No AI and no network: the same report and the same records always give the same answer. Every
statement gets one of four results:

  MATCHES         everything it claims was compared with the records and agrees
  CONTRADICTS     the records, or the report itself, say something else
  NEEDS_A_PERSON  the records can neither show it nor rule it out
  NO_CLAIM        a heading or a note about method; it says nothing about the customer or the money

One rule keeps the green mark honest: a statement only MATCHES when every word in it has a place in
the grammar (`report_grammar`) and every claim the grammar finds agrees with the records. Nothing is
ever marked green because no fault was found in it.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date, timedelta
from decimal import Decimal
from functools import partial, reduce
from itertools import combinations, pairwise
from math import comb
from operator import or_
from typing import Any, Literal

from .canonical import canonical_digest
from .ledger import CanonicalLedger
from .report_consistency import Reading, find_contradictions
from .report_grammar import (
    VOCABULARY,
    Bits,
    Claim,
    Cond,
    Group,
    Items,
    Measure,
    Parser,
    Rel,
    Token,
    TooLong,
    Value,
    left_over,
    tokenize,
)
from .report_records import (
    CASH_KINDS,
    HOME,
    KIND_LABELS,
    Name,
    Records,
    Row,
    core_name,
    country_name,
    name_words,
    say_count,
    say_day,
    say_money,
    say_rows,
)
from .report_text import (
    COUNTRY_CODES,
    GLUE,
    HEADING_WORDS,
    JUDGEMENT_RE,
    Fact,
    Piece,
    Problem,
    StatementReader,
    hidden_characters,
    join_date_ranges,
    plain,
    settle_years,
    split_statements,
)

REPORT_CHECK_VERSION = "argus-report-check-v1"
REPORT_CHECK_DOMAIN = b"argus.report.check.v1"
MAX_REPORT_CHARACTERS = 200_000
MAX_READINGS = 200
TRIPPED = "Something went wrong while I read this sentence. Please compare it by hand."

Status = Literal["MATCHES", "CONTRADICTS", "NEEDS_A_PERSON", "NO_CLAIM"]


# ── Results ──────────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Figure:
    """An amount in a sentence that a person has to settle, and where the records have it."""

    start: int
    end: int
    said: str
    found: str
    record_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Statement:
    """One statement of the report and what became of it. Offsets point into the report as given."""

    number: int
    text: str
    start: int
    end: int
    status: Status
    reason: str
    problems: tuple[Problem, ...] = ()
    confirmed: tuple[tuple[int, int], ...] = ()
    unconfirmed: tuple[tuple[int, int], ...] = ()
    record_ids: tuple[str, ...] = ()
    figures: tuple[Figure, ...] = ()

    def digest(self) -> str:
        """Names this exact sentence, so that a person's confirmation cannot drift to another one."""
        return canonical_digest({"text": re.sub(r"\s+", " ", self.text).strip()}, domain=b"argus.report.statement.v1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number, "text": self.text, "start": self.start, "end": self.end, "status": self.status, "reason": self.reason,
            "problems": [
                {"code": p.code, "start": p.start, "end": p.end, "said": p.said, "found": p.found, "record_ids": list(p.record_ids)} for p in self.problems
            ],
            "confirmed": [list(s) for s in self.confirmed], "unconfirmed": [list(s) for s in self.unconfirmed], "record_ids": list(self.record_ids),
            "figures": [{"start": f.start, "end": f.end, "said": f.said, "found": f.found, "record_ids": list(f.record_ids)} for f in self.figures],
            "digest": self.digest(),
        }


@dataclass(frozen=True)
class ReportCheck:
    """The whole report, checked."""

    statements: tuple[Statement, ...]
    record_count: int
    records_from: str | None
    records_to: str | None
    unmentioned_record_ids: tuple[str, ...]
    compared_with_records: bool
    unknown_names: tuple[str, ...] = ()  # names the report uses and the records do not, most frequent first
    report_sha256: str = ""  # of the text that was checked
    notes: tuple[str, ...] = ()  # what a reader should know about the files: rows left out, tracked changes
    version: str = REPORT_CHECK_VERSION

    @property
    def counts(self) -> dict[str, int]:
        found: Counter[str] = Counter(s.status for s in self.statements)
        return {status: found.get(status, 0) for status in ("MATCHES", "CONTRADICTS", "NEEDS_A_PERSON", "NO_CLAIM")}

    @property
    def verdict(self) -> Status:
        counts = self.counts
        if counts["CONTRADICTS"]:
            return "CONTRADICTS"
        return "NEEDS_A_PERSON" if counts["NEEDS_A_PERSON"] or not counts["MATCHES"] else "MATCHES"

    def to_dict(self) -> dict[str, Any]:
        body = {
            "version": self.version, "verdict": self.verdict, "counts": self.counts, "compared_with_records": self.compared_with_records,
            "record_count": self.record_count, "records_from": self.records_from, "records_to": self.records_to,
            "unmentioned_record_ids": list(self.unmentioned_record_ids), "unknown_names": list(self.unknown_names),
            "report_sha256": self.report_sha256, "notes": list(self.notes), "statements": [s.to_dict() for s in self.statements],
        }
        return {**body, "digest": canonical_digest(body, domain=REPORT_CHECK_DOMAIN)}


# ── Words about method ───────────────────────────────────────────────────────────────────────────

_METHOD_WORDS = frozenset(
    "morphism morphisms trace hole holes escalation monotonic flow path pattern is repair repaired feedback recommend recommends recommended second secondary further argus mlro sar no fincen joint faq without prose narrative grounded indicator indicators bindings automated typed kernel pipeline replay fixture engine model "
    "over bsa analyst draft against surface scope calendar strictly guidance clearance under formal prepared dossier package bank's "
    "deterministic deterministically claimir ir ledger ledgers pinned canonical verified verify verifying verification verifier check checks checked checking audit audited "
    "auditing review reviewed reviewing analysis analyzed automated automatic automatically manual manually inspection inspected reconciliation reconciled status unverified "
    "matched primary ingestion intake export exported csv json sql sqlite query warehouse slice snapshot window utc timeframe source sources recorded data file files system "
    "monitoring triage test testing fixture benchmark layer drt sla parity span spans partition synthesis graph forensic based derived strictly grounded evidence binding bindings "
    "summary scoped compiled compilation compiler proof using public api apis oracle parsed iso dual leg collapse certificate completeness rows columns methodology method "
    "procedure policy bidirectional differential randomized bi temporal conserved accounting internal not provided unspecified partial preserved human takeover workspace".split()
)


# Words about method that also name money or the customer's doings: "There were no checks" is about the account.
_EITHER = frozenset("check checks no without second third path pattern further exported data source sources parity span holes hole window slice trace feedback calendar recorded primary internal partial".split())


def is_method_note(text: str) -> bool:
    """True when every word is about how a check was made, so nothing about the customer can hide in it."""
    words = [w.lower() for w in re.findall(r"[A-Za-z][A-Za-z'-]*", plain(text))]
    return any(part not in GLUE and part not in _EITHER for word in words for part in word.split("-") if part) and not re.search(r"[$€£₹%]|\d{3,}", text) and all(
        part in _METHOD_WORDS or part in GLUE for word in words for part in word.split("-") if part
    )


# ── Comparing claims with the records ────────────────────────────────────────────────────────────


def _near(claimed: Decimal, actual: Decimal, *, about: bool, whole: bool) -> bool:
    gap = abs(claimed - actual)
    if not about:
        return gap == 0 or (whole and gap < 1)
    if gap <= abs(claimed) * Decimal("0.02"):
        return True
    # "about $2,000" for $1,950: right as far as the figure is rounded. "about $9,400" for $9,025 is not.
    digits = max(1, len(str(int(abs(claimed))).rstrip("0")))
    step = Decimal(10) ** max(0, len(str(int(abs(claimed)))) - digits)
    return gap <= abs(claimed) * Decimal("0.05") and gap <= step / 2


def _fits(value: Value, actual: Decimal, *, rounded: bool = False) -> bool:
    """Whether a real figure agrees with an amount as the report words it."""
    claimed = value.amount
    if value.bound == "under":
        return actual < claimed and (not value.near or actual >= claimed * Decimal("0.85"))
    if value.bound == "over":
        return actual > claimed and (not value.near or actual <= claimed * Decimal("1.15"))
    if value.bound == "at_least":
        return actual >= claimed
    if value.bound == "at_most":
        return actual <= claimed
    return _near(claimed, actual, about=value.near, whole=rounded and value.whole)


def _money_agrees(currency: str, row: Row) -> bool:
    return currency == row.currency or (currency == "USD" and row.currency in ("USDC", "PYUSD"))


def _sum(rows: Iterable[Row]) -> Decimal:
    return sum((r.amount for r in rows), Decimal(0))


@dataclass(frozen=True)
class _Finding:
    """What became of one claim. `truth` is None when the records cannot settle it."""

    truth: bool | None
    rows: tuple[Row, ...] = ()
    problems: tuple[Problem, ...] = ()
    counted: bool = False  # a figure agreed, which tells which meaning of a word was intended


_UNKNOWN = _Finding(None)
_NumberBounds = {"at_least": lambda n, x: x >= n, "at_most": lambda n, x: x <= n, "over": lambda n, x: x > n, "under": lambda n, x: x < n}
_WHAT_CODES = {
    "amount": "AMOUNT_DIFFERS", "day": "DATE_DIFFERS", "rel": "DATE_DIFFERS", "at": "PLACE_DIFFERS", "to": "PARTY_DIFFERS", "from": "PARTY_DIFFERS", "party": "PARTY_DIFFERS",
    "way": "DIRECTION_REVERSED", "method": "METHOD_DIFFERS", "words": "METHOD_DIFFERS", "country": "PLACE_DIFFERS", "cross": "PLACE_DIFFERS", "currency": "CURRENCY_DIFFERS",
    "time": "TIME_DIFFERS", "check": "CHECK_NUMBER_DIFFERS", "one_of": "CHECK_NUMBER_DIFFERS", "at_branch": "METHOD_DIFFERS", "transfer": "METHOD_DIFFERS", "labelled": "METHOD_DIFFERS",
    "part_of_day": "TIME_DIFFERS", "edge_day": "DATE_DIFFERS", "given_back": "DIRECTION_REVERSED", "to_a_bank": "PARTY_DIFFERS", "in_an_app": "METHOD_DIFFERS", "place_is": "PLACE_DIFFERS", "both": "PLACE_DIFFERS", "party_is": "PARTY_DIFFERS", "order": "ORDER_DIFFERS", "not": "METHOD_DIFFERS", "none_of": "METHOD_DIFFERS",
}
# Which extra words each form of claim compares: c conditions, m measures, l lists. Whatever a form does not read must
# not be there: a claim that would drop some words of the sentence is left to a person.
_READS = {
    "difference": "", "near": "c", "net": "cml", "made_of": "c", "each_with": "m", "rows": "cml", "money": "cml", "share": "c", "more": "c", "balance": "cml", "overdrawn": "c", "only_party": "c", "owns": "cml", "extreme_balance": "cml", "balance_move": "cml",
}
_NOT_EVENTS = frozenset({"located", "role_located", "identity", "owns", "jurisdictions", "timeframe"})  # they say what somebody is, not what happened
_FOREIGN = frozenset(COUNTRY_CODES.values()) - {"US", "CA", "CO", "DE", "IN", "ME", "AL", "AR", "GA", "ID", "IL", "LA", "MA", "MD", "MN", "MO", "MS", "MT", "NC", "NE", "PA", "SC", "SD", "TN", "VA", "NO", "TO", "SA", "AG"}  # not also a US state or a word
_OWN_ACCOUNT_RE = re.compile(r"\b(?:savings|checking|money market)\b", re.IGNORECASE)
_PRINTED_COUNTRIES = (("uae", "AE"), ("dubai", "AE"), ("abu dhabi", "AE"), ("usa", "US"), ("uk", "GB"))
_BRANCH_WORDS = frozenset({"branch", "office", "center", "centre", "teller", "counter"})


def _the_name_in(text: str) -> str:
    """ "The Harlan Square branch took in" -> "the Harlan Square branch": the name without the verb after it."""
    words = text.strip(" ,.;:").split()
    while words and not (words[-1][:1].isupper() or words[-1][:1].isdigit() or words[-1].lower().strip("'s") in ("branch", "office", "location", "bank")):
        words.pop()
    return " ".join([words[0].lower() if words[0] in ("The", "At", "In", "To", "From", "With", "By") else words[0], *words[1:]]) if words else ""


class _Judge:
    """Compares the claims of one report with the records."""

    def __init__(self, flat: str, records: Records) -> None:
        self.flat = flat
        self.records = records
        self.rows = records.rows
        self.everything = (1 << len(self.rows)) - 1
        self._masks: dict[Cond, tuple[int, int]] = {}
        self.before: tuple[Row, ...] = ()  # rows the clause before was about
        self.impossible = False  # the last reading cannot be what was meant, so it neither proves nor excuses anything
        self.sums: list[tuple[Decimal, str]] = []  # what the clauses of this sentence add up to, one by one
        self.told: tuple[Row, ...] = ()  # rows the sentence before was about, when this one counts on it
        self.used: set[str] = set()  # rows this sentence has already spoken of
        self.event: tuple[Row, ...] = ()  # rows of the last event a time was counted from
        self.by_figures_only = False
        self.by_figures = True  # every claim of the last reading was borne out by a figure, not only by words
        self.subject: tuple[int, int | None] = (-1, None)  # where the set the last clause was about is named, and out of how many
        self.narrowed = False  # the sentence has words that may narrow the set: it may speak of fewer rows than found

    # ── choosing rows ──

    def _rows_of(self, mask: int) -> list[Row]:
        out: list[Row] = []
        while mask:
            low = mask & -mask
            out.append(self.rows[low.bit_length() - 1])
            mask ^= low
        return out

    def _without_number(self, row: Row) -> bool:
        """A check that may be any number: one the account wrote, or any check in a file that numbers none. A deposited check is not one of its own."""
        return row.kind == "check" and row.check_number is None and (row.inflow is not True or not any(r.check_number for r in self.rows))

    def _test(self, cond: Cond, row: Row) -> bool | None:
        kind, value = cond.kind, cond.value
        if kind == "way":
            return (None if row.touches_home else False) if row.inflow is None else row.inflow is value
        if kind == "method":
            if self.records.fees_apart and value == frozenset({"fee"}):
                return None
            if row.kind in value:
                return True
            if row.kind == "unclear":  # "Cash Out", and the file does not say whether to a bank account or at a counter
                return None if value & (CASH_KINDS | {"cash_out", "cash_in"}) else False
            if row.is_transfer and row.kind == "unknown" and value <= CASH_KINDS and "party:P-Unknown" not in row.source | row.target:
                return False  # money that went from one named party to another was not cash over a counter
            return None if row.kind == "unknown" and (row.says_little or not value & self.records.printed_kinds) else False
        if kind == "transfer":
            return row.is_transfer or row.kind in ("wire", "ach", "p2p", "book", "crypto") or bool({"transfer", "xfer", "tfr"} & set(row.words)) or (None if row.says_little else row.kind == "unknown")
        if kind == "labelled":
            return row.kind == "cash_deposit" or value in row.words or not row.words
        if kind == "words":
            return self.records.mentions(row, " ".join(value)) if row.words else None
        if kind == "printed":  # a reference number stands in the description as it is
            return bool(re.search(rf"(?<!\w){re.escape(value)}(?!\w)", row.memo, re.IGNORECASE)) if row.memo else None
        if kind == "day":
            return bool(value[0] <= row.day <= value[1])
        if kind == "amount":
            return _money_agrees(value.currency, row) and _fits(value, row.amount)
        if kind == "currency":
            return _money_agrees(value, row)
        if kind in ("to", "from", "at", "party"):
            return self._involves(kind, value, row)
        if kind == "by":  # the account holder pays out and pays in at the counter; an incoming wire is somebody else's doing
            return None if row.inflow is None else not row.inflow or row.kind in ("cash_deposit", "check", "money_order")
        if kind == "country":
            return self._in_country(value, row)
        if kind == "cross":
            if row.country:
                return (row.country != "US") is value
            source, target = self.records.countries_of(row.source), self.records.countries_of(row.target)
            if not source or not target:  # a statement of a US account: the description may name a foreign place
                foreign = {"intl", "international", "foreign", "overseas"} & set(row.words) or any(w.upper() in _FOREIGN for w in row.words[-2:]) or any(re.search(rf"\b{re.escape(n)}\b", " ".join(row.words)) for n, c in COUNTRY_CODES.items() if c != "US" and len(n) > 3)
                return value if foreign and row.words else None
            return (source != target) is value
        if kind == "time":
            low, high, zone = value
            if row.minute is None:
                return None
            inside = bool(low <= row.minute <= high)
            if zone == self.records.zone:  # both in one zone, or neither says which
                return inside
            return True if inside and low == high and not zone else None  # the same minute, by a report that names no zone
        if kind == "part_of_day":
            if row.minute is None or self.records.zone not in ("",) and not self.records.zone.endswith("T"):
                return None  # the clock of the file is not the clock on the wall
            clear = {"morning": ((240, 720),), "afternoon": ((720, 1_020),), "evening": ((1_080, 1_320),), "night": ((1_260, 1_440), (0, 300))}[value]
            vague = {"morning": ((180, 720),), "afternoon": ((720, 1_110),), "evening": ((1_020, 1_440),), "night": ((1_140, 1_440), (0, 360))}[value]
            return True if any(a <= row.minute < b for a, b in clear) else None if any(a <= row.minute < b for a, b in vague) else False
        if kind == "one_month":
            first, last = self.records.first, self.records.last
            return True if first is not None and last is not None and (first.year, first.month) == (last.year, last.month) else None
        if kind == "edge_day":
            return row.day == (self.records.last if value == "last" else self.records.first)
        if kind == "given_back":
            party = self.records.party_of(row)
            earlier = [r for r in self.rows if r.inflow is not None and row.inflow is not None and r.inflow != row.inflow and r.amount >= row.amount and self._later(row, r) and self.records.party_of(r) == party]
            return bool(earlier) if party else None
        if kind == "to_a_bank":
            if row.inflow is not False or row.kind in ("cash_withdrawal", "atm_withdrawal", "check", "card", "fee"):
                return False
            return True if row.kind == "cash_out" or {"bank", "savings", "checking"} & set(row.words) else None
        if kind == "in_an_app":
            return True if row.kind in ("p2p", "cash_out", "cash_in") or (row.is_transfer and "cash_out" in self.records.printed_kinds) else None
        if kind == "place_is":
            if value == "atm":
                return row.kind == "atm_withdrawal" or "atm" in row.words
            return True if row.kind != "atm_withdrawal" or _BRANCH_WORDS & set(row.words) else None
        if kind == "party_is":
            return self._is_a(value[0], value[1], row)
        if kind == "both":
            answers = [self._test(c, row) for c in value]
            return False if False in answers else None if None in answers else True
        if kind == "check":  # a file that prints no numbers cannot say which check this was
            return None if self._without_number(row) else bool(row.check_number == value)
        if kind == "one_of":
            return any(all(self._test(c, row) for c in item) for item in value)
        if kind == "at_branch":
            if row.kind in ("cash_deposit", "cash_withdrawal") or (row.place and row.kind not in ("atm_withdrawal", "wire")):
                return True
            return False if row.kind in ("atm_withdrawal", "p2p", "ach", "card", "fee", "interest", "crypto") else None
        if kind == "not":
            inner = self._test(value, row)
            return None if inner is None else not inner
        return None

    def _all_of(self, conds: Iterable[Cond], row: Row) -> bool | None:
        answers = [self._test(c, row) for c in conds]
        return False if False in answers else None if None in answers else True

    def _involves(self, role: str, name: Name, row: Row) -> bool | None:
        if name.key.startswith("tx:"):
            return row.record_id == name.key[3:]
        if name.key == HOME:
            if role in ("at", "party"):
                return row.touches_home
            return (None if row.touches_home else False) if row.inflow is None else row.inflow == (role == "to")
        if name.key.startswith("memo:"):
            if not self.records.mentions(row, name.key):
                return False
            if name.unclear:
                return None
            return role in ("at", "party") or (None if row.inflow is None else row.inflow == (role == "from"))
        if name.key.startswith("bank:"):  # "from Seaboard Union Bank", "at Gulf Meridian Bank"
            sent, got = row.banks
            bank = name.key.removeprefix("bank:")
            return None if name.unclear or not (sent or got) else bank == (got if role == "to" else sent) if role in ("to", "from") else bank in (sent, got)
        side = row.target if role == "to" else row.source if role == "from" else row.source | row.target
        return None if name.unclear else name.key in side

    def _in_country(self, value: tuple[tuple[str, ...], str, bool], row: Row) -> bool | None:
        codes, side, outside = value
        if row.country:  # the other side's country, in a column of its own
            if side in ("to", "from") and row.inflow is not None and (side == "to") == row.inflow:
                return None if outside else False
            return (row.country in codes) is not outside
        keys = row.target if side == "to" else row.source if side == "from" else frozenset(k for k in row.source | row.target if k != HOME)
        found = self.records.countries_of(keys)
        if not found and row.inflow is not None and side in ("to", "from") and not outside and (side == "to") == row.inflow:
            return False  # it came in: it did not go to that country
        if not found and row.words and not outside:  # no column for countries, but the description may print one: "... FZE DUBAI AE"
            told = row.words[: row.words.index("|")] if "|" in row.words else row.words  # what follows is the bank's own word for the kind of transaction
            printed = " ".join(row.words)
            if any(re.search(rf"\b{re.escape(name)}\b", printed) for name, code in (*COUNTRY_CODES.items(), *_PRINTED_COUNTRIES) if code in codes) or any(code.lower() in told[-3:] for code in codes):
                return True
            return False if any(re.search(rf"\b{re.escape(name)}\b", printed) for name in (*(n for n in COUNTRY_CODES if len(n) > 3), *(n for n, _ in _PRINTED_COUNTRIES))) else None  # it prints another one
        return None if not found else not (found & set(codes)) if outside else bool(found & set(codes))

    def _is_a(self, wanted: str, side: str, row: Row) -> bool | None:
        """Whether the other side is a person or a company, by its type on file or by its name. Unsure is None."""
        party = self.records.party_of(row, side)
        if party is None or party == HOME:
            return None
        kind = self.records.party_types.get(party, "")
        if kind in ("PERSON", "BUSINESS"):
            return (kind == "PERSON") == (wanted == "person")
        name = " ".join(row.other) if row.other else self.records.display.get(party, party).lower()
        if self.records.is_company(name):
            return wanted == "company"
        return True if wanted == "person" and 2 <= len([w for w in name.split() if w.isalpha() or "-" in w or "'" in w]) <= 4 else None

    def _mask(self, cond: Cond) -> tuple[int, int]:
        """Rows that meet a condition, and rows that might, as bits."""
        if cond.kind == "rel":
            return self._relative(cond.value)
        if cond.kind == "order":
            return self._in_order(cond.value)
        if cond.kind == "there_are":  # "in addition to the checks": there are some
            return (self.everything, 0) if all(any(self._select((*g.conds, *m))[0] for m in g.meanings) and (g.number is None or any(self._select((*g.conds, *m))[0].bit_count() == g.number for m in g.meanings)) for g in cond.value) else (0, self.everything)
        if cond.kind == "none_of":  # "apart from the wires and their fees"
            sure, unsure = self._select(cond.value)
            if not sure:
                return 0, self.everything  # there is nothing of the kind to leave out
            return self.everything & ~(sure | unsure), unsure
        known = self._masks.get(cond)
        if known is None:
            yes = maybe = 0
            for index, row in enumerate(self.rows):
                answer = self._test(cond, row)
                if answer:
                    yes |= 1 << index
                elif answer is None:
                    maybe |= 1 << index
            known = self._masks[cond] = (yes, maybe)
        return known

    def _relative(self, rel: Rel) -> tuple[int, int]:
        about = rel.anchor.group if isinstance(rel.anchor, Claim) else rel.anchor
        if isinstance(about, Group) and about.quant in ("every", "no", "any", "most", "half", "nearly", "but"):
            return 0, self.everything  # "within a day of each transfer": it would have to hold for every one of them
        anchors = self.before or self.event if rel.anchor is None else self._event_rows(rel.anchor)
        if rel.anchor is not None:
            self.event = anchors  # "Following a deposit on September 6, withdrawals over the next two days": counted from the deposit
        if not anchors:
            return 0, self.everything
        if rel.unit == "day" and rel.low == rel.high != 0 and len({a.day for a in anchors}) > 1 and getattr(rel.anchor.group if isinstance(rel.anchor, Claim) else rel.anchor, "number", None):
            # "one day after the first three credits": counted from the last of them, not from any
            anchors = ((max if rel.low > 0 else min)(anchors, key=lambda r: r.day),)
        if rel.anchor is None and self.told and anchors == self.told and len({a.day for a in anchors}) > 1:
            # "Two days later", after a sentence about several days: counted from the last of them
            edge = (max if rel.high > 0 else min)(a.day for a in anchors)
            anchors = tuple(a for a in anchors if a.day == edge)
        yes = maybe = 0
        if isinstance(about, Group) and rel.unit == "day" and re.search(r"\b(?:most recent|previous|preceding)\b", self.flat[about.start : max(about.head[1], about.start)], re.IGNORECASE):
            # "Every wire was sent within two days of the most recent cash deposit": of the last one before that wire
            every = [r for m in about.meanings for r in self._rows_of(self._select((*about.conds, *m))[0])]
            for index, row in enumerate(self.rows):
                earlier = [a.day for a in every if a is not row and a.day <= row.day]
                if earlier and max(0, rel.low) <= (row.day - max(earlier)).days <= rel.high:
                    yes |= 1 << index
            return yes, 0
        days = {a.day for a in anchors}
        of_each = rel.unit == "day" and rel.low < rel.high and len(days) > 1  # "within two days of the August 12 and August 13 deposits"
        for index, row in enumerate(self.rows):
            if of_each and any(rel.low <= (row.day - d).days <= rel.high for d in days):
                if all(rel.low <= (row.day - d).days <= rel.high for d in days):
                    yes |= 1 << index
                else:
                    maybe |= 1 << index
            if of_each:
                continue
            for anchor in anchors:
                if anchor is row:
                    continue
                if rel.unit == "order":  # before or after, by the order in the file
                    gap = (row.day - anchor.day).days
                    ahead = index - self.rows.index(anchor)
                    if (rel.low <= gap <= rel.high) and (ahead > 0 if rel.high > 0 else ahead < 0):
                        yes |= 1 << index
                    continue
                if rel.unit == "minute":
                    if row.minute is None or anchor.minute is None:
                        if 0 <= (row.day - anchor.day).days <= 1:
                            maybe |= 1 << index
                        continue
                    gap = (row.day - anchor.day).days * 1_440 + row.minute - anchor.minute
                else:
                    gap = (row.day - anchor.day).days
                if rel.low <= gap <= rel.high:
                    yes |= 1 << index
        return yes, maybe & ~yes

    def _later(self, row: Row, other: Row, *, by_clock: bool = False) -> bool | None:
        """Whether one row came after another. Within a day without times, the order in the file; None when that is not enough."""
        if row.day != other.day:
            return row.day > other.day
        if row.minute is not None and other.minute is not None and row.minute != other.minute:
            return row.minute > other.minute
        return True if not by_clock and self.rows.index(row) > self.rows.index(other) else None

    def _in_order(self, way: str) -> tuple[int, int]:
        """Rows that came "then", "before that" or "that same day", counted from what the clause before was about."""
        if not self.before:
            return 0, self.everything
        yes = maybe = 0
        for index, row in enumerate(self.rows):
            if way == "same day":
                yes |= (1 << index) if all(row.day == a.day for a in self.before) else 0
                continue
            answers = {self._later(a, row) if way == "before" else self._later(row, a, by_clock=way == "later that day") for a in self.before if a is not row}
            if not answers or row in self.before:
                continue
            if answers == {True}:
                yes |= 1 << index
            elif answers != {False}:
                maybe |= 1 << index
        return yes, maybe

    def _event_rows(self, anchor: Any) -> tuple[Row, ...]:
        if isinstance(anchor, tuple):  # "after the wire and its fee"
            parts = [self._event_rows(part) for part in anchor]
            return tuple(r for part in parts for r in part) if all(parts) else ()
        if isinstance(anchor, Claim):
            keep = self.before, set(self.used)
            finding = self.claim(anchor)
            self.before, self.used = keep
            return finding.rows if finding.truth else ()
        for meaning in anchor.meanings:
            rows = self._denoted(anchor, meaning)
            if rows:
                return tuple(rows)
        return ()

    def _select(self, conds: Iterable[Cond]) -> tuple[int, int]:
        yes, possible = self.everything, self.everything
        for cond in sorted(conds, key=lambda c: c.kind == "rel" and c.value.anchor is None):  # an event before what is counted from it
            sure, maybe = self._mask(cond)
            yes &= sure
            possible &= sure | maybe
        return yes, possible & ~yes

    def _covered(self, conds: Iterable[Cond]) -> bool:
        """Whether the file reaches the dates a claim speaks about."""
        return all(self.records.covers(*c.value) for c in conds if c.kind == "day")

    # ── problems ──

    def _problem(self, code: str, start: int, end: int, found: str, rows: Iterable[Row] = ()) -> Problem:
        said = re.sub(r"\s+", " ", self.flat[start:end]).strip(" ,;:")
        return Problem(code, start, end, said, found, tuple(r.record_id for r in rows))

    def _when(self, conds: Iterable[Cond]) -> str:
        spans = [c.value for c in conds if c.kind == "day" and c.value[0] != date.min and c.value[1] != date.max]
        if not spans:
            return ""
        first, last = max(s[0] for s in spans), min(s[1] for s in spans)
        if first == last:
            return f" on {say_day(first)}"
        if first.day == 1 and (first.year, first.month) == (last.year, last.month) and last.day >= 28:
            return f" in {first:%B %Y}"
        return f" from {say_day(first)} to {say_day(last)}" if first < last else ""

    def _missing(self, conds: Sequence[Cond], label: str, where: tuple[int, int], among: int | None = None) -> _Finding:
        """No row meets all the conditions: find the one that is off, and say what the records show instead."""
        fees = self.records.fees_apart and any(c.kind == "method" and c.value == frozenset({"fee"}) for c in conds)
        if fees or self._select(conds)[1]:
            return _UNKNOWN  # the file keeps fees apart, or some rows do not say enough to rule it out
        stated = [c for c in conds if c.start >= 0]
        turned = [replace(c, kind={"to": "from", "from": "to"}[c.kind]) if c.kind in ("to", "from") else replace(c, value=not c.value) if c.kind == "way" else c for c in conds]
        sided = next((c for c in stated if c.kind in ("to", "from", "way")), None)
        if sided is not None and self._covered(conds) and any(c.kind == "amount" or (c.kind in ("to", "from") and c.value.key != HOME) for c in conds):
            opposite = self._select(turned)[0] & (among if among is not None else self.everything)
            if opposite:
                return _Finding(False, (), (self._explain(sided, self._rows_of(opposite), conds, label),))
        best: tuple[int, int, Cond, list[Row]] | None = None
        order = ("amount", "way", "at", "to", "from", "party", "method", "day", "rel", "words", "country", "currency", "time", "check", "one_of", "at_branch", "cross", "order", "place_is", "both", "party_is")
        for cond in stated:
            if cond.kind not in order:
                continue
            # "At the Marlow Avenue branch" is asked in two ways, and it is one thing that is off.
            yes, _ = self._select(c for c in conds if c is not cond and not (cond.kind in _PLACES and c.kind in _PLACES and c.start < cond.end and cond.start < c.end))
            if among is not None:
                yes &= among
            rows = self._rows_of(yes)
            if rows:
                rank = (order.index(cond.kind) if cond.kind != "way" or not any(c.kind in ("to", "from") for c in stated) else 3, len(rows))
                if best is None or rank < best[:2]:
                    best = (*rank, cond, rows)
        if best is not None and (best[2].kind != "day" or self._covered(conds) or len(best[3]) == 1):
            return _Finding(False, (), (self._explain(best[2], best[3], conds, label),))
        if not self._covered(conds):
            return _UNKNOWN
        if best is None:
            known = [c for c in conds if c.kind in ("way", "method", "to", "from", "at", "party", "words", "country", "amount")]
            shown = f"Your records have no {label}{self._amount_words(conds)}{self._where_words(conds)}{self._when(conds)}."
            return _Finding(False, (), (self._problem("NOT_IN_RECORDS", *where, shown),)) if known else _UNKNOWN
        return _UNKNOWN

    def _where_words(self, conds: Sequence[Cond], but: Cond | None = None) -> str:
        """ "at Fenwick Street", so that "your records have no cash on March 17" is not said of the whole account."""
        place = next((c for c in conds if c.kind in _PLACES and 0 <= c.start < c.end and c is not but), None)
        said = _the_name_in(self.flat[place.start : place.end]) if place is not None else ""
        return f" {said if said.startswith(('at ', 'in ')) else f'at {said}'}" if said else ""

    def _with_whom(self, conds: Iterable[Cond]) -> str:
        """ "to Oskarsen Trading", so that "your records show 4 wires" is not said of all the wires."""
        cond = next((c for c in conds if c.kind in ("to", "from", "party") and c.value.key != HOME and 0 <= c.start < c.end), None)
        said = re.sub(r"^(?:to|from|with|by)\s+", "", _the_name_in(self.flat[cond.start : cond.end])) if cond is not None else ""
        return f" {'with' if cond.kind == 'party' else cond.kind} {said}" if cond is not None and said else ""

    @staticmethod
    def _amount_words(conds: Iterable[Cond]) -> str:
        return next((f" of {say_money(c.value.amount, c.value.currency)}" for c in conds if c.kind == "amount" and not c.value.bound), "")

    def _explain(self, cond: Cond, rows: list[Row], conds: Sequence[Cond], label: str) -> Problem:
        others = [c for c in conds if c is not cond]
        when, tail = self._when(others), say_rows(rows)
        shown = "; ".join(f"{say_money(r.amount, r.currency)} on {say_day(r.day)}" for r in rows[:4]) + ("; ..." if len(rows) > 4 else "")
        code = _WHAT_CODES.get(cond.kind, "DIFFERS")
        if cond.kind == "amount":
            amounts = ", ".join(say_money(r.amount, r.currency) for r in rows[:4]) + (", ..." if len(rows) > 4 else "")
            found = f"Your records show {say_count(len(rows), label)}{when}, for {amounts}{tail}."
        elif cond.kind in ("day", "rel") and self._select([*others, cond])[0]:
            found = f"Your records show others as well: {shown}{tail}."
        elif cond.kind in ("day", "rel"):
            found = f"Your records have no {label}{self._amount_words(others)}{self._where_words(others)}{self._when([cond]) or ' then'}. They show {'one' if len(rows) == 1 else len(rows)}: {shown}{tail}."
        elif cond.kind in ("at", "both"):
            places = sorted({" ".join(r.place or r.other).title() for r in rows if r.place or r.other})
            found = f"Your records show {'it' if len(rows) == 1 else 'them'} at {', '.join(places[:4])}{tail}." if places else f"Your records do not name this place{tail}."
        elif cond.kind == "way" or (cond.kind in ("to", "from") and all(self._test(replace(cond, kind="party"), r) for r in rows)):
            code = "DIRECTION_REVERSED"
            who = {self._other_side(r) for r in rows} - {""}
            other = next(iter(who)) if len(who) == 1 else "the other side"
            home = self.records.display[HOME]
            direction = f"from {other} to {home}" if rows[0].inflow else f"from {home} to {other}"
            found = f"In your records this money went the other way, {direction}{tail}."
        elif cond.kind in ("to", "from", "party"):
            names = sorted({self._other_side(r) for r in rows} - {""})
            found = f"Your records show {'it' if len(rows) == 1 else 'them'} with {', '.join(names[:3]) or 'nobody named'}{tail}."
        elif cond.kind in ("method", "words", "at_branch", "transfer", "labelled", "place_is", "not", "none_of"):
            seen = Counter(KIND_LABELS[r.kind] for r in rows)
            found = f"Your records show {' and '.join(say_count(n, k) for k, n in seen.most_common(3))} instead{tail}."
        elif cond.kind in ("country", "cross"):
            places = sorted({country_name(c) for r in rows for c in self.records.countries_of(frozenset(k for k in r.source | r.target if k != HOME))})
            found = f"Your records give {' and '.join(places)}{tail}." if places else f"Your records show {'it' if len(rows) == 1 else 'them'} with {', '.join(sorted({self._other_side(r) for r in rows} - {''})[:3]) or 'nobody named'}{tail}."
        elif cond.kind == "currency":
            found = f"In your records the currency is {', '.join(sorted({r.currency for r in rows}))}{tail}."
        elif cond.kind == "time":
            zone = f" {self.records.zone}" if self.records.zone else ""
            clock = ", ".join(f"{(r.minute or 0) // 60:02d}:{(r.minute or 0) % 60:02d}{zone}" for r in rows[:4])
            found = f"In your records the time is {clock}{tail}."
        elif cond.kind == "party_is":
            names = sorted({self._other_side(r) for r in rows} - {""})
            found = f"Your records show {'it' if len(rows) == 1 else 'them'} with {', '.join(names[:3]) or 'nobody named'}{tail}."
        elif cond.kind == "order":
            before = self.before[0] if self.before else None
            against = f", and {say_money(before.amount, before.currency)} on {say_day(before.day)}{say_rows([before])}" if before is not None else ""
            found = f"In your records the order is different: {shown}{tail}{against}."
        else:
            found = f"Your records show {shown}{tail}."
        return self._problem(code, cond.start, cond.end, found, rows[:50])

    def _other_side(self, row: Row) -> str:
        if row.other:
            return " ".join(row.other).title()
        return next((self.records.display.get(k, k) for k in sorted(row.source | row.target) if k != HOME and k.startswith("party:")), "")

    # ── sets of rows ──

    def _picked(self, group: Group, rows: list[Row]) -> list[Row]:
        size = group.number or 1
        if group.pick in ("largest", "smallest"):
            ordered = sorted(rows, key=lambda r: r.amount, reverse=group.pick == "largest")
            edge = ordered[min(size, len(ordered)) - 1].amount
            return [r for r in ordered if (r.amount >= edge if group.pick == "largest" else r.amount <= edge)] if size == 1 else ordered[:size]
        if group.pick == "nth":
            return rows[size - 1 : size]
        ordered = rows if group.pick == "first" else rows[::-1]
        if size > 1:
            return sorted(ordered[:size], key=rows.index)
        return [r for r in ordered if r.day == ordered[0].day and r.minute == ordered[0].minute] if ordered[0].minute is not None else ordered[:1]

    @staticmethod
    def _apart(group: Group, named: Sequence[Cond]) -> tuple[Cond, ...]:
        """What a comma sets apart from the noun: "the last wire, sent on June 6"."""
        return tuple(c for c in named if 0 <= group.comma < c.start)

    def _told_of_pick(self, group: Group, named: Sequence[Cond]) -> tuple[tuple[Cond, ...], tuple[Cond, ...]]:
        """Split what chooses from what describes: "the smallest wire, in the amount of $23,500", "the last one, sent on June 6".

        The amount there says how large the smallest one is. Were it used to choose, the smallest of the
        $23,500 wires would always be $23,500, and the sentence could never be wrong. The same holds for
        anything after a comma.
        """
        if not group.pick:
            return tuple(named), ()
        apart = self._apart(group, named)
        told = tuple(c for c in named if c in apart or (c.kind == "amount" and not c.value.bound and (group.pick in ("largest", "smallest") or c.start >= group.head[1] >= 0)))
        return tuple(c for c in named if c not in told), told

    @staticmethod
    def _apart_from_the_rest(group: Group) -> tuple[Cond, ...]:
        """The conditions of a set without those that a comma sets apart: "the first two, sent on June 28", are not the first two of those sent."""
        return tuple(c for c in group.conds if not 0 <= group.comma <= c.start)

    def _holds(self, conds: Iterable[Cond], rows: Iterable[Row]) -> bool:
        kept = [self._mask(c)[0] for c in conds]
        return all(yes >> self.rows.index(r) & 1 for r in rows for yes in kept)

    def _loose(self, group: Group, named: Sequence[Cond]) -> bool:
        """Whether "all of the wires, which were sent to Delmar," would only be true of the wires that were.

        After a comma the words speak of all of them. A set that some of them do not fit may still be the one
        that was meant, so this does not make the sentence false; it only keeps it from being confirmed.
        """
        apart = self._apart(group, named)
        if not apart or group.quant not in ("whole", "every", "only", "the") or (group.quant == "the" and not group.plural):
            return False
        yes, maybe = self._select(c for c in named if c not in apart)
        return bool(maybe) or not self._holds(apart, self._rows_of(yes))

    def _denoted(self, group: Group, meaning: Sequence[Cond], *, among: Sequence[Row] | None = None) -> list[Row] | None:
        """The rows a phrase such as "the $28,500 wire to Delmar" stands for. None when that is not certain."""
        choosing, told_of_it = self._told_of_pick(group, (*group.conds, *meaning))
        yes, maybe = self._select(choosing)
        if maybe:
            return None
        rows = [r for r in self._rows_of(yes) if among is None or r in among]
        if group.pick and group.whole is not None and len(rows) != group.whole:
            return None
        if group.pick and rows:
            rows = self._picked(group, rows)
            if not self._holds(told_of_it, rows):
                return None
        if not group.pick and self._loose(group, (*group.conds, *meaning)):
            return None
        followed = next((c for c in choosing if c.kind == "rel" and c.value.unit == "order" and c.value.anchor is not None and c.value.high > 0), None)
        if followed is not None and group.quant == "the" and group.number is not None and not group.pick and len(rows) > group.number:
            rows = rows[: group.number]  # "the two withdrawals that followed the wire" are the next two
        if group.number is not None and group.pick != "nth" and len(rows) != group.number:
            return None
        if rows and (group.bits.measures or group.bits.lists):  # "two rent debits, $4,800.00 combined": what is said in passing must hold too
            named_all = not (group.quant in ("bare", "count") and group.bits.lists)  # "cash deposits of $9,400 on March 11 and $9,650 on March 12" are those two
            told = self._describe(Claim("rows", group.start, group.end, group), group, rows, (*group.conds, *meaning), group.bits.measures, group.bits.lists, group.label, universal=named_all)
            if told.truth is not True:
                return None
            if not named_all:
                rows = list(told.rows)
        return rows

    def claim(self, claim: Claim) -> _Finding:
        """Compare one claim. Rows it was about are remembered for "the following day" and "it"."""
        sources = [c for c in claim.scope.conds if c.kind == "from"]
        if any(c.value.key == HOME for c in sources) and any(c.value.key != HOME and _OWN_ACCOUNT_RE.search(self.flat[c.start : c.end]) for c in sources):
            # "The customer transferred $25,000 from savings": moved by the customer, and out of the customer's other account
            claim = replace(claim, scope=replace(claim.scope, conds=tuple(c for c in claim.scope.conds if c.kind != "from" or c.value.key != HOME)))
        reads = _READS.get(claim.form, "")
        if (claim.scope.conds and "c" not in reads) or (claim.scope.measures and "m" not in reads) or (claim.scope.lists and "l" not in reads):
            return _UNKNOWN
        finding = {
            "rows": self._claim_rows, "money": self._claim_money, "same": self._claim_same, "share": self._claim_share, "more": self._claim_more, "balance": self._claim_balance,
            "overdrawn": self._claim_overdrawn, "located": self._claim_located, "all": self._claim_all, "followed": self._claim_followed, "then": self._claim_then, "together": self._claim_together, "edge_is": self._claim_edge_is, "role_located": self._claim_role_located, "only_party": self._claim_only_party, "beyond": self._claim_beyond, "parts": self._claim_parts, "owns": self._claim_owns, "identity": self._claim_identity, "jurisdictions": self._claim_jurisdictions, "timeframe": self._claim_timeframe, "only_parties": self._claim_only_parties, "extreme_balance": self._claim_extreme_balance,
            "balance_move": self._claim_balance_move, "near": self._claim_near, "difference": self._claim_difference, "net": self._claim_net, "each_with": self._claim_each_with, "made_of": self._claim_made_of,
        }[claim.form](claim)
        if finding.truth and claim.form in ("rows", "money") and (absent := self._named_in_vain(claim, finding.rows)) is not None:
            finding = absent
        if claim.loose and finding.truth:
            finding = replace(finding, truth=None)  # true at some time, and the sentence opened with "In May 2025,"
        if finding.truth and claim.form in ("rows", "money") and finding.rows:
            self.sums.append((_sum(finding.rows), finding.rows[0].currency))
        if finding.rows and claim.form not in _NOT_EVENTS:
            self.before = finding.rows
            self.used.update(r.record_id for r in finding.rows)
        return finding

    def _named_in_vain(self, claim: Claim, rows: Sequence[Row]) -> _Finding | None:
        """ "Wires went to Trevane and Solway": each of them has to have got one."""
        said = [*claim.scope.conds, *(claim.group.conds if claim.group is not None else ())]
        for cond in said:
            if " or " in f" {self.flat[cond.start : cond.end].lower()} ":
                continue
            if cond.kind == "one_of" and all(c.kind in ("to", "from", "at", "party") for item in cond.value for c in item):
                for item in cond.value:
                    if any(isinstance(c.value, Name) and c.value.unclear for c in item):
                        return _UNKNOWN
                    if not any(self._holds(item, [r]) for r in rows):
                        who = next((c.value.label for c in item if isinstance(c.value, Name)), "one of them")
                        return _Finding(False, (), (self._problem("PARTY_DIFFERS", cond.start, cond.end, f"Your records show nothing of the kind with {who}{say_rows(rows)}.", rows),))
            if cond.kind == "country" and not cond.value[2] and len(cond.value[0]) > 1:
                for code in cond.value[0]:
                    answers = [self._in_country(((code,), cond.value[1], False), r) for r in rows]
                    if True not in answers:
                        found = f"Your records show nothing of the kind with {country_name(code)}{say_rows(rows)}."
                        return _UNKNOWN if None in answers else _Finding(False, (), (self._problem("PLACE_DIFFERS", cond.start, cond.end, found, rows),))
        return None

    def _common_total(self, claim: Claim) -> tuple[Claim, Measure] | None:
        """The total at the end of a list of sets, and the list without it: "three payments and one wire, for a total of $12,800"."""
        sets: list[Claim] = list(claim.other)
        if claim.group is not None or len(sets) < 2 or any(c.form != "rows" or c.group is None or c.group.quant not in ("a", "count") for c in sets):
            return None
        groups = [c.group for c in sets if c.group is not None]
        if any(self.flat[a.end : b.start].strip() not in (",", "and", ", and") for a, b in pairwise(groups)):
            return None
        told = [[m for m in (*g.bits.measures, *c.scope.measures) if m.role == "total"] for g, c in zip(groups, sets, strict=True)]
        if any(told[:-1]) or len(told[-1]) != 1 or told[-1][0].value.bound:
            return None
        total, last, group = told[-1][0], sets[-1], groups[-1]
        bare = replace(last, group=replace(group, bits=replace(group.bits, measures=tuple(m for m in group.bits.measures if m is not total))), scope=replace(last.scope, measures=tuple(m for m in last.scope.measures if m is not total)))
        return replace(claim, form="together", value=total.value, other=(*sets[:-1], bare)), total

    def _said_of_the_sum(self, sets: Sequence[Claim]) -> _Finding | None:
        """ "The $9,500 deposited on February 8 and the $9,200 deposited on February 9 brought $18,700 into the account": both together did."""
        shared = [m for m in sets[0].scope.measures if all(m in c.scope.measures for c in sets)]
        if len(sets) < 2 or not any(m.role == "total" for m in shared) or any(m.role not in ("total", "days", "consecutive") for m in shared):
            return None
        found = [self.claim(replace(c, scope=replace(c.scope, measures=tuple(m for m in c.scope.measures if m not in shared)))) for c in sets]
        rows = [r for f in found for r in f.rows]
        if not all(f.truth is True for f in found) or len({r.record_id for r in rows}) != len(rows):
            return None
        label = sets[0].group.label if sets[0].group is not None else "transaction"
        answers = [self._measured(m, rows, (), label, "") for m in shared]
        problems = tuple(a for a in answers if isinstance(a, Problem))
        return _Finding(False, (), problems) if problems else _Finding(True, tuple(rows), counted=True) if all(a is True for a in answers) else _UNKNOWN

    def _leaves_out(self, sets: Sequence[Claim]) -> bool:
        """ "Apart from the wires, the account shows two checks and one deposit": whether there was something else besides."""
        groups = [c.group for c in sets if c.form == "rows" and c.group is not None]
        apart = [c for g in groups for c in g.conds if c.kind in ("none_of", "there_are") and self.flat[c.start :].lower().startswith(("apart from", "aside from", "other than", "except", "excluding", "besides"))]
        if len(groups) < 2 or not apart:
            return False
        told = 0
        for cond in apart:
            if cond.kind == "none_of":
                told |= self._select(cond.value)[0]
            else:
                for g in cond.value:
                    told |= max((self._select((*g.conds, *m))[0] for m in g.meanings), default=0)
        for c, g in ((c, c.group) for c in sets if c.group is not None):
            told |= max((self._select((*(x for x in g.conds if x not in apart), *m, *c.scope.conds))[0] for m in g.meanings), default=0)
        ways = {c.value if c.kind == "way" else c.kind == "to" for x in sets for c in x.scope.conds if c.kind == "way" or (c.kind in ("to", "from") and c.value.key == HOME)}
        days = [c for c in groups[0].conds if c.kind == "day"]
        around = self._select((*days, *((Cond("way", ways.pop(), 0, 0),) if len(ways) == 1 else ())))[0]
        return bool(around & ~told)

    def _claim_all(self, claim: Claim) -> _Finding:
        """ "Credits of $54,977.08 and debits of $50,287.42 were posted": the same is said of both."""
        if (common := self._common_total(claim)) is not None:
            of_all = self._claim_together(common[0])
            if of_all.truth is not False or not of_all.rows or self.claim(claim.other[-1]).truth is not True:
                return of_all
            last, at = claim.other[-1].group, common[1].start
            if last.number in (None, 1) or self.flat[:at].rstrip().endswith(",") or self.flat[at:].lower().startswith("for a"):
                return _UNKNOWN  # it fits the last set and reads as the total of all; "one wire and three payments totaling $8,300" is of the three
        if self._leaves_out(claim.other):
            return _UNKNOWN
        parts = [self.claim(c) for c in claim.other]
        wrong = [p for f in parts for p in f.problems]
        rows = tuple(dict.fromkeys(r for f in parts for r in f.rows))
        truth = False if any(f.truth is False for f in parts) else None if any(f.truth is None for f in parts) else True
        if truth is False and (of_them_together := self._said_of_the_sum(claim.other)) is not None:
            return of_them_together
        return _Finding(truth, rows if truth else (), tuple(wrong), counted=all(f.counted for c, f in zip(claim.other, parts, strict=True) if c.form not in _NOT_EVENTS))

    # ── "seven cash deposits totaling $62,200 were made to the account" ──

    def _claim_rows(self, claim: Claim) -> _Finding:
        """ "The three wires were sent to Germany" means the ones that went out, though a fourth came in."""
        group = claim.group
        assert group is not None
        if any(self._without_number(r) for r in self.rows):
            entries = [item for c in group.conds if c.kind == "one_of" for item in c.value] + [item for x in (*group.bits.lists, *claim.scope.lists) for item in x.items]
            if any(c.kind == "check" for c in (*group.conds, *(c for item in entries for c in item))):
                return _UNKNOWN  # the file prints no number for some check, so it may be the one meant
        told_before, self.subject = self.subject, (group.start, group.whole)
        if group.whole is not None and told_before == self.subject and len(self.before) == group.number and not claim.scope.lists and not group.bits.measures and not group.bits.lists:
            again = list(self.before)  # "two of the three wires came from Ellsfield and totaled $56,050": those two
            wide = self._describe(claim, group, again, (*group.conds, *claim.scope.conds), claim.scope.measures, (), group.label, universal=True)
            return wide if self._holds(claim.scope.conds, again) else _UNKNOWN
        finding = self._rows_as_named(claim, group)
        sided = [c for m in (group.conds, *group.meanings) for c in m if c.kind in ("way", "to", "from")]
        if finding.truth or sided or group.mass or group.pick or group.quant not in ("the", "every") or not (group.plural or group.quant == "every"):
            return finding
        if not any(c.kind == "method" for m in (group.conds, *group.meanings) for c in m):
            return finding  # "all transactions" are all of them
        said = {c.value if c.kind == "way" else c.value.key == HOME if c.kind == "to" else c.value.key != HOME for c in claim.scope.conds if c.kind in ("way", "to", "from")}
        for way in (said if len(said) == 1 else () if said else (False, True)):
            one_way = self._rows_as_named(claim, replace(group, conds=(*group.conds, Cond("way", way))))
            if said and one_way.truth is not None:
                return one_way
            if one_way.truth:
                return one_way if group.number is not None else _UNKNOWN
            that_way = max(self._select((*group.conds, *m, Cond("way", way)))[0].bit_count() for m in group.meanings)
            if one_way.truth is False and group.number is not None and that_way == group.number and not any(p.code == "COUNT_DIFFERS" for p in one_way.problems):
                return one_way  # there are three that way, and these are what the sentence is wrong about
        return finding

    def _rows_as_named(self, claim: Claim, group: Group) -> _Finding:
        # "Transfers" may be money moved from an app to a bank. In a file without any, nobody can have meant that.
        meant = [m for m in group.meanings if not (len(m) == 1 and m[0].kind == "method" and m[0].value == frozenset({"cash_out"})) or self._select(m)[0]] or list(group.meanings)
        if group.label == "bank transfer" and len(meant) > 1:
            meant = meant[:1]  # the file has transfers to a bank, so these are they
        findings = [self._rows_with(claim, group, meaning) for meaning in meant]
        counted = next((f for f in findings if f.truth and f.counted), None)
        if counted is not None:
            return counted
        if all(f.truth for f in findings):
            return findings[0]
        if all(f.truth is False for f in findings):
            return findings[0]
        return _UNKNOWN

    def _rows_with(self, claim: Claim, group: Group, meaning: Sequence[Cond]) -> _Finding:
        named = (*group.conds, *meaning)
        scope = claim.scope.conds
        measures = (*group.bits.measures, *claim.scope.measures)
        lists = (*group.bits.lists, *claim.scope.lists)
        if group.bits.lists and group.plural and group.number is None and group.quant in ("the", "bare", "whole", "every") and group.comma < 0 and any(m.role in ("total", "average", "range", "count") for m in claim.scope.measures):
            days = [x for x in group.bits.lists if all(c.kind == "day" for item in x.items for c in item)]
            entries = tuple(item for x in days for item in x.items)
            if len(days) == 1 and all(self._select((*named, *item))[0] for item in entries):
                # "The cash deposits of March 17 and March 18 came to $19,300": the days say which deposits, and do not claim to be all there were
                named = (*named, Cond("one_of", entries, days[0].start, days[0].end))
                lists = tuple(x for x in lists if x is not days[0])
        if group.bits.average or claim.scope.average:  # "the deposits were $8,886 each on average"
            if not any(m.role in ("each", "total", "average") for m in measures):
                return _UNKNOWN
            measures = tuple(replace(m, role="average") if m.role in ("each", "total") else m for m in measures)
        if group.mass and group.quant not in ("mass", "no"):
            # "All of the cash was deposited at Elmwood" speaks of the cash that was deposited, not of cash taken out.
            ways = tuple(c for c in scope if c.kind == "way")
            if ways and any(c.kind == "way" and c.value != w.value for c in named for w in ways):
                return _UNKNOWN  # money that came in and was "sent on": no row can be both
            named, scope = (*named, *ways), tuple(c for c in scope if c.kind != "way")
        every = (*named, *scope)
        label = group.label
        chosen_yes, chosen_maybe = self._select(named)
        if not self._covered(every):
            # Dates the file does not reach: only a unique look-alike is worth a word.
            return self._missing(every, label, group.head) if not lists and group.quant in ("a", "the") and any(c.kind == "amount" for c in every) else _UNKNOWN

        quant, number = group.quant, group.number
        if group.quant == "those" and not self.before:
            self.impossible = True  # nothing came before that "the four wires" could point back to
            return _UNKNOWN
        if group.quant == "those":  # "those seven", "these two deposits": what the clause before was about
            known, _ = self._select((*named, *scope))
            again = [r for r in self.before if known >> self.rows.index(r) & 1]
            if number != len(self.before) or len(again) != len(self.before) or self.narrowed:
                return _UNKNOWN
            return self._describe(claim, group, again, every, measures, lists, label, universal=True)
        if group.pick:
            choosing, told_of_it = self._told_of_pick(group, named)
            chosen_yes, chosen_maybe = self._select(choosing)
            if chosen_maybe or not chosen_yes or self.narrowed:
                return _UNKNOWN if chosen_maybe or chosen_yes else self._missing(named, label, group.head)
            if group.whole is not None and chosen_yes.bit_count() != group.whole:
                among = self._rows_of(chosen_yes)
                return _Finding(False, (), (self._problem("COUNT_DIFFERS", group.start, group.head[1], f"Your records show {say_count(len(among), label)}{self._with_whom(named)}{self._when(named)}{say_rows(among)}.", among),))
            chosen = self._picked(group, self._rows_of(chosen_yes))
            if group.pick == "nth":
                number = None
            if group.pick in ("largest", "smallest") and not group.plural and number in (None, 1):
                # Two of the same size may both be "the largest deposit", but it is still one deposit: they are not added up.
                measures = tuple(replace(m, role="each") if m.role == "total" else m for m in measures)
            if (number is not None and len(chosen) < number) or not chosen:
                return _UNKNOWN
            differs = [r for r in chosen if not self._holds(told_of_it, [r])]
            if differs:  # "the first wire of $9,000" may also mean the first among those of $9,000
                plainly = group.pick in ("largest", "smallest") or any(c.kind != "amount" and not self._holds([c], differs) for c in self._apart(group, named))
                return self._disagree(differs, told_of_it, label, group) if plainly else _UNKNOWN
            inside = [r for r in chosen if all(self._mask(c)[0] >> self.rows.index(r) & 1 for c in scope)]
            if scope and (not inside or (number is not None and len(inside) < len(chosen))):  # "the first three were all made at Mill Street"
                return self._disagree([r for r in chosen if r not in inside], scope, label, group)
            if number is None and not group.plural and len(inside) < len(chosen):
                return _UNKNOWN  # two tie for the largest, and only one of them was made at Mill Street
            return self._describe(claim, group, inside if number is None else chosen, every, measures, lists, label, universal=number is not None)

        both_yes, both_maybe = self._select(every)
        if group.whole is not None and any(m.role == "split" for m in measures):  # "Four of the eight were made at Harbor View, two at Kingsley Ave ...": of the eight
            for split in (m for m in measures if m.role == "split"):
                answer = None if chosen_maybe else self._measured(split, self._rows_of(chosen_yes), every, label, self._when(named))
                if answer is not True:
                    return _Finding(False, (), (answer,)) if isinstance(answer, Problem) else _UNKNOWN
            measures = tuple(m for m in measures if m.role != "split")
        if group.whole is not None and not chosen_maybe and chosen_yes.bit_count() != group.whole:
            rows = self._rows_of(chosen_yes)
            return _Finding(False, (), (self._problem("COUNT_DIFFERS", group.start, group.head[1], f"Your records show {say_count(len(rows), label)}{self._with_whom(named)}{self._when(named)}{say_rows(rows)}.", rows),))

        if quant == "next":  # "the two that followed"
            ordered = self._rows_of(chosen_yes)
            last = max((self.rows.index(r) for r in self.before), default=-1)
            coming = [r for r in ordered if self.rows.index(r) > last][: number or 1]
            if chosen_maybe or last < 0 or self.narrowed or len(coming) != (number or 1) or not any(r in ordered for r in self.before):
                return _UNKNOWN
            outside = [r for r in coming if not self._holds(scope, [r])]
            return self._disagree(outside, scope, label, group) if outside else self._describe(claim, group, coming, every, measures, lists, label, universal=True)
        if quant == "rest":  # "Eight of the nine ..., while the remaining one ..."
            left = [r for r in self._rows_of(chosen_yes) if r not in self.before]
            if chosen_maybe or not self.before or not left or not all(chosen_yes >> self.rows.index(r) & 1 for r in self.before) or (number is not None and len(left) != number):
                return _UNKNOWN
            outside = [r for r in left if not self._holds(scope, [r])]
            return self._disagree(outside, scope, label, group) if outside else self._describe(claim, group, left, every, measures, lists, label, universal=True)
        if quant in ("most", "half", "nearly", "but"):
            return self._proportion(claim, group, chosen_yes, chosen_maybe, both_yes, measures, lists, label) if scope else _UNKNOWN
        if quant == "no other":
            if not any(c.kind == "day" and c.value[1] == date.max for c in (*group.conds, *claim.scope.conds)):
                return _UNKNOWN  # "no other cash deposits": other than which, an earlier sentence says
            quant = "no"  # "no further credits after September 13"
        if quant == "no":
            if (both_yes and self.narrowed) or self._impossible(every):
                return _UNKNOWN
            if both_yes:
                rows = self._rows_of(both_yes)
                limit = next((c for c in scope if c.kind == "amount"), None)
                return _Finding(False, (), (self._problem("NOT_NONE", group.start, limit.end if limit else group.head[1], f"Your records show {self._some(rows, label)}{self._when(every)}{say_rows(rows)}.", rows),))
            if not chosen_yes and any(c.kind == "amount" for c in scope):
                return _UNKNOWN  # "no cash deposit exceeded $10,000" of an account without cash deposits
            context = tuple(self._rows_of(chosen_yes)) or self.rows
            return _UNKNOWN if both_maybe or measures or lists else _Finding(True, context)

        if quant in ("the", "whole", "every", "only") and self._loose(group, named):
            return _UNKNOWN
        if quant in ("the", "whole", "every", "only") and not (quant == "the" and not group.plural and number is None):
            return self._universal(claim, group, named, scope, chosen_yes, chosen_maybe, both_yes, measures, lists, label)
        if quant == "the" or quant == "only":
            rows = self._rows_of(chosen_yes)
            if not rows:
                return _UNKNOWN if chosen_maybe else self._missing(named, label, group.head)
            fit = self._rows_of(both_yes)
            if not fit:
                return _UNKNOWN if both_maybe else self._disagree(rows, scope, label, group)
            if len(fit) < len(rows) or chosen_maybe:
                return _UNKNOWN  # "the $9,800 deposit" when there are several
            told = self._describe(claim, group, fit, every, measures, lists, label, universal=True)
            return replace(told, counted=told.counted or any(c.kind in ("amount", "day") for c in named))  # a figure picked it out

        rows = self._rows_of(both_yes)
        if quant in ("a", "another"):
            fresh = [r for r in rows if r.record_id not in self.used] if quant == "another" else rows
            if number is not None and number > 1:  # "a further four cash deposits" are four, not at least one
                return self._counted(claim, group, every, fresh, both_maybe, measures, lists, label)
            if fresh:
                return self._describe(claim, group, fresh if len(fresh) > 1 and (measures or lists) else fresh[:1] if len(fresh) > 1 else fresh, every, measures, lists, label, universal=False, options=fresh)
            # "A second wire of $28,000 followed on March 24": where it is instead is not a question of what it followed
            where = [c for c in every if c.kind != "order"]
            return _UNKNOWN if both_maybe or rows else self._missing(where if not self._select(where)[0] else every, label, group.head)
        if quant == "count" and number is not None and len(rows) > number and lists and all(c.kind == "day" for x in lists for item in x.items for c in item) and not self.narrowed:
            on_those_days = [r for r in rows if any(self._holds(item, [r]) for x in lists for item in x.items)]
            rows = on_those_days or rows  # "two wires totaling $235,000 on August 21 and 22": the wires of those two days
        if quant == "count":
            return self._counted(claim, group, every, rows, both_maybe, measures, lists, label)
        if quant == "any":
            return _UNKNOWN
        # A bare plural or a substance: "wires were sent on ...", "cash was deposited ..."
        if not rows:
            return _UNKNOWN if both_maybe else self._missing(every, label, group.head)
        if both_maybe and (measures or lists):
            return _UNKNOWN
        if quant == "bare" and group.plural and len(rows) < 2 and not lists:
            return _UNKNOWN
        return self._describe(claim, group, rows, every, measures, lists, label, universal=False)

    def _some(self, rows: Sequence[Row], label: str) -> str:
        listed = ", ".join(say_money(r.amount, r.currency) for r in rows[:4]) + (", ..." if len(rows) > 4 else "")
        return f"{say_count(len(rows), label)}, for {listed}"

    @staticmethod
    def _impossible(conds: Iterable[Cond]) -> bool:
        """Whether no transaction could meet these conditions, whatever the records say.

        "No cash withdrawals were made to the account" would then be true of any account, and mean nothing.
        """
        conds = tuple(conds)
        named = {c.kind for c in conds if c.kind in ("to", "from") and c.value.key != HOME and not c.value.key.startswith("tx:")}
        ways = {c.value if c.kind == "way" else c.kind == "to" for c in conds if c.kind == "way" or (c.kind in ("to", "from") and c.value.key == HOME)}
        if ways and len(named) == 1:  # "received" and "to Norvane": it came in, and it went to somebody else
            ways |= {"from" in named}
        kinds = [c.value for c in conds if c.kind == "method"]
        return len(ways) > 1 or (len(kinds) > 1 and not frozenset.intersection(*kinds))

    def _proportion(self, claim: Claim, group: Group, chosen_yes: int, chosen_maybe: int, both_yes: int, measures: Sequence[Measure], lists: Sequence[Items], label: str) -> _Finding:
        """ "Most of the cash", "half of the wires", "all but one of the deposits"."""
        rows, fit = self._rows_of(chosen_yes), self._rows_of(both_yes)
        if chosen_maybe or not rows or self.narrowed or measures or lists or len({r.currency for r in rows}) > 1:
            return _UNKNOWN
        rest = [r for r in rows if r not in fit]
        if group.quant == "but":
            agrees: bool | None = len(rest) == group.number
        else:
            share = _sum(fit) / _sum(rows) if group.mass else Decimal(len(fit)) / len(rows)
            if group.quant == "most":
                agrees = share > Decimal("0.5")
            elif group.quant == "half":
                agrees = abs(share - Decimal("0.5")) <= (Decimal("0.01") if group.mass else 0)
            else:  # "nearly all": how near is a matter of taste, so only the clear cases are settled
                agrees = True if Decimal("0.85") <= share < 1 else False if share < Decimal("0.6") else None
        if agrees is None:
            return _UNKNOWN
        if agrees:
            return _Finding(True, tuple(fit or rows), counted=group.quant == "but")
        found = (f"In your records that is {say_money(_sum(fit), rows[0].currency)} of {say_money(_sum(rows), rows[0].currency)}{say_rows(fit)}." if group.mass
                 else f"In your records that is {len(fit)} of {say_count(len(rows), label)}{say_rows(fit)}.")
        return _Finding(False, (), (self._problem("SHARE_DIFFERS", group.start, group.head[1], found, fit or rows),))

    def _disagree(self, rows: Sequence[Row], scope: Sequence[Cond], label: str, group: Group) -> _Finding:
        """The rows meant are clear, but what is said about them is not true of them."""
        for cond in scope:
            sure, maybe = self._mask(cond)
            wrong = [r for r in rows if not (sure | maybe) >> self.rows.index(r) & 1]
            if wrong and cond.start >= 0 and (cond.kind in _WHAT_CODES):
                return _Finding(False, (), (self._explain(cond, wrong, [c for c in group.conds if c.kind != cond.kind], label),))
        return _UNKNOWN

    def _universal(self, claim: Claim, group: Group, named: Sequence[Cond], scope: Sequence[Cond], chosen_yes: int, chosen_maybe: int, both_yes: int,
                   measures: Sequence[Measure], lists: Sequence[Items], label: str) -> _Finding:
        rows = self._rows_of(chosen_yes)
        if not rows:
            return _UNKNOWN if chosen_maybe else self._missing(named, label, group.head)
        if chosen_maybe or (self.narrowed and not (group.number is not None and len(rows) < group.number)):
            return _UNKNOWN
        number = group.number
        if number is not None and number < len(rows) and group.quant == "the" and any(c.kind == "rel" and c.value.unit == "order" and c.value.anchor is not None and c.value.high > 0 for c in named):
            rows = rows[:number]  # "the two withdrawals that followed the wire" are the next two
        if group.quant == "only":  # "In May, the only wire went to X": the only one in May. "The only wire over $30,000 went to X": not the only one over $30,000 that went to X
            rows = self._rows_of(self._select((*named, *(c for c in scope if 0 <= c.start < group.start)))[0]) or rows
        if number is not None and len(rows) != number:
            if group.quant not in ("every", "only") and both_yes.bit_count() == number:
                rows = self._rows_of(both_yes)
            elif group.quant == "the" and number < len(rows):
                return _UNKNOWN  # "the two wires" may mean two that were named before
            else:
                found = f"Your records show {say_count(len(rows), label)}{self._with_whom(named)}{self._when(named)}{say_rows(rows)}."
                return _Finding(False, (), (self._problem("COUNT_DIFFERS", group.start, group.head[1], found, rows),))
        outside = [r for r in rows if not both_yes >> self.rows.index(r) & 1]
        if outside and group.quant == "whole" and len(outside) < len(rows):
            return _UNKNOWN  # "the cash" may mean the cash spoken of before; that some of it fits is not enough
        if outside:
            return self._disagree(outside, scope, label, group)
        return self._describe(claim, group, rows, (*named, *scope), measures, lists, label, universal=True)

    def _counted(self, claim: Claim, group: Group, every: Sequence[Cond], rows: list[Row], maybe: int, measures: Sequence[Measure], lists: Sequence[Items], label: str) -> _Finding:
        number = group.number
        assert number is not None
        each = [m for m in measures if m.role == "each" or (m.role in ("range", "within", "bracket") and group.whole is not None)]

        def described(row: Row, measure: Measure) -> bool:
            if measure.role == "each":
                return _money_agrees(measure.value.currency, row) and _fits(measure.value, row.amount)
            low, high = measure.value
            return bool(_money_agrees(low.currency, row) and low.amount <= row.amount <= high.amount)

        fitting = [r for r in rows if all(described(r, m) for m in each)]
        enough = group.bound in ("at_least", "over") and _NumberBounds[group.bound](number, len(fitting))  # "at least one deposit was over $9,000": not all of them
        if each and (len(fitting) == number or enough):
            rows, measures = fitting, [m for m in measures if m.role != "each"]  # the ends of a range are still checked
        agrees = _NumberBounds[group.bound](number, len(rows)) if group.bound in _NumberBounds else abs(len(rows) - number) <= number * 0.1 if group.bound == "about" else len(rows) == number
        if maybe:
            return _UNKNOWN if agrees or len(rows) < number <= len(rows) + maybe.bit_count() else _UNKNOWN
        if not agrees and self.narrowed and len(rows) > number:
            return _UNKNOWN
        if not agrees:
            if not rows:
                return self._missing(every, label, group.head)
            whole_sum = next((m.value for m in measures if m.role == "total"), None)
            if whole_sum is not None and not group.bound and self._some_that_make(rows, number, whole_sum):
                return _UNKNOWN  # two of the five do add up to that: which two is meant, or all there were, is not for a machine to say
            amounts = self._amount_words(every)
            found = f"Your records show {say_count(len(rows), label)}{amounts}{self._with_whom(every)}{self._where_words(every)}{self._when(every)}{say_rows(rows)}."
            if each and len(rows) > number:  # "one of the deposits was over $10,000": how many there are is not what is off
                found = f"Of the {say_count(len(rows), label)} in your records{self._with_whom(every)}{self._where_words(every)}{self._when(every)}, {'none fits' if not fitting else f'{len(fitting)} fits' if len(fitting) == 1 else f'{len(fitting)} fit'} that{say_rows(fitting)}."
            if any(c.kind == "amount" for c in every):
                looser = self._rows_of(self._select(c for c in every if c.kind != "amount")[0])
                if len(looser) == number:
                    cond = next(c for c in every if c.kind == "amount")
                    wrong = [r for r in looser if r not in rows]
                    return _Finding(False, (), (self._some_differ(cond.start, cond.end, wrong, looser, label, self._when(every)),))
            return _Finding(False, (), (self._problem("COUNT_DIFFERS", group.start, group.head[1], found, rows),))
        return self._describe(claim, group, rows, every, measures, lists, label, universal=True)

    @staticmethod
    def _some_that_make(rows: Sequence[Row], number: int, total: Value) -> tuple[Row, ...]:
        """The only `number` of these rows that add up to `total`, when there is exactly one such choice."""
        if not 1 < number < len(rows) or comb(len(rows), number) > 5_000 or total.near or total.bound:
            return ()
        found = [some for some in combinations(rows, number) if _sum(some) == total.amount]
        return found[0] if len(found) == 1 else ()

    def _some_differ(self, start: int, end: int, wrong: Sequence[Row], among: Sequence[Row], label: str, when: str) -> Problem:
        listed = "; ".join(f"{say_money(r.amount, r.currency)} on {say_day(r.day)}" for r in wrong[:4]) + ("; ..." if len(wrong) > 4 else "")
        if len(wrong) == len(among):
            found = f"Your records show {say_count(len(among), label)}{when}: {listed}{say_rows(wrong)}."
        else:
            found = f"Of the {say_count(len(among), label)} in your records{when}, {len(wrong)} {'does' if len(wrong) == 1 else 'do'} not fit: {listed}{say_rows(wrong)}."
        return self._problem("AMOUNT_DIFFERS", start, end, found, wrong)

    # ── what is said about a set ──

    def _describe(self, claim: Claim, group: Group, rows: list[Row], conds: Sequence[Cond], measures: Sequence[Measure], lists: Sequence[Items], label: str, *, universal: bool,
                  options: Sequence[Row] = ()) -> _Finding:
        when = self._when(conds)
        counted = group.number is not None
        merged = self._merged_lists(lists)
        if merged is None:
            self.impossible = group.number is not None and any(len(x.items) > group.number for x in lists)  # one check cannot be a list of two
            return _UNKNOWN
        for items in merged:
            finding = self._listed(items, group, rows, conds, label, universal=universal)
            if finding.truth is not True:
                return finding
            counted = counted or len(items.items) > 1
            if not universal and not items.complete:
                rows = list(finding.rows)
        pool = list(options) if options and len(options) > 1 and measures else rows
        problems: list[Problem] = []
        for measure in measures:
            answer = self._measured(measure, pool if group.quant == "a" else rows, conds, label, when)
            if answer is None or (self.narrowed and isinstance(answer, Problem) and not self._still_wrong(measure, rows)):
                return _UNKNOWN
            if isinstance(answer, Problem):
                problems.append(answer)
            elif measure.role in ("total", "average", "range", "days", "count", "split", "ends", "leads") or (measure.role in ("parties", "places") and isinstance(measure.value[0], int) and measure.value[1] not in ("at least", "different")) or (
                    measure.role == "each" and not measure.value.bound):
                counted = True
        if problems:
            return _Finding(False, (), tuple(problems))
        # An amount or a date that found its row tells which reading was meant; "every wire was in June" does not.
        telling = ("amount",) if group.quant == "every" or (group.quant == "the" and group.plural and group.number is None and not group.pick) else ("amount", "day", "check", "time")
        counted = counted or any(c.kind in telling and not (c.kind == "amount" and c.value.bound) for c in conds)
        return _Finding(True, tuple(rows), counted=counted)

    def _still_wrong(self, measure: Measure, rows: Sequence[Row]) -> bool:
        """Whether a figure stays wrong when the report means only some of these rows."""
        value, amounts = measure.value, [r.amount for r in rows]
        if measure.role == "total":
            return bool(not value.bound and value.amount > _sum(rows) * (Decimal("1.05") if value.near else 1) + 1)
        if measure.role == "average":
            return bool(not value.bound and not value.near and not min(amounts) <= value.amount <= max(amounts))
        if measure.role in ("range", "within"):
            return bool(not value[0].near and (value[0].amount < min(amounts) or value[1].amount > max(amounts)) and measure.role == "range")
        if measure.role == "each":
            return not any(_fits(value, a) for a in amounts)
        if measure.role in ("count", "days"):
            return bool(isinstance(measure.value, int) and measure.value > len(rows))
        if measure.role == "extreme":
            return not any(all(self._test(c, r) for c in value[1]) for r in rows)
        return measure.role == "length"

    def _merged_lists(self, lists: Sequence[Items]) -> list[Items] | None:
        """Pair "on June 6 and June 13" with "for $25,000 and $28,500"."""
        if len(lists) < 2:
            return [self._same_again(x) for x in lists]
        kinds = [{c.kind for item in x.items for c in item} for x in lists]
        if len({len(x.items) for x in lists}) == 1 and all(not a & b for a, b in combinations(kinds, 2)):
            paired = tuple(tuple(c for part in entry for c in part) for entry in zip(*(x.items for x in lists), strict=True))
            return [self._same_again(Items(paired, min(x.start for x in lists), max(x.end for x in lists), any(x.complete for x in lists)))]
        return None

    @staticmethod
    def _same_again(items: Items) -> Items:
        out: list[tuple[Cond, ...]] = []
        for item in items.items:
            amount = next((c for c in out[-1] if c.kind == "amount"), None) if out else None
            out.append(tuple(replace(amount, start=c.start, end=c.end) if c.kind == "same_as_before" and amount is not None else c for c in item))
        return replace(items, items=tuple(out))

    def _listed(self, items: Items, group: Group, rows: list[Row], conds: Sequence[Cond], label: str, *, universal: bool) -> _Finding:
        """Each entry of a list needs a row of its own."""
        ranks = [next((c.value for c in item if c.kind == "nth"), None) for item in items.items]
        if any(rank is not None for rank in ranks):
            items = replace(items, items=tuple(tuple(c for c in item if c.kind != "nth") for item in items.items))
            finding = self._listed(items, group, rows, conds, label, universal=universal)
            return finding if finding.truth is not True else self._ranked(items, ranks, rows, finding)
        numbers = {r.record_id: i for i, r in enumerate(self.rows)}
        options = [[r for r in rows if all(self._mask(c)[0] >> numbers[r.record_id] & 1 for c in item)] for item in items.items]
        owner: dict[str, int] = {}

        def place(index: int, tried: set[str]) -> bool:
            for row in options[index]:
                if row.record_id not in tried:
                    tried.add(row.record_id)
                    if row.record_id not in owner or place(owner[row.record_id], tried):
                        owner[row.record_id] = index
                        return True
            return False

        unmet = [i for i in range(len(options)) if not place(i, set())]
        left = [r for r in rows if r.record_id not in owner]
        problems: list[Problem] = []
        unsure = False
        for index in list(unmet):  # "received $75,500 in cash and $42,000 by wire": the first is the sum of all the cash
            size = next((c for c in items.items[index] if c.kind == "amount" and not c.value.bound), None)
            others = [c for c in items.items[index] if c is not size]
            if size is None or not any(c.kind in ("method", "to", "from", "at", "words") for c in others) or any(c.kind == "same_as_before" for c in others):
                continue
            alike = [r for r in left if all(self._mask(c)[0] >> numbers[r.record_id] & 1 for c in others)]
            if len(alike) > 1 and all(_money_agrees(size.value.currency, r) for r in alike) and _fits(size.value, _sum(alike), rounded=True):
                left = [r for r in left if r not in alike]
                owner.update({r.record_id: index for r in alike})
                unmet.remove(index)
        for index in unmet:
            item = items.items[index]
            if any(c.kind == "same_as_before" for c in item):
                unsure = True
                continue
            free = sum(1 << numbers[r.record_id] for r in left)
            finding = self._missing((*conds, *item), label, (min(c.start for c in item), max(c.end for c in item)), among=free if left else None)
            if finding.truth is None and left and not self._covered(item):
                alike = [r for r in left if all(self._test(c, r) for c in item if c.kind != "day")]
                if len(alike) == 1:
                    day = next(c for c in item if c.kind == "day")
                    finding = _Finding(False, (), (self._explain(day, alike, [*conds, *item], label),))
            if finding.truth is False:
                problem = finding.problems[0]
                problems.append(problem)
                left = [r for r in left if r.record_id not in problem.record_ids]
            else:
                unsure = True
        only_when_or_where = all(c.kind in ("day", "at", "place_is", "both") for item in items.items for c in item)
        if only_when_or_where and group.number is not None and len(items.items) < group.number and not items.complete:
            # "Seven cash deposits were made on June 3, 4, 5, 10, 12 and 20": two of them may share a day
            stray = [r for r in rows if not any(self._holds(item, [r]) for item in items.items)]
            if not unmet:
                if stray and universal and not self.narrowed:
                    named = "; ".join(f"{say_money(r.amount, r.currency)} on {say_day(r.day)}" for r in stray[:5])
                    return _Finding(False, (), (self._problem("LEFT_OUT", items.start, items.end, f"The list leaves out {say_count(len(stray), label)} in your records: {named}{say_rows(stray)}.", stray),))
                return _Finding(True, tuple(rows), counted=True) if not stray else _UNKNOWN
        # "The only check was number 302, for $875.00": two things said of one check, and no list of two
        of_one = group.number == 1 and len(items.items) > 1 and all(len(item) == 1 for item in items.items) and len({item[0].kind for item in items.items}) == len(items.items)
        if of_one and not any(p.code == "DATE_DIFFERS" for p in problems):
            return _UNKNOWN
        if not of_one and group.number is not None and not group.bound and group.whole is None and len(items.items) != group.number and not (only_when_or_where and len(items.items) < group.number):
            problems.append(self._problem("LIST_MISCOUNTED", group.start, group.head[1], f"The list has {len(items.items)} {'entry' if len(items.items) == 1 else 'entries'}."))
        elif left and not unmet and (universal or items.complete) and not self.narrowed:
            days = [c.value for item in items.items for c in item if c.kind == "day"]
            if days and not any(c.kind == "day" for c in conds) and not universal:
                left = [r for r in left if min(d[0] for d in days) <= r.day <= max(d[1] for d in days)]
            if left:
                named = "; ".join(f"{say_money(r.amount, r.currency)} on {say_day(r.day)}" for r in left[:5])
                problems.append(self._problem("LEFT_OUT", *(group.head if group.head[0] >= 0 else (items.start, items.end)), f"The list leaves out {say_count(len(left), label)} in your records: {named}{say_rows(left)}.", left))
        if problems:
            return _Finding(False, tuple(r for r in rows if r.record_id in owner), tuple(problems))
        return _UNKNOWN if unsure else _Finding(True, tuple(r for r in rows if r.record_id in owner), counted=True)

    def _ranked(self, items: Items, ranks: Sequence[int | None], rows: Sequence[Row], finding: _Finding) -> _Finding:
        """ "the first for $9,800 and the second for $6,400": the entries fit; now their order must fit too."""
        ordered = sorted(rows, key=self.rows.index)
        previous: Row | None = None
        for item, rank in zip(items.items, ranks, strict=True):
            fits = [r for r in ordered if all(self._mask(c)[0] >> self.rows.index(r) & 1 for c in item)]
            if rank is None:
                previous = fits[0] if len(fits) == 1 else None
                continue
            if rank == 0:  # "$9,800 on June 3, then $9,500 on June 4"
                after = [r for r in fits if previous is not None and self._later(r, previous)]
                if not after:
                    return _UNKNOWN if previous is None or any(self._later(r, previous) is None for r in fits) else self._out_of_order(item, fits, ordered)
                previous = after[0]
                continue
            if abs(rank) > len(ordered):
                return _UNKNOWN
            meant = ordered[rank - 1 if rank > 0 else rank]
            if meant not in fits:
                same_day = any(r.day == meant.day and (r.minute is None or meant.minute is None) for r in fits)
                return _UNKNOWN if same_day else self._out_of_order(item, [meant], ordered)
            previous = meant
        return finding

    def _out_of_order(self, item: Sequence[Cond], rows: Sequence[Row], among: Sequence[Row]) -> _Finding:
        shown = "; ".join(f"{say_money(r.amount, r.currency)} on {say_day(r.day)}" for r in among[:4]) + ("; ..." if len(among) > 4 else "")
        problem = self._problem("ORDER_DIFFERS", min(c.start for c in item), max(c.end for c in item), f"In your records the order is {shown}{say_rows(among)}.", rows)
        return _Finding(False, (), (problem,))

    def _measured(self, measure: Measure, rows: Sequence[Row], conds: Sequence[Cond], label: str, when: str) -> Problem | bool | None:
        """True when a figure agrees, a problem when it does not, None when the records cannot tell."""
        role, value, start, end = measure.role, measure.value, measure.start, measure.end
        if not rows:
            return None
        tail = say_rows(rows)
        currency = rows[0].currency
        if role in ("total", "average"):
            if len({r.currency for r in rows}) > 1 or not _money_agrees(value.currency, rows[0]):
                return None
            total = _sum(rows)
            actual = total if role == "total" else total / len(rows)
            close = role == "average" and not value.bound and abs(actual - value.amount) < (1 if value.whole else Decimal("0.01"))
            if _fits(value, actual, rounded=True) or close:
                return True
            verb = ("adds up to" if len(rows) == 1 else "add up to") if role == "total" else "average"
            return self._problem("TOTAL_DIFFERS" if role == "total" else "AVERAGE_DIFFERS", value.start, value.end,
                                 f"The {say_count(len(rows), label)} in your records{when} {verb} {say_money(actual.quantize(Decimal('0.01')), currency)}{tail}.", rows)
        if role in ("range", "within", "bracket"):
            low, high = value
            if low.currency != currency:
                return None
            smallest, largest = min(r.amount for r in rows), max(r.amount for r in rows)
            inside = all(low.amount <= r.amount <= high.amount for r in rows)
            if (smallest, largest) == (low.amount, high.amount) or (inside and (role == "within" or low.near or high.near)):
                return True
            if inside and role == "bracket":
                return None
            return self._problem("RANGE_DIFFERS", low.start, high.end, f"In your records the {label}s{when} run from {say_money(smallest, currency)} to {say_money(largest, currency)}{tail}.", rows)
        if role == "each":
            wrong = [r for r in rows if not (_money_agrees(value.currency, r) and _fits(value, r.amount))]
            return self._some_differ(value.start, value.end, wrong, rows, label, when) if wrong else True
        if role == "every":
            answers = [self._test(value, r) for r in rows]
            if None in answers:
                return None
            wrong = [r for r, ok in zip(rows, answers, strict=True) if not ok]
            return self._explain(value, wrong, conds, label) if wrong else True
        if role == "same_amount":
            if len(rows) < 2:
                return None
            if len({(r.amount, r.currency) for r in rows}) == 1:
                return True
            return self._problem("AMOUNT_DIFFERS", start, end, f"In your records the {label}s{when} run from {say_money(min(r.amount for r in rows), currency)} to {say_money(max(r.amount for r in rows), currency)}{tail}.", rows)
        if role == "length":
            span = next((c.value for c in conds if c.kind == "day"), None)
            if span is None:
                return None
            days = (span[1] - span[0]).days + 1
            return True if abs(days - value) <= 0 else self._problem("PERIOD_LENGTH_WRONG", start, end, f"{say_day(span[0])} to {say_day(span[1])} is {days} days.")
        if role == "extreme":
            pick, conds_of = value
            edge = self._picked(Group(start, end, pick=pick), list(rows))
            if any(all(self._test(c, r) for c in conds_of) for r in edge):
                return True
            return self._problem("EXTREME_DIFFERS", start, end, f"In your records the {pick} of them is {say_money(edge[0].amount, edge[0].currency)} on {say_day(edge[0].day)}{say_rows(edge[:1])}.", edge[:1])
        if role == "count":
            return True if len(rows) == value else self._problem("COUNT_DIFFERS", start, end, f"Your records show {say_count(len(rows), label)}{when}{tail}.", rows)
        if role == "kind":  # "in three deposits": each of them has to be one
            named, meanings = value
            fits = [[self._all_of((*named, *m), r) for m in meanings] for r in rows]
            misfits = [r for r, told in zip(rows, fits, strict=True) if all(a is False for a in told)]
            if misfits:
                cond = next((c for c in (*named, *meanings[0]) if c.start >= 0 and any(self._test(c, r) is False for r in misfits)), None)
                return self._explain(cond, misfits, [], label) if cond is not None else None
            return True if any(all(told[n] for told in fits) for n in range(len(meanings))) else None
        if role == "ends":
            opening, closing, moved = value
            if all(self._test(c, rows[0]) for c in opening) and all(self._test(c, rows[-1]) for c in closing):
                if moved and rows[0].amount != rows[-1].amount and (moved == "up") != (rows[-1].amount > rows[0].amount):
                    return self._problem("COMPARISON_WRONG", start, end, f"In your records it goes from {say_money(rows[0].amount, currency)} to {say_money(rows[-1].amount, currency)}{tail}.", [rows[0], rows[-1]])
                return True
            shown = f"{say_money(rows[0].amount, currency)} on {say_day(rows[0].day)} and {say_money(rows[-1].amount, currency)} on {say_day(rows[-1].day)}"
            return self._problem("EXTREME_DIFFERS", start, end, f"In your records the first and the last are {shown}{tail}.", [rows[0], rows[-1]])
        if role == "split":
            for count, amount, wanted, told in value:
                if any(self._mask(c)[1] >> self.rows.index(r) & 1 for c in wanted for r in rows):
                    return None
                some = [r for r in rows if self._holds(wanted, [r])]
                first = next((c for c in wanted if c.start >= 0), wanted[0])
                if count is not None and len(some) != count:
                    return self._problem("COUNT_DIFFERS", first.start, first.end, f"Your records show {len(some)} there{say_rows(some)}.", some or rows)
                if amount is not None and (not some or not all(_money_agrees(amount.currency, r) for r in some) or not _fits(amount, _sum(some), rounded=True)):
                    return self._problem("TOTAL_DIFFERS", amount.start, amount.end, f"Your records show {say_money(_sum(some), currency)} there{say_rows(some)}.", some or rows)
                for inner in told:
                    answer = self._measured(inner, some, conds, label, when)
                    if answer is not True:
                        return answer
            return True
        if role == "composed":
            union: list[Row] = []
            for part in value:
                found = next((r for r in (self._denoted(part, m, among=rows) for m in part.meanings) if r), None)
                if not found or any(r in union for r in found):
                    return None
                union += found
            extra = [r for r in rows if r not in union]
            return self._problem("LEFT_OUT", start, end, f"Your records also show {self._some(extra, 'transaction')}{say_rows(extra)}.", extra) if extra else True
        if role == "covers":  # "at the Meridian Mall and Fairground branches": both were used, and no other
            for spot in value:
                if any(self._mask(c)[1] for c in spot):
                    return None
                if not any(self._holds(spot, [r]) for r in rows):
                    return self._problem("PLACE_DIFFERS", spot[0].start, spot[0].end, f"Your records show none of them there{tail}.", rows)
            return True
        if role in ("one_day", "days_differ") and len(rows) < 2:
            return None  # one transaction is always on one day: the words say something about another one
        if role == "one_day":
            return True if len({r.day for r in rows}) == 1 else self._problem("PERIOD_DIFFERS", start, end, f"In your records they fall on {len({r.day for r in rows})} different days{tail}.", rows)
        if role == "leads":
            return self._leads(value, rows, conds, start, end)
        if role == "days_differ":
            return True if len({r.day for r in rows}) == len(rows) else self._problem("PERIOD_DIFFERS", start, end, f"In your records some fall on the same day{tail}.", rows)
        if role == "includes":
            for part in value:
                among = [r for r in self._rows_of(self._select((*part.conds, *part.meanings[0]))[0]) if r in rows]
                if part.number is not None and len(among) != part.number:
                    if part.bound or self._select((*part.conds, *part.meanings[0]))[1]:
                        return None
                    return self._problem("COUNT_DIFFERS", part.start, part.head[1], f"Your records show {say_count(len(among), part.label)} among them{say_rows(among)}.", among or rows)
                if not among:
                    return None
            return True
        if role == "is":
            meant = next((r for r in (self._denoted(value, m) for m in value.meanings) if r), None)
            if meant is None:
                return None
            if all(r in meant for r in rows):
                return True
            if value.pick and self.flat[value.head[0] : value.head[1]].lower() in ("amount", "sum", "figure"):
                return None  # "$9,800 in cash, the largest amount": of the cash, or of everything
            it_is = f"In your records it is {say_money(rows[0].amount, currency)} on {say_day(rows[0].day)}{tail}."
            told = bool(value.pick) and (len(meant) == 1 or value.pick in ("largest", "smallest"))
            if told:
                on_a_day = f" on {say_day(meant[0].day)}" if len(meant) == 1 else ""
                it_is = f"In your records the {value.pick} {value.label} is {say_money(meant[0].amount, meant[0].currency)}{on_a_day}{say_rows(meant)}."
            return self._problem("EXTREME_DIFFERS", start, end, it_is, meant if told else rows)
        if role == "days":
            return self._days(value, rows, start, end, tail)
        if role == "trend":
            amounts = [r.amount for r in rows]
            if len(rows) < 2:
                return None
            steps = [b > a if value else b < a for a, b in zip(amounts, amounts[1:], strict=False)]
            return True if all(steps) else self._problem("AMOUNT_DIFFERS", start, end, f"In your records they are {', '.join(say_money(a, currency) for a in amounts[:6])}{tail}.", rows)
        if role == "apart":
            size, unit = value
            if len(rows) > 2 and unit == "day":
                gaps = {(b.day - a.day).days for a, b in zip(rows, rows[1:], strict=False)}
                return True if gaps == {size} else self._problem("PERIOD_DIFFERS", start, end, f"In your records they are {', '.join(str(g) for g in sorted(gaps))} days apart{tail}.", rows)
            if len(rows) != 2 or (unit != "day" and (rows[0].minute is None or rows[1].minute is None)):
                return None
            gap = (rows[1].day - rows[0].day).days
            minutes = gap * 1_440 + (rows[1].minute or 0) - (rows[0].minute or 0)
            if (gap if unit == "day" else minutes / 60 if unit == "hour" else minutes) == size:
                return True
            shown = f"{gap} day{'' if gap == 1 else 's'}" if gap or unit == "day" else f"{minutes} minutes"
            return self._problem("TIME_DIFFERS", start, end, f"In your records they are {shown} apart{tail}.", rows)
        if role == "spread":
            return self._spread(value, rows, start, end, tail)
        return self._distinct(measure, rows, label, tail)

    def _leads(self, side: str, rows: Sequence[Row], conds: Sequence[Cond], start: int, end: int) -> Problem | bool | None:
        """ "Wes Calloway sent three payments totaling $2,785.00, more than any other sender"."""
        ruled = ("at", "place_is", "both") if side == "at" else ("to", "from", "party", "party_is")
        rest = [c for c in conds if c.kind not in ruled and c.kind not in ("amount", "one_of", "rel", "order")]
        if side != "at":
            rest.append(Cond("way", side == "from"))
        yes, maybe = self._select(rest)
        named = [(" ".join(r.place) if side == "at" else self.records.party_of(r, side), r) for r in self._rows_of(yes) if side == "at" or r.other or r.kind not in CASH_KINDS | {"fee", "interest"}]  # cash over a counter has no recipient
        if maybe or any(not name for name, _ in named) or len({r.currency for _, r in named}) != 1:
            return None
        sums: dict[str, Decimal] = {}
        for name, r in named:
            sums[name or ""] = sums.get(name or "", Decimal(0)) + r.amount
        own = {name for name, r in named if r in rows}
        if len(own) != 1 or len(sums) < 2:
            return None
        mine = sums.pop(own.pop() or "")
        first = max(sums, key=lambda n: sums[n])
        if mine > sums[first]:
            return True
        return self._problem("COMPARISON_WRONG", start, end, f"Your records show {say_money(mine, rows[0].currency)} against {say_money(sums[first], rows[0].currency)} for {self.records.display.get(first, first.title())}.", rows) if mine < sums[first] else None

    def _days(self, value: tuple[int | None, str, bool], rows: Sequence[Row], start: int, end: int, tail: str) -> Problem | bool | None:
        number, kind, business = value
        days = sorted({r.day for r in rows})
        if number is not None and len(days) != number:
            return self._problem("PERIOD_DIFFERS", start, end, f"In your records they fall on {len(days)} different day{'s' if len(days) > 1 else ''}{tail}.", rows)
        steps = [((b - a).days, a) for a, b in zip(days, days[1:], strict=False)]
        if kind and not (steps and all(gap == 1 or (business and gap <= 3 and a.weekday() == 4) for gap, a in steps)):
            return self._problem("PERIOD_DIFFERS", start, end, f"In your records the days are {', '.join(say_day(d) for d in days[:6])}{tail}.", rows) if steps else None
        return True

    def _spread(self, value: tuple[int, str, bool], rows: Sequence[Row], start: int, end: int, tail: str) -> Problem | bool | None:
        size, unit, limit = value
        first, last = rows[0], rows[-1]
        exact = first.minute is not None and last.minute is not None
        if len(rows) < 2 or (unit in ("minute", "hour") and not exact):
            return None
        minutes = int({"minute": 1, "hour": 60, "day": 1_440, "week": 10_080, "month": 44_640}[unit] * size)
        length = (last.day - first.day).days * 1_440 + ((last.minute or 0) - (first.minute or 0) if exact else 0)
        ran = f"are all on {say_day(first.day)}" if first.day == last.day else f"run from {say_day(first.day)} to {say_day(last.day)}"
        if limit:
            return True if length <= minutes else self._problem("PERIOD_DIFFERS", start, end, f"In your records they {ran}{tail}.", rows)
        claimed, actual = minutes / 1_440, length / 1_440 + (0 if exact else 1)
        if claimed >= 1 and 0.8 * claimed - 1 <= actual <= 1.2 * claimed + 1:
            return True
        return self._problem("PERIOD_DIFFERS", start, end, f"In your records they {ran}{tail}.", rows) if actual < 0.5 * claimed or actual > 2 * claimed else None

    def _distinct(self, measure: Measure, rows: Sequence[Row], label: str, tail: str) -> Problem | bool | None:
        """ "from four individuals", "across three branches: Elmwood, Riverside and Downtown"."""
        number, side, names = measure.value
        if side in ("from", "to") and any(r.inflow is not None and r.inflow != (side == "from") for r in rows if r.other):
            return None
        found = [" ".join(r.place) if measure.role == "places" else self.records.party_of(r, measure.value[1] if isinstance(measure.value[1], str) else "") for r in rows]
        if not all(found):
            return None
        seen = sorted({f for f in found if f})
        shown = [self.records.display.get(s, s.title()) for s in seen]
        if side == "different":  # "all came from different people", "each went to a different company"
            if len(seen) == len(rows) > 1:
                return True
            again = next((s for s in seen if found.count(s) > 1), "")
            if number == 0 or len(seen) == 1:
                named = self.records.display.get(again, again.title())
                return self._problem("NUMBER_DIFFERS", measure.start, measure.end, f"Your records name {named} more than once{tail}.", rows)
            return None  # "from different people": at least two, but not one each
        if measure.value[1] == "at least":
            return True if len(seen) >= number else None
        if len(seen) != number:
            what = "place" if measure.role == "places" else "party"
            return self._problem("NUMBER_DIFFERS", measure.start, measure.end, f"Your records name {len(seen)} {what if len(seen) == 1 else {'place': 'places', 'party': 'parties'}[what]}: {', '.join(shown[:6])}{tail}.", rows)
        if names:
            wanted = [" ".join(core_name(tuple(n.key.removeprefix("memo:").split()))) for n in names]
            if not all(any(w == s or (" " + s + " ").find(" " + w + " ") >= 0 for s in seen) for w in wanted) or len(set(wanted)) != number:
                return self._problem("PLACE_DIFFERS" if measure.role == "places" else "PARTY_DIFFERS", measure.start, measure.end, f"Your records name {', '.join(shown[:6])}{tail}.", rows)
        return True

    # ── "$28,500 was wired to Delmar Imports SA" ──

    def _claim_money(self, claim: Claim) -> _Finding:
        value, is_total = claim.value
        conds = claim.scope.conds
        if claim.scope.lists:
            entries = [item for x in claim.scope.lists for item in x.items]
            if len(claim.scope.lists) > 1 or any(c.kind not in ("day", "at") for item in entries for c in item) or self.narrowed:
                return _UNKNOWN
            named_days = Cond("one_of", tuple(entries), claim.scope.lists[0].start, claim.scope.lists[0].end)
            among, unsure = self._select((*conds, named_days))
            rows = self._rows_of(among)
            if unsure or not rows or not all(any(self._holds(item, [r]) for r in rows) for item in entries):
                return _UNKNOWN  # some day of the list has nothing like it
            if not all(_money_agrees(value.currency, r) for r in rows) or any(self._measured(m, rows, conds, self._label_for(conds), "") is not True for m in claim.scope.measures):
                return _UNKNOWN
            if _fits(value, _sum(rows), rounded=True):
                return _Finding(True, tuple(rows), counted=True)
            found = f"Your records show {self._some(rows, self._label_for(conds))}{say_rows(rows)}, {say_money(_sum(rows), rows[0].currency)} together."
            return _Finding(False, (), (self._problem("AMOUNT_DIFFERS", value.start, value.end, found, rows),))
        amount = Cond("amount", value, value.start, value.end)
        yes, maybe = self._select(conds)
        label = self._label_for(conds)
        if not self._covered(conds):
            return self._missing((*conds, amount), label, (value.start, value.end)) if not value.bound else _UNKNOWN
        rows = self._rows_of(yes)
        hits = [r for r in rows if _money_agrees(value.currency, r) and _fits(value, r.amount)] if not is_total else []
        when = self._when(conds)
        repeated = [m for m in claim.scope.measures if m.role in ("count", "days") and (m.role == "count" or not m.value[1])]
        sets = [hits] if repeated and hits else [[h] for h in hits] + ([rows] if len(rows) > 1 and not maybe and all(_money_agrees(value.currency, r) for r in rows) and _fits(value, _sum(rows), rounded=True) else [])
        for chosen in sets:
            answers = [self._measured(m, chosen, conds, label, when) for m in claim.scope.measures]
            if all(a is True for a in answers):
                return _Finding(True, tuple(chosen), counted=True)
        if sets:
            wrong = [a for m in claim.scope.measures for a in [self._measured(m, sets[-1], conds, label, when)] if isinstance(a, Problem)]
            return _Finding(False, (), tuple(wrong)) if wrong and len(sets) == 1 else _UNKNOWN
        if maybe:
            return _UNKNOWN
        if not rows:
            return self._missing((*conds, amount), label, (value.start, value.end))
        same_money = [r for r in rows if _money_agrees(value.currency, r)]
        if value.bound in ("over", "at_least") and _sum(same_money) < value.amount or not value.bound:
            some = same_money[:14]
            if len(same_money) > 14 and _sum(same_money) >= value.amount and not value.bound:
                return _UNKNOWN
            if not value.bound and any(_fits(value, _sum(c), rounded=True) for size in range(2, len(some)) for c in combinations(some, size)):
                return _UNKNOWN
            if len(rows) > 4 or (_sum(same_money) > value.amount and len(rows) > 3 and not any(c.kind == "day" for c in conds)):
                exact = self._missing((*conds, amount), label, (value.start, value.end))
                if exact.truth is False and exact.problems[0].code != "AMOUNT_DIFFERS":
                    return exact
            found = f"Your records show {self._some(rows, label)}{when}{say_rows(rows)}."
            if len(rows) > 1:
                found = found[:-1] + f", {say_money(_sum(same_money), rows[0].currency)} together."
            return _Finding(False, (), (self._problem("AMOUNT_DIFFERS", value.start, value.end, found, rows),))
        return _UNKNOWN

    @staticmethod
    def _label_for(conds: Iterable[Cond]) -> str:
        kinds = next((c.value for c in conds if c.kind == "method"), None)
        way = next((c.value for c in conds if c.kind == "way"), None)
        if kinds == CASH_KINDS and way is not None:
            return "cash deposit" if way else "cash withdrawal"
        if kinds is not None and len(kinds) == 1:
            return KIND_LABELS[next(iter(kinds))]
        return "transaction"

    # ── other kinds of claim ──

    def _claim_followed(self, claim: Claim) -> _Finding:
        """ "Each deposit was followed by an outgoing wire the next day"."""
        subject, rel = claim.group, claim.value
        assert subject is not None
        rows = next((r for r in (self._denoted(subject, m) for m in subject.meanings) if r), None)
        if rows and self.before and len(self.before) < len(rows) and all(r in rows for r in self.before):
            rows = list(self.before)  # "Cash deposits on March 29 and March 30 totaled $18,950 and were followed by a wire": those two
            last = max(r.day for r in rows)
            rows = [r for r in rows if r.day == last]
        if not rows or rel.unit != "day" or self.narrowed or claim.other.quant not in ("a", "bare", "count", "the", "another"):
            return _UNKNOWN
        yes, maybe = self._select((*claim.other.conds, *claim.other.meanings[0]))
        after = self._rows_of(yes)
        if claim.other.bits.measures or claim.other.bits.lists:  # "followed by two wires totaling $53,500"
            if len(rows) != 1 or maybe:
                return _UNKNOWN
            near = [a for a in after if a is not rows[0] and rel.low <= (a.day - rows[0].day).days <= rel.high and self._later(a, rows[0])]
            if not near:
                return _UNKNOWN
            named_only = claim.other.number is None and bool(claim.other.bits.lists)  # "followed by withdrawals of $5,000 on January 23 and $3,400 on January 24": those two
            told = self._describe(Claim("rows", claim.other.start, claim.other.end, claim.other), claim.other, near, claim.other.conds, claim.other.bits.measures, claim.other.bits.lists, claim.other.label, universal=not named_only)
            if told.truth is not True or (claim.other.number is not None and len(near) != claim.other.number):
                return _UNKNOWN
            return _Finding(True, (*rows, *(told.rows if named_only else near)), counted=True)
        alone = [r for r in rows if not any(rel.low <= (a.day - r.day).days <= rel.high for a in after)]
        wanted = claim.other.number
        if not alone and wanted is not None:  # "each was followed by at least two wires"
            bound = claim.other.bound
            seen = [sum(rel.low <= (a.day - r.day).days <= rel.high for a in after) for r in rows]
            if not all(_NumberBounds[bound](wanted, n) if bound in _NumberBounds else n == wanted for n in seen):
                return _UNKNOWN
        if not alone:
            return _Finding(True, (*rows, *(a for a in after if any(rel.low <= (a.day - r.day).days <= rel.high for r in rows))), counted=True)
        if maybe or not all(self.records.covers(r.day + timedelta(days=rel.low), r.day + timedelta(days=max(rel.low, 0))) for r in alone):
            return _UNKNOWN
        first = alone[0]
        found = f"Your records show no {claim.other.label} like that after the one for {say_money(first.amount, first.currency)} on {say_day(first.day)}{say_rows([first])}."
        return _Finding(False, (), (self._problem("NOT_FOLLOWED", claim.other.start, claim.other.end, found, alone),))

    def _claim_edge_is(self, claim: Claim) -> _Finding:
        """ "The last activity in the export is a $425.00 payment to Idris Pemberton"."""
        found = self.claim(claim.other)
        if found.truth is not True or self.narrowed or not self.rows:
            return found
        edge = self.rows[-1] if claim.value == "last" else self.rows[0]
        if len(found.rows) != 1:
            return _UNKNOWN
        if found.rows[0] is edge:
            return found
        if found.rows[0].day == edge.day and found.rows[0].minute == edge.minute:
            return _UNKNOWN
        shown = f"Your records show {say_money(edge.amount, edge.currency)} on {say_day(edge.day)}{say_rows([edge])} as the {claim.value}."
        return _Finding(False, (edge,), (self._problem("ORDER_DIFFERS", claim.start, claim.end, shown, [edge]),))

    def _claim_together(self, claim: Claim) -> _Finding:
        """ "three Zelle payments and one wire, for a total of $12,800": the total is of all of them."""
        parts = self._claim_all(claim)
        if parts.truth is not True:
            return parts
        rows = tuple(dict.fromkeys(parts.rows))
        value: Value = claim.value
        if any(not _money_agrees(value.currency, r) for r in rows):
            return _UNKNOWN
        if _fits(value, _sum(rows), rounded=True):
            return _Finding(True, rows, counted=True)
        found = f"In your records they add up to {say_money(_sum(rows), rows[0].currency)}{say_rows(rows)}."
        return _Finding(False, rows, (self._problem("TOTAL_DIFFERS", value.start, value.end, found, rows),))

    def _claim_then(self, claim: Claim) -> _Finding:
        """ "Five cash deposits totaling $47,150 were followed by three wires": both are there, and the wires begin and end later."""
        subject, later = claim.group, claim.other
        assert subject is not None
        if self.narrowed or any(g.quant in ("no", "every", "whole", "most", "half", "nearly", "but", "rest", "next", "only") for g in (subject, later)):
            return _UNKNOWN
        first = self._claim_rows(Claim("rows", subject.start, subject.end, subject))
        if first.truth is not True and subject.quant == "count" and subject.number is not None:  # "two cash deposits totaling $18,500 were followed by": those two
            yes, maybe = self._select((*subject.conds, *subject.meanings[0]))
            total = next((m.value for m in subject.bits.measures if m.role == "total"), None)
            some = self._some_that_make(self._rows_of(yes), subject.number, total) if total is not None and not maybe and len(subject.bits.measures) == 1 and not subject.bits.lists else ()
            if not some and yes.bit_count() <= subject.number:
                return first
            first = _Finding(True, some, counted=True) if some else _UNKNOWN
        if first.truth is not True:
            return first
        second = self._claim_rows(Claim("rows", later.start, later.end, later))
        if second.truth is not True:
            return second
        earlier = sorted(first.rows, key=self.rows.index)
        if later.quant in ("a", "another"):  # any that fits and comes after
            yes, _ = self._select((*later.conds, *later.meanings[0]))
            after = [r for r in self._rows_of(yes) if r not in earlier and self._later(r, earlier[-1])]
            return replace(second, truth=True, rows=(*earlier, after[0])) if after and not later.bits.measures and not later.bits.lists else _UNKNOWN
        after = sorted(second.rows, key=self.rows.index)
        if self._later(after[0], earlier[0]) and self._later(after[-1], earlier[-1]):
            return _Finding(True, (*earlier, *after), counted=first.counted and second.counted)
        if self._later(earlier[0], after[-1]):
            found = f"In your records they came first: {say_money(after[0].amount, after[0].currency)} on {say_day(after[0].day)}{say_rows(after[:1])}."
            return _Finding(False, (), (self._problem("ORDER_DIFFERS", later.start, later.end, found, after),))
        return _UNKNOWN

    def _claim_only_party(self, claim: Claim) -> _Finding:
        """ "Samuel Okonjo was the only payee located in the United States"."""
        if self.narrowed:
            return _UNKNOWN
        way = Cond("way", claim.value == "from")
        yes, maybe = self._select((way, *claim.scope.conds))
        rows = self._rows_of(yes)
        parties = {self.records.party_of(r) for r in rows}
        name: Name = claim.other
        if maybe or not rows or None in parties or name.unclear:
            return _UNKNOWN
        own = [r for r in rows if self._involves("party", name, r)]
        if own and len(parties) == 1:
            return _Finding(True, tuple(own), counted=True)
        if not own:
            return _UNKNOWN
        others = sorted({self.records.display.get(p or "", (p or "").title()) for p in parties} - {name.label})
        return _Finding(False, (), (self._problem("NUMBER_DIFFERS", claim.start, claim.end, f"Your records also name {', '.join(others[:4])}.", rows),))

    def _claim_same(self, claim: Claim) -> _Finding:
        """ "The largest single debit was the $28,500 wire to Delmar Imports SA"."""
        others: Sequence[Group] = claim.other
        listed: list[Row] = []
        for group in others:
            if group.whole is not None and not group.pick:  # "check 3318 was one of the two checks to clear"
                return self._one_of_them(claim, group) if len(others) == 1 else _UNKNOWN
            rows = next((r for r in (self._denoted(group, m) for m in group.meanings) if r), None)
            if rows is None:
                if any(self._select((*group.conds, *m))[1] for m in group.meanings) or group.number is not None:
                    return _UNKNOWN
                return self._missing((*group.conds, *group.meanings[0]), group.label, group.head)
            if group.pick == "" and len(rows) > 1 and group.number is None:
                rows = [r for r in rows if not claim.group or r in (self._denoted(claim.group, claim.group.meanings[0]) or [])] or rows
                if len(rows) > 1:
                    return _UNKNOWN
            listed += rows
        if claim.group is None:
            if not self.before:
                return _UNKNOWN
            if set(self.before) & set(listed):
                return _Finding(True, self.before, counted=True)
            first = listed[0]
            return _Finding(False, (), (self._problem("EXTREME_DIFFERS", others[0].start, others[0].end, f"In your records that is {say_money(first.amount, first.currency)} on {say_day(first.day)}{say_rows([first])}.", [first]),))
        subject = claim.group
        if self.narrowed and (subject.pick or subject.quant == "only"):
            return _UNKNOWN
        found = [self._denoted(subject, m) for m in subject.meanings]
        for rows in found:
            if rows and (set(r.record_id for r in rows) == {r.record_id for r in listed} or (subject.pick and len(listed) == 1 and listed[0] in rows)):
                return _Finding(True, tuple(listed), counted=True)
        if any(rows is None for rows in found):
            return _UNKNOWN
        actual = found[0]
        if not actual:
            return self._missing((*subject.conds, *subject.meanings[0]), subject.label, subject.head)
        if subject.quant == "only":
            extra = [r for r in actual if r not in listed]
            if extra and all(r in actual for r in listed):
                return _Finding(False, (), (self._problem("LEFT_OUT", subject.start, subject.head[1], f"Your records also show {self._some(extra, subject.label)}{say_rows(extra)}.", extra),))
        if len(actual) == 1 and (subject.pick or subject.quant == "the"):
            first = actual[0]
            what = f"the {subject.pick} {subject.label}" if subject.pick else "it"
            wanted = others[0]
            return _Finding(False, (), (self._problem("EXTREME_DIFFERS", wanted.start, wanted.end, f"In your records {what} is {say_money(first.amount, first.currency)} on {say_day(first.day)}{say_rows([first])}.", [first]),))
        picked = next((g for g in others if g.pick), None)
        if picked is not None and listed:
            first = listed[0]
            return _Finding(False, (), (self._problem("EXTREME_DIFFERS", picked.start, picked.end, f"In your records the {picked.pick} {picked.label} is {say_money(first.amount, first.currency)} on {say_day(first.day)}{say_rows([first])}.", [first]),))
        return _UNKNOWN

    def _one_of_them(self, claim: Claim, group: Group) -> _Finding:
        """ "The $9,800 deposit was one of the seven cash deposits": it is among them, and there are seven."""
        subject = claim.group
        rows = next((r for r in (self._denoted(subject, m) for m in subject.meanings) if r), None) if subject is not None else list(self.before)
        yes, maybe = self._select((*group.conds, *group.meanings[0]))
        among = self._rows_of(yes)
        if not rows or maybe or self.narrowed or group.bits.measures or group.bits.lists or len(rows) != group.number:
            return _UNKNOWN
        if len(among) != group.whole:
            found = f"Your records show {say_count(len(among), group.label)}{say_rows(among)}."
            return _Finding(False, (), (self._problem("COUNT_DIFFERS", group.start, group.head[1], found, among),))
        return _Finding(True, tuple(rows), counted=True) if all(r in among for r in rows) else _UNKNOWN

    def _claim_share(self, claim: Claim) -> _Finding:
        """ "Cash made up about 94% of everything credited to the account"."""
        whole = claim.group
        assert whole is not None
        if claim.other is not None and claim.scope.conds:
            return _UNKNOWN
        percent, near, *beside = claim.value
        named = [g for g in (whole, claim.other) if g is not None]
        if self.narrowed or any((g.bits.measures or g.bits.lists) and not any(self._denoted(replace(g, quant="bare"), m) for m in g.meanings) for g in named):
            return _UNKNOWN
        # "Deposits" may be all money that came in, or only what the bank calls a deposit. A plain figure such as 63.4 percent tells
        # which was meant. "More than 90", "100" and "half" do not, so there every meaning has to agree.
        undecided = isinstance(near, str) or percent in (0, 50, 100)
        answers: list[_Finding] = []
        for meaning in whole.meanings:
            base = (*whole.conds, *meaning)
            if claim.other is None and not any(c.kind == "way" for c in base):
                base = (*base, *(c for c in claim.scope.conds if c.kind == "way"))  # "38 percent of the cash was deposited at Marlow": of the cash deposited, not of that and the cash withdrawn
            yes, maybe = self._select(base)
            if maybe or not self._covered(base):
                continue
            rows = self._rows_of(yes)
            if claim.other is not None:
                part: Group = claim.other
                conds = [(*base, *part.conds, *m) for m in part.meanings]
            else:
                conds = [(*base, *claim.scope.conds)]
            for wanted in conds:
                if percent > 100:  # "more than twice the payroll deposits": more than all of them can be no part of them
                    wanted = wanted[len(base) :]
                    if not wanted:
                        return _UNKNOWN
                elif self._impossible(wanted):  # "wires out came to 97% of wires in": two sets, not a part and its whole
                    ways = [next((c.value if c.kind == "way" else c.kind == "from" for c in side if c.kind == "way" or (c.kind in ("to", "from") and c.value.key != HOME)), None) for side in (base, wanted[len(base) :])]
                    if beside != [True] and ways != [True, False]:  # of what came in, so much went out: that is how people say it
                        return _UNKNOWN
                    wanted = wanted[len(base) :]
                some, unsure = self._select(wanted)
                if unsure or not rows or len({r.currency for r in rows}) > 1:
                    continue
                chosen = self._rows_of(some)
                if claim.other is not None and claim.other.number is not None and len(chosen) != claim.other.number:
                    continue
                share = _sum(chosen) * 100 / _sum(rows)
                if undecided:
                    slack = Decimal("2.5") if near else Decimal("0.5")
                    if _NumberBounds[near](percent, share) if isinstance(near, str) else abs(share - percent) <= slack:
                        answers.append(_Finding(True, tuple(chosen or rows), counted=True))
                    else:
                        found = f"In your records it is {share.quantize(Decimal('0.1'))} percent: {say_money(_sum(chosen), rows[0].currency)} of {say_money(_sum(rows), rows[0].currency)}."
                        answers.append(_Finding(False, (), (self._problem("SHARE_DIFFERS", claim.start, claim.end, found, chosen),)))
                    continue
                in_words = percent != percent.quantize(Decimal("0.01"))  # "about two thirds"
                written = Decimal("0.5") if in_words else Decimal("0.5").scaleb(min(0, int(percent.as_tuple().exponent)))  # 38 stands for 37.5 to 38.5, and 37.7 for 37.65 to 37.75
                slack = Decimal("2.5") if near and (in_words or percent in (25, 50, 75)) else max(Decimal(1), written) if near and written == Decimal("0.5") else written * 10 if near else written
                if abs(share - percent) <= slack:
                    return _Finding(True, tuple(chosen or rows), counted=True)
                if meaning == whole.meanings[0] and abs(share - percent) > 5:
                    found = f"In your records it is {share.quantize(Decimal('0.1'))} percent: {say_money(_sum(chosen), rows[0].currency)} of {say_money(_sum(rows), rows[0].currency)}."
                    last = _Finding(False, (), (self._problem("SHARE_DIFFERS", claim.start, claim.end, found, chosen),))
                    return last if len(whole.meanings) == 1 else _UNKNOWN
        return answers[0] if answers and len({a.truth for a in answers}) == 1 else _UNKNOWN

    def _claim_parts(self, claim: Claim) -> _Finding:
        """ ", of which $13,200 went to Quillfeather and $7,150 to Brightwick"."""
        if self.narrowed or not self.before:
            return _UNKNOWN
        for conds in claim.other:
            value: Value = next(c.value for c in conds if c.kind == "amount")
            rest = [c for c in conds if c.kind != "amount"]
            rows = [r for r in self.before if all(self._mask(c)[0] >> self.rows.index(r) & 1 for c in rest)]
            if any(self._mask(c)[1] for c in rest) or not rest:
                return _UNKNOWN
            if not _fits(value, _sum(rows), rounded=True):
                found = f"Your records show {say_money(_sum(rows), self.before[0].currency)}{say_rows(rows)}."
                return _Finding(False, (), (self._problem("TOTAL_DIFFERS", value.start, value.end, found, rows),))
        return _Finding(True, self.before, counted=True)

    def _claim_beyond(self, claim: Claim) -> _Finding:
        """ "which was larger than any of the wires sent to Brightwater"."""
        others = next((r for r in (self._denoted(claim.other, m) for m in claim.other.meanings) if r), None)
        if self.narrowed or not others or len(self.before) != 1:
            return _UNKNOWN
        one = self.before[0]
        rest = [r for r in others if r is not one]
        if not rest or len({r.currency for r in (*rest, one)}) > 1:
            return _UNKNOWN
        if all((one.amount > r.amount) if claim.value else (one.amount < r.amount) for r in rest):
            return _Finding(True, (one,), counted=True)
        worst = max(rest, key=lambda r: r.amount) if claim.value else min(rest, key=lambda r: r.amount)
        found = f"Your records show {say_money(one.amount, one.currency)} against {say_money(worst.amount, worst.currency)} on {say_day(worst.day)}{say_rows([worst])}."
        return _Finding(False, (), (self._problem("COMPARISON_WRONG", claim.start, claim.end, found, [one, worst]),))

    def _claim_more(self, claim: Claim) -> _Finding:
        if self.narrowed:
            return _UNKNOWN
        sides: list[tuple[Decimal, list[Row]]] = []
        for conds in claim.other[:2]:
            if conds and isinstance(conds[0], Group):  # "payments and cash-outs together ..."
                union = [r for g in conds for r in next((x for x in (self._denoted(g, m) for m in g.meanings) if x), None) or ()]
                sides.append((_sum(union), union))
                continue
            yes, maybe = self._select((*claim.scope.conds, *conds))
            rows = self._rows_of(yes)
            if maybe or len({r.currency for r in rows}) > 1:
                return _UNKNOWN
            sides.append((_sum(rows), rows))
        (left, left_rows), (right, right_rows) = sides
        if left == right or not left_rows or not right_rows:
            return _UNKNOWN
        currency = (left_rows or right_rows)[0].currency
        for stated, actual, rows in zip(claim.other[2:4], (left, right), (left_rows, right_rows), strict=False):
            if stated is not None and not _fits(stated, actual, rounded=True):
                return _Finding(False, (), (self._problem("TOTAL_DIFFERS", stated.start, stated.end, f"Your records show {say_money(actual, currency)}{say_rows(rows)}.", rows),))
        if (left > right) == claim.value:
            gap: Value | None = claim.other[4] if len(claim.other) > 4 else None
            if gap is not None and not _fits(gap, abs(left - right), rounded=True):
                found = f"Your records show {say_money(left, currency)} against {say_money(right, currency)}, a difference of {say_money(abs(left - right), currency)}."
                return _Finding(False, (), (self._problem("COMPARISON_WRONG", gap.start, gap.end, found),))
            return _Finding(True, (*left_rows, *right_rows), counted=True)
        return _Finding(False, (), (self._problem("COMPARISON_WRONG", claim.start, claim.end, f"Your records show {say_money(left, currency)} against {say_money(right, currency)}."),))

    def _claim_balance(self, claim: Claim) -> _Finding:
        value: Value = claim.value
        if self.narrowed and not claim.scope.conds:
            return _UNKNOWN  # "the balance stood at ...", with the words that say when not understood
        after = next((c.value for c in claim.scope.conds if c.kind == "rel"), None)
        if any(c.kind not in ("rel", "day") for c in claim.scope.conds) or claim.scope.measures or claim.scope.lists:
            return _UNKNOWN
        if after is not None and after.unit == "day":  # "two days later it had fallen to $4,854.75", "by the end of the following day"
            anchors = self.before if after.anchor is None else self._event_rows(after.anchor)
            if not anchors or after.low != after.high or len(claim.scope.conds) != 1:
                return _UNKNOWN
            then = max(r.day for r in anchors) + timedelta(days=after.low)
            if not self.records.covers(then, then):
                return _UNKNOWN
            until = [r for r in self.rows if r.day <= then]
            if not until or until[-1].balance is None:
                return _UNKNOWN
            last, held = until[-1], until[-1].balance
            if _fits(value, held, rounded=True):
                return self._went(claim, last)
            return _Finding(False, (), (self._problem("BALANCE_DIFFERS", value.start, value.end, f"Your records show a balance of {say_money(held, last.currency)} after {say_day(last.day)}{say_rows([last])}.", [last]),))
        if after is not None:
            anchors = self.before if after.anchor is None else self._event_rows(after.anchor)
            spans = [c.value for c in claim.scope.conds if c.kind == "day"]
            if any(not all(a <= r.day <= b for a, b in spans) for r in anchors):
                return _UNKNOWN
            row = max(anchors, key=lambda r: self.rows.index(r)) if anchors else None
            if isinstance(after.anchor, Group) and after.anchor.quant == "every" and len(anchors) > 1:  # "after each wire": after every one of them
                return self._after_each(value, anchors) if after.unit == "order" and after.low >= 0 and not spans else _UNKNOWN
            for _, close in spans:  # "At the close of March 18, once the wire had posted, the balance was ...": true of both moments
                until = [r for r in self.rows if r.day <= close]
                if row is None or not until or until[-1].balance is None or not _fits(value, until[-1].balance, rounded=True):
                    return _UNKNOWN
            if row is not None and after.unit == "order" and after.high <= 0:  # the balance before something happened
                row = min(anchors, key=lambda r: self.rows.index(r))
                if row.balance is None or row.inflow is None:
                    return _UNKNOWN
                earlier_balance = row.balance - row.amount if row.inflow else row.balance + row.amount
                if _fits(value, earlier_balance, rounded=True):
                    return _Finding(True, (row,), counted=True)
                return _Finding(False, (), (self._problem("BALANCE_DIFFERS", value.start, value.end, f"Your records show a balance of {say_money(earlier_balance, row.currency)} before that{say_rows([row])}.", [row]),))
        else:
            days = [c.value[1] for c in claim.scope.conds if c.kind == "day"]
            earlier = [r for r in self.rows if not days or r.day <= min(days)]
            row = earlier[-1] if earlier and (not days or self.records.covers(min(days), min(days))) else None
        if row is None or row.balance is None:
            return _UNKNOWN
        if _fits(value, row.balance, rounded=True):
            return self._went(claim, row)
        same_day = [r for r in self.rows if r.day == row.day and r.balance is not None and _fits(value, r.balance, rounded=True)]
        if same_day:
            # "On June 10 the balance was ...": some moment of that day will do. "After the wire the balance was ...": only
            # what the file shows right after the wire will.
            return self._went(claim, same_day[-1]) if after is None else _UNKNOWN
        return _Finding(False, (), (self._problem("BALANCE_DIFFERS", value.start, value.end, f"Your records show a balance of {say_money(row.balance, row.currency)} after {say_day(row.day)}{say_rows([row])}.", [row]),))

    def _after_each(self, value: Value, events: Sequence[Row]) -> _Finding:
        """ "The account was left with less than $3,000 after each wire"."""
        if any(r.balance is None for r in events):
            return _UNKNOWN
        off = [r for r in events if r.balance is not None and not _fits(value, r.balance, rounded=True)]
        if not off:
            return _Finding(True, tuple(events), counted=True)
        if any(all(r not in off for r in events if r.inflow is way) for way in {r.inflow for r in events}):
            return _UNKNOWN  # it holds after every wire sent, and not after one received
        held = off[0].balance or Decimal(0)
        return _Finding(False, (), (self._problem("BALANCE_DIFFERS", value.start, value.end, f"Your records show a balance of {say_money(held, off[0].currency)} after {say_day(off[0].day)}{say_rows([off[0]])}.", [off[0]]),))

    def _went(self, claim: Claim, row: Row) -> _Finding:
        """The balance is right. Did it also fall, or rise, as the sentence says?"""
        if not claim.other or row.inflow is None or row.balance is None:
            return _Finding(True, (row,), counted=True) if not claim.other else _UNKNOWN
        if (claim.other == "up") == row.inflow:
            return _Finding(True, (row,), counted=True)
        if any(c.kind == "day" and c.value[0] == date.min for c in claim.scope.conds) and (before := self.rows[0].balance) is not None and before != row.balance:
            return _Finding(True, (row,), counted=True) if (claim.other == "up") == (row.balance > before) else _UNKNOWN  # "By the end of June it had fallen to": since the start
        ahead = [r.balance for r in self.rows[: self.rows.index(row)]]
        opened = row.balance - row.amount if row.inflow else row.balance + row.amount
        if None not in ahead and all((row.balance > b) if claim.other == "down" else (row.balance < b) for b in [*(b for b in ahead if b is not None), opened]):
            found = f"In your records the balance {'rose' if row.inflow else 'fell'} to {say_money(row.balance, row.currency)}, from {say_money(opened, row.currency)}{say_rows([row])}."
            return _Finding(False, (), (self._problem("BALANCE_DIFFERS", claim.start, claim.end, found, [row]),))
        return _UNKNOWN

    def _claim_near(self, claim: Claim) -> _Finding:
        """ "The wires nearly equaled the cash deposited": within a twentieth of it, or clearly not."""
        sums: list[tuple[Decimal, list[Row]]] = []
        for conds in claim.other[:2]:
            yes, maybe = self._select((*claim.scope.conds, *conds))
            rows = self._rows_of(yes)
            if maybe or not rows or len({r.currency for r in rows}) > 1:
                return _UNKNOWN
            sums.append((_sum(rows), rows))
        for stated, (actual, rows) in zip(claim.other[2:4], sums, strict=False):
            if stated is not None and not _fits(stated, actual, rounded=True):
                return _Finding(False, (), (self._problem("TOTAL_DIFFERS", stated.start, stated.end, f"Your records show {say_money(actual, rows[0].currency)}{say_rows(rows)}.", rows),))
        (left, left_rows), (right, right_rows) = sums
        gap = abs(left - right) / max(left, right)
        if gap <= Decimal("0.05"):
            return _Finding(True, (*left_rows, *right_rows), counted=True)
        found = f"Your records show {say_money(left, left_rows[0].currency)} against {say_money(right, right_rows[0].currency)}."
        return _Finding(False, (), (self._problem("COMPARISON_WRONG", claim.start, claim.end, found),)) if gap > Decimal("0.2") else _UNKNOWN

    def _claim_difference(self, claim: Claim) -> _Finding:
        """ "Credits totaled $539,450 and debits totaled $539,190, a difference of $260": of the two sums just told."""
        if self.narrowed or len(self.sums) < 2 or len({currency for _, currency in self.sums}) > 1:
            return _UNKNOWN
        if claim.other == "sum":
            total = sum((s for s, _ in self.sums), Decimal(0))
            if _fits(claim.value, total, rounded=True):
                return _Finding(True, self.before, counted=True)
            return _Finding(False, (), (self._problem("TOTAL_DIFFERS", claim.start, claim.end, f"Together they come to {say_money(total, self.sums[0][1])}."),))
        if len(self.sums) != 2:
            return _UNKNOWN
        (one, currency), (other, _) = self.sums
        if _fits(claim.value, abs(one - other), rounded=True):
            return _Finding(True, self.before, counted=True)
        return _Finding(False, (), (self._problem("TOTAL_DIFFERS", claim.start, claim.end, f"The two sums are {say_money(abs(one - other), currency)} apart."),))

    def _claim_net(self, claim: Claim) -> _Finding:
        """ "a net decrease of $627.23": what came in less what went out."""
        value: Value = claim.value
        days = [c.value for c in claim.scope.conds if c.kind == "day"]
        if self.narrowed or len(days) != len(claim.scope.conds) or claim.scope.measures or claim.scope.lists or not self._covered(claim.scope.conds):
            return _UNKNOWN
        rows = [r for r in self.rows if r.touches_home and all(a <= r.day <= b for a, b in days)]
        if not rows or any(r.inflow is None for r in rows) or len({r.currency for r in rows}) > 1:
            return _UNKNOWN
        net = _sum(r for r in rows if r.inflow) - _sum(r for r in rows if not r.inflow)
        if _fits(value, abs(net), rounded=True) and (not claim.other or (claim.other == "up") == (net > 0)):
            return _Finding(True, tuple(rows), counted=True)
        found = f"In your records more money {'came in than went out' if net > 0 else 'went out than came in'}, by {say_money(abs(net), rows[0].currency)}."
        return _Finding(False, (), (self._problem("TOTAL_DIFFERS", claim.start, claim.end, found),))

    def _claim_each_with(self, claim: Claim) -> _Finding:
        """ "Each of the four outgoing wires carried a $45.00 fee": for every wire a fee row of its own, on the same day."""
        subject, fee = claim.group, claim.other
        assert subject is not None
        rows = next((r for r in (self._denoted(subject, m) for m in subject.meanings) if r), None)
        if not rows or self.narrowed or fee.bits.measures or fee.bits.lists or self.records.fees_apart:
            named = subject.number
            meant = self._rows_of(self._select((*subject.conds, *subject.meanings[0]))[0])
            if named is not None and meant and len(meant) != named and not self.narrowed and not self._select((*subject.conds, *subject.meanings[0]))[1]:
                return _Finding(False, (), (self._problem("COUNT_DIFFERS", subject.start, subject.head[1], f"Your records show {say_count(len(meant), subject.label)}{say_rows(meant)}.", meant),))
            return _UNKNOWN
        yes, maybe = self._select((*(c for c in fee.conds if c.kind not in ("rel", "order")), *fee.meanings[0]))
        fees = self._rows_of(yes)
        if any(c.kind in ("rel", "order") and not (c.kind == "rel" and c.value == Rel(0, 0, "day")) for c in fee.conds):
            return _UNKNOWN
        free = list(fees)
        without: list[Row] = []
        for row in rows:
            own = next((f for f in free if f.day == row.day and f is not row), None)
            if own is None:
                without.append(row)
            else:
                free.remove(own)
        if not without:
            taken = [f for f in fees if f not in free]
            if any(self._measured(m, taken, (), fee.label, "") is not True for m in claim.scope.measures):
                return _UNKNOWN
            return _Finding(True, (*rows, *taken), counted=any(c.kind == "amount" for c in fee.conds) or subject.number is not None)
        if maybe:
            return _UNKNOWN
        first = without[0]
        found = f"Your records show no such fee on {say_day(first.day)}, the day of the {subject.label} for {say_money(first.amount, first.currency)}{say_rows([first])}."
        return _Finding(False, (), (self._problem("NOT_FOLLOWED", fee.start, fee.end, found, without),))

    def _claim_made_of(self, claim: Claim) -> _Finding:
        """ "$4,600 left the account through a $1,900 transfer to X and a $2,700 debit to Y"."""
        value: Value = claim.value
        union: list[Row] = []
        for part in claim.other:
            found = next((r for r in (self._denoted(part, m) for m in part.meanings) if r), None)
            if not found or self.narrowed or any(r in union for r in found):
                return _UNKNOWN
            union += found
        if not self._holds((c for c in claim.scope.conds), union) or not all(_money_agrees(value.currency, r) for r in union):
            return _UNKNOWN
        if _fits(value, _sum(union), rounded=True):
            return _Finding(True, tuple(union), counted=True)
        return _Finding(False, (), (self._problem("TOTAL_DIFFERS", value.start, value.end, f"In your records these add up to {say_money(_sum(union), union[0].currency)}{say_rows(union)}.", union),))

    def _claim_identity(self, claim: Claim) -> _Finding:
        """ "Subject Apex Trading LLC (ENT-1)": the name and the number belong together, and the records know them."""
        name: Name = claim.other
        touched = tuple(r for r in self.rows if name.key in r.source | r.target)[:50]
        return _Finding(True, touched or self.rows[:1], counted=True) if not name.unclear and self.rows else _UNKNOWN

    def _claim_owns(self, claim: Claim) -> _Finding:
        """ "Apex Trading LLC (ENT-1) controlled ACCT-1 at 2026-06-15T09:00:00Z"."""
        holder, account = claim.other
        links = [(e, first, last) for e, a, first, last in self.records.ownerships if a == account.ref]
        if not holder.ref or not account.ref or holder.unclear or not links or claim.scope.measures or claim.scope.lists or len(claim.scope.conds) > 1:
            return _UNKNOWN
        day = next((c.value[0] for c in claim.scope.conds if c.kind == "day"), None)
        event = next((c.value.key[3:] for c in claim.scope.conds if c.kind == "party"), None)
        if event is not None:
            day = next((r.day for r in self.rows if r.record_id == event), None)
        if claim.scope.conds and day is None:
            return _UNKNOWN
        touched = tuple(r for r in self.rows if f"account:{account.ref}" in r.source | r.target or account.key in r.source | r.target)[:50]
        if any(e == holder.ref and (day is None or (first <= day and (last is None or day <= last))) for e, first, last in links):
            return _Finding(True, touched or self.rows[:1], counted=True)
        owners = ", ".join(sorted({e for e, _, _ in links}))
        return _Finding(False, (), (self._problem("OWNER_DIFFERS", claim.start, claim.end, f"Your records name {owners} as the owner of {account.ref}."),))

    def _claim_jurisdictions(self, claim: Claim) -> _Finding:
        """ "Source-recorded jurisdictions: KY, US"."""
        named, recorded = set(claim.other), self.records.recorded_countries
        if not recorded:
            return _UNKNOWN
        if named - recorded:
            shown = ", ".join(sorted(recorded))
            return _Finding(False, (), (self._problem("PLACE_DIFFERS", claim.start, claim.end, f"Your records give {shown}."),))
        return _Finding(True, self.rows[:50], counted=True) if named == recorded else _UNKNOWN

    def _claim_timeframe(self, claim: Claim) -> _Finding:
        """ "2026-06-15T09:00:00Z to 2026-06-15T12:00:00Z": the stretch holds everything on file, or something at both ends."""
        (first, opens), (last, closes) = claim.other
        inside = [r for r in self.rows if first <= r.day <= last]
        if not inside:
            begin, end = (say_day(d) for d in (self.records.first or first, self.records.last or last))
            return _Finding(False, (), (self._problem("PERIOD_DIFFERS", claim.start, claim.end, f"Your records have nothing then. They run from {begin} to {end}."),)) if self.rows else _UNKNOWN
        ends = [[r for r in self.rows if r.day == day and (minute < 0 or r.minute == minute)] for day, minute in ((first, opens), (last, closes))]
        return _Finding(True, tuple(inside), counted=True) if all(ends) or len(inside) == len(self.rows) else _UNKNOWN

    def _claim_extreme_balance(self, claim: Claim) -> _Finding:
        """ "The highest balance was $6,835.23, reached on September 2"."""
        value, highest = claim.value
        known = [r for r in self.rows if r.balance is not None]
        if len(known) < len(self.rows) or not known or self.narrowed or any(c.kind != "day" for c in claim.scope.conds) or claim.scope.measures or claim.scope.lists:
            return _UNKNOWN
        edge = (max if highest else min)(r.balance or Decimal(0) for r in known)
        at = [r for r in known if r.balance == edge]
        days = [c.value for c in claim.scope.conds]
        if value.bound:
            if days or _fits(value, edge):
                return _UNKNOWN if days else _Finding(True, tuple(at[:1]), counted=True)
        elif _fits(value, edge, rounded=True) and any(all(a <= r.day <= b for a, b in days) for r in at):
            return _Finding(True, tuple(at[:1]), counted=True)
        found = f"In your records the {'highest' if highest else 'lowest'} balance is {say_money(edge, at[0].currency)} on {say_day(at[0].day)}{say_rows(at[:1])}."
        return _Finding(False, (), (self._problem("BALANCE_DIFFERS", value.start, value.end, found, at[:1]),))

    def _claim_balance_move(self, claim: Claim) -> _Finding:
        """ "The balance fell from $23,739.34 to $4,739.34 on March 15"."""
        spans = [c.value for c in claim.scope.conds if c.kind == "day"]
        if len(spans) != 1 or len(spans) != len(claim.scope.conds) or claim.scope.measures or claim.scope.lists:
            return _UNKNOWN
        rows = [r for r in self.rows if spans[0][0] <= r.day <= spans[0][1]]
        if not rows or any(r.balance is None or r.inflow is None for r in rows):
            return _UNKNOWN
        before, after = claim.value
        opened = (rows[0].balance or Decimal(0)) + (-rows[0].amount if rows[0].inflow else rows[0].amount)
        closed = rows[-1].balance or Decimal(0)
        steps = [opened, *(r.balance or Decimal(0) for r in rows)]
        if claim.other and before.amount != after.amount and (claim.other == "up") != (after.amount > before.amount):
            found = f"From {say_money(before.amount, before.currency)} to {say_money(after.amount, after.currency)} is a {'rise' if after.amount > before.amount else 'fall'}."
            return _Finding(False, (), (self._problem("COMPARISON_WRONG", claim.start, claim.end, found, rows),))
        if (_fits(before, opened, rounded=True) and _fits(after, closed, rounded=True)) or any(_fits(before, a, rounded=True) and _fits(after, b, rounded=True) for a, b in zip(steps, steps[1:], strict=False)):
            return _Finding(True, tuple(rows), counted=True)
        found = f"In your records it went from {say_money(opened, rows[0].currency)} to {say_money(closed, rows[0].currency)}{say_rows(rows)}."
        return _Finding(False, (), (self._problem("BALANCE_DIFFERS", before.start, after.end, found, rows),))

    def _claim_only_parties(self, claim: Claim) -> _Finding:
        """ "The Zelle senders were Darnell Okafor-Reyes, Priya Lindqvist and Walter Abernathy"."""
        group = claim.group
        assert group is not None
        if group.bits.measures or group.bits.lists:
            return _UNKNOWN
        names, complete = claim.other
        yes, maybe = self._select((*group.conds, Cond("way", claim.value == "from")))
        rows = self._rows_of(yes)
        if maybe or not rows or self.narrowed or any(n.unclear for n in names):
            return _UNKNOWN
        without = [n for n in names if not any(self._involves(claim.value, n, r) for r in rows)]
        extra = [r for r in rows if not any(self._involves(claim.value, n, r) for n in names)]
        if not without and (not extra or not complete):
            return _Finding(True, tuple(rows), counted=True)
        if without:
            return _Finding(False, (), (self._problem("PARTY_DIFFERS", claim.start, claim.end, f"Your records show no such payment with {without[0].label}."),))
        shown = ", ".join(sorted({self._other_side(r) for r in extra} - {""})[:4])
        return _Finding(False, (), (self._problem("LEFT_OUT", claim.start, claim.end, f"Your records also name {shown or 'others'}{say_rows(extra)}.", extra),))

    def _claim_overdrawn(self, claim: Claim) -> _Finding:
        days = [c.value for c in claim.scope.conds if c.kind == "day"]
        rows = [r for r in self.rows if not days or r.day <= min(d[1] for d in days)]
        if not rows or any(r.balance is None for r in rows) or len(days) != len(claim.scope.conds):
            return _UNKNOWN
        below = [r for r in rows if r.balance is not None and r.balance < 0]
        if days:
            first, last = max(d[0] for d in days), min(d[1] for d in days)
            if not self.records.covers(last, last):
                return _UNKNOWN
            if claim.value:  # "on October 24" or "by October 24": then, not at some time before
                then = [rows[-1], *(r for r in rows if r.day >= first)] if first != date.min else [rows[-1]]
                if below and not any(r in below for r in then):
                    return _UNKNOWN
                below = [r for r in then if r in below]
        if bool(below) == claim.value:
            return _Finding(True, tuple(below or rows[-1:]), counted=True)
        lowest = min(rows, key=lambda r: r.balance or Decimal(0))
        return _Finding(False, (), (self._problem("BALANCE_DIFFERS", claim.start, claim.end, f"The lowest balance in your records until then is {say_money(lowest.balance or Decimal(0), lowest.currency)} on {say_day(lowest.day)}{say_rows([lowest])}.", [lowest]),))

    def _claim_located(self, claim: Claim) -> _Finding:
        name, cond, *rest = claim.other
        codes, _, outside = cond.value
        recorded = self.records.countries_of(frozenset({name.key}))
        if not recorded and not name.unclear and not rest and not outside and name.key.startswith("memo:"):
            its = [r for r in self.rows if self.records.mentions(r, name.key)]  # "WIRE IN DUNMORE HOLDINGS LTD CYPRUS"
            if its and all(r.country and r.country not in codes for r in its):
                found = f"Your records give {' and '.join(sorted({country_name(r.country) for r in its}))}{say_rows(its)}."
                return _Finding(False, (), (self._problem("PLACE_DIFFERS", cond.start, cond.end, found, its),))
            return _Finding(True, tuple(its[:50])) if its and all(self._in_country((codes, "party", False), r) for r in its) else _UNKNOWN
        if not recorded or name.unclear:
            return _UNKNOWN
        kind = self.records.party_types.get(name.key)
        if rest and ((rest[0] in ("individual", "person")) != (kind == "PERSON") or kind not in ("PERSON", "BUSINESS")):
            return _UNKNOWN
        rows = tuple(r for r in self.rows if name.key in r.source | r.target)[:50]
        if bool(recorded & set(codes)) != outside:
            return _Finding(True, rows)
        return _Finding(False, (), (self._problem("PLACE_DIFFERS", cond.start, cond.end, f"Your records give {' and '.join(sorted(country_name(c) for c in recorded))}.", rows),))


    def _claim_role_located(self, claim: Claim) -> _Finding:
        """ "The receiving account belongs to a company in the Cayman Islands"."""
        cond, kind = claim.other
        codes, _, outside = cond.value
        keys = {k for r in self.rows for k in (r.target if claim.value == "to" else r.source) if k != HOME and not k.startswith("account:")}
        places = {k: self.records.countries_of(frozenset({k})) for k in keys}
        if not keys or not all(places.values()):
            return _UNKNOWN
        if kind and any(self.records.party_types.get(k) != ("PERSON" if kind in ("individual", "person") else "BUSINESS") for k in keys):
            return _UNKNOWN
        inside = [bool(found & set(codes)) != outside for found in places.values()]
        if all(inside):
            return _Finding(True, tuple(r for r in self.rows if keys & (r.source | r.target))[:50])
        if any(inside):
            return _UNKNOWN
        shown = " and ".join(sorted({country_name(c) for found in places.values() for c in found}))
        return _Finding(False, (), (self._problem("PLACE_DIFFERS", cond.start, cond.end, f"Your records give {shown}."),))


# ── One sentence ─────────────────────────────────────────────────────────────────────────────────

_HEDGE_RE = re.compile(
    r"\b(?:attempt\w*|tried|trying|plan\w*|intend\w*|request\w*|would|could|might|should|expect\w*|anticipat\w+|alleged\w*|reported\w*|appear\w*|seem\w*|suspect\w*|believ\w+|declin\w+|refus\w+|"
    r"cancel\w*|revers\w+|returned|reject\w*|fail\w*|propos\w+|if|whether|unless|typical\w*|usual\w*|normal\w*|claim\w*|stated|said|told|according|instructed|advised|asked|supposed\w*|presum\w+|"
    r"possib\w+|potential\w*|previous\w*|prior|another|other|others|additional|not|no|never|none|neither|nor|without|cannot|except|excluding|only|nothing|rather|instead|recall\w*|void\w*|stopped|"
    r"bounced|declared|promised|scheduled|estimated|projected|denied|disputed)\b|n't\b|\"",
    re.IGNORECASE,
)


def _judge_reading(judge: _Judge, claims: Sequence[Claim]) -> tuple[bool | None, list[Row], list[Problem], list[bool | None]]:
    judge.before, judge.used, judge.event, judge.by_figures, judge.sums, judge.impossible = judge.told, set(), (), True, [], False
    rows: list[Row] = []
    problems: list[Problem] = []
    truths: list[bool | None] = []
    for claim in claims:
        finding = judge.claim(claim)
        judge.by_figures = judge.by_figures and finding.counted
        truths.append(finding.truth)
        rows += finding.rows
        problems += finding.problems
    truth = False if False in truths else None if None in truths else True
    if truth and len(claims) > 1 and not (_within_the_last_dates(judge, claims) and _of_the_kind_just_named(judge, claims)):
        truth = None
    if truth and (short := _not_the_total(judge, claims[0])) is not None:
        return False, [], [short], [False, *truths[1:]]
    return truth, rows, problems, truths


def _pairs(claim: Claim) -> bool:
    """Whether it sets one list beside another: these amounts, and these days."""
    lists = (*claim.scope.lists, *(claim.group.bits.lists if claim.group is not None else ()))
    return sum(len(x.items) > 1 for x in lists) > 1


_IN_TOTAL = re.compile(r"\b(?:in total|in all|altogether|all told|overall|in aggregate|taken together|in sum)\b\s*,?\s*$", re.IGNORECASE)


def _not_the_total(judge: _Judge, claim: Claim) -> Problem | None:
    """ "In total the customer wired $27,500 to Corvane" is about all that was wired there, not about one wire of that size."""
    if claim.form not in ("rows", "money"):
        return None
    opening = re.match(r"\s*(?:in total|in all|altogether|all told|overall|in aggregate|taken together|in sum)\b\s*,?\s*", judge.flat[claim.start : claim.start + 24], re.IGNORECASE)
    if opening is None and _IN_TOTAL.search(judge.flat[max(0, claim.start - 24) : claim.start]) is None:
        return None
    conds = (*(claim.group.conds if claim.group is not None else ()), *claim.scope.conds)
    sizes = [c for c in conds if c.kind == "amount"] 
    if claim.form == "money" and isinstance(claim.value, tuple) and isinstance(claim.value[0], Value):
        sizes = [Cond("amount", claim.value[0], claim.value[0].start, claim.value[0].end)]
    measured = (*claim.scope.measures, *(claim.group.bits.measures if claim.group is not None else ()))
    if len(sizes) != 1 or sizes[0].value.bound or measured or (claim.group is not None and claim.group.number is not None):
        return None
    yes, maybe = judge._select((*(c for c in conds if c.kind not in ("amount", "rel")), *(claim.group.meanings[0] if claim.group is not None else ())))
    rows = judge._rows_of(yes)
    if maybe or not rows or len({r.currency for r in rows}) > 1 or _fits(sizes[0].value, _sum(rows), rounded=True):
        return None
    found = f"Your records show {say_count(len(rows), 'transaction')} of this kind, adding up to {say_money(_sum(rows), rows[0].currency)}{say_rows(rows)}."
    return judge._problem("TOTAL_DIFFERS", sizes[0].start, sizes[0].end, found, rows)


def _of_the_kind_just_named(judge: _Judge, claims: Sequence[Claim]) -> bool:
    """ "The cash was brought to three branches: five deposits were made at Millbrook": five cash deposits, and not four and a check.

    When only the kinder meaning is true, nothing is made false by it, but it is not confirmed either.
    """
    keep = judge.before, set(judge.used), judge.event, judge.by_figures, list(judge.sums)
    try:
        for index, claim in enumerate(claims):
            group = claim.group
            if index == 0 or group is None or group.label not in ("deposit", "withdrawal") or any(c.kind == "method" for c in (*group.conds, *claim.scope.conds)):
                continue
            inward = group.label == "deposit"
            named = [c for c in claims[:index] if c.group is not None and c.group.label in ("cash", f"cash {group.label}") and not any(k.kind == "way" and k.value is not inward for k in (*c.scope.conds, *c.group.conds))]
            if named and judge.claim(replace(claim, group=replace(group, conds=(*group.conds, Cond("method", CASH_KINDS))))).truth is not True:
                return False
    finally:
        judge.before, judge.used, judge.event, judge.by_figures, judge.sums = keep
    return True


def _of_the_cash_before(judge: _Judge, verdict: _Verdict, before: _Said) -> bool | None:
    """ "Cash was brought to three branches. Five deposits were made at Millbrook.": whether it is true of the cash alone. None when nothing in it could mean that."""
    rows = judge._rows_of(before.rows)
    if len(rows) < 2 or not all(r.kind in CASH_KINDS for r in rows) or verdict.status not in ("MATCHES", "CONTRADICTS"):
        return None
    asked = False
    keep = judge.before, set(judge.used), judge.event, judge.by_figures, list(judge.sums)
    try:
        for claim in verdict.claims:
            group = claim.group
            if group is None or group.label not in ("deposit", "withdrawal") or group.number is None or group.pick or any(c.kind == "method" for c in (*group.conds, *claim.scope.conds)):
                continue
            if not all((r.inflow is True) is (group.label == "deposit") for r in rows):
                continue
            asked = True
            if judge.claim(replace(claim, group=replace(group, conds=(*group.conds, Cond("method", CASH_KINDS))))).truth is not True:
                return False
    finally:
        judge.before, judge.used, judge.event, judge.by_figures, judge.sums = keep
    return True if asked else None


def _within_the_last_dates(judge: _Judge, claims: Sequence[Claim]) -> bool:
    """ "$17,203 came in and $12,989 went out between September 1 and October 14": the dates at the end are those of both.

    Nothing is made false by it, since they may also belong to the last part alone. But then it is not confirmed either.
    """
    span = next((c for c in claims[-1].scope.conds if c.kind == "day" and c.value[0] != c.value[1] and c.start > claims[-1].start), None)
    if span is None or claims[-1].form not in ("rows", "money"):
        return True
    keep = judge.before, set(judge.used), judge.event, judge.by_figures, list(judge.sums)
    try:
        return all(claim.form not in ("rows", "money") or claim.dated() or claim.frame or judge.claim(replace(claim, scope=claim.scope + Bits((span,)))).truth is True for claim in claims[:-1])
    finally:
        judge.before, judge.used, judge.event, judge.by_figures, judge.sums = keep


@dataclass(frozen=True)
class _Verdict:
    status: Status
    reason: str
    rows: tuple[Row, ...] = ()
    problems: tuple[Problem, ...] = ()
    confirmed: tuple[tuple[int, int], ...] = ()
    unconfirmed: tuple[tuple[int, int], ...] = ()
    claims: tuple[Claim, ...] = ()


_OF_ALL_TOGETHER = "Your file also holds other people's transactions. This is true of all of them together, not of the customer's own."


_SAYS_WHOSE = frozenset({
    "customer", "customers", "account", "accounts", "subject", "client", "member", "holder", "accountholder", "cardholder", "business", "company", "entity", "user", "owner",
    "he", "she", "they", "it", "him", "her", "them", "his", "hers", "their", "theirs", "its", "who", "whom", "whose",
})


def _settle_whose(own: _Verdict, everybodys: _Verdict, others: frozenset[str], *, of_those_cited: bool) -> _Verdict:
    """The file holds other people's transactions too. A report is about the customer, so their own decide.

    "There were 10 transactions" may not turn green because ten people had one each. `others` are the people the sentence
    names itself. When every transaction it rests on involves one of them, it is judged on those. `of_those_cited`: a draft
    lists the transactions it is about, and this sentence of it does not say whose they are.
    """
    if own.status == "MATCHES":
        return own
    if everybodys.status == "MATCHES":
        if of_those_cited or (everybodys.rows and all(others & (r.source | r.target) for r in everybodys.rows)):
            return everybodys
        return _Verdict("NEEDS_A_PERSON", _OF_ALL_TOGETHER, (), (), (), everybodys.confirmed)
    if others:
        return everybodys
    return own if own.status == everybodys.status or own.status == "NEEDS_A_PERSON" else everybodys


def _judge_sentence(judge: _Judge, tokens: Sequence[Token], parser: Parser, start: int, end: int) -> _Verdict:
    """Try every reading of a sentence. One reading that agrees is enough; a contradiction needs all of them to fail."""
    readings: list[tuple[bool | None, list[Row], list[Problem], list[bool | None], tuple[Claim, ...]]] = []
    seen: set[tuple[Claim, ...]] = set()
    all_read = True
    passed_over: tuple[Claim, ...] = ()
    try:
        for claims in parser.sentences():
            if claims in seen:
                continue
            seen.add(claims)
            truth, rows, problems, truths = _judge_reading(judge, claims)
            if truth is False and any(t.text == "respectively" for t in tokens) and not any(_pairs(c) for c in claims):
                truth, judge.impossible = None, True  # "in July, August and September respectively" says which goes with which, and this reading does not
            if judge.impossible and truth is None:
                passed_over = passed_over or claims
                continue
            if truth and left_over(tokens, claims):
                truth, truths = None, [None] * len(truths)  # it agrees only because a word was passed over
            if truth and judge.by_figures:
                return _Verdict("MATCHES", "Agrees with your records.", tuple(dict.fromkeys(rows)), (), ((start, end),), (), claims)
            readings.append((truth, rows, problems, truths, claims))
            if len(readings) >= MAX_READINGS:
                all_read = False
                break
    except TooLong:
        all_read = False
    if not readings and passed_over:
        return _Verdict("NEEDS_A_PERSON", "Your records do not show this either way.", (), (), (), tuple((c.start, c.end) for c in passed_over), passed_over)
    failed = [r for r in readings if r[0] is False]
    agreed = [r for r in readings if r[0]]
    if agreed and not failed and all_read and not judge.by_figures_only:
        # "No wire came in", "every deposit was in cash": no figure tells which reading was meant, so none may fail.
        return _Verdict("MATCHES", "Agrees with your records.", tuple(dict.fromkeys(agreed[0][1])), (), ((start, end),), (), agreed[0][4])
    if readings and failed and len(failed) == len(readings) and all_read:  # a reading nobody got to might have agreed
        best = min(failed, key=lambda r: (any(c.group is not None and c.group.label.isdigit() for c in r[4]), len(r[2]), len(r[4]), not any(p.record_ids for p in r[2]), -len(r[1])))  # the one that comes nearest explains it best
        return _Verdict("CONTRADICTS", best[2][0].found if best[2] else "", tuple(dict.fromkeys(best[1])), tuple(best[2]), (), (), best[4])
    if readings:
        best = max(readings, key=lambda r: sum(t is True for t in r[3]))
        done = [(c.start, c.end) for c, t in zip(best[4], best[3], strict=True) if t]
        left = [(c.start, c.end) for c, t in zip(best[4], best[3], strict=True) if not t]
        reason = "Part of it agrees with your records. The rest they do not show." if done else "Your records do not show this either way."
        return _Verdict("NEEDS_A_PERSON", reason, tuple(dict.fromkeys(best[1])) if done else (), (), tuple(done), tuple(left), best[4])
    return _judge_parts(judge, tokens, parser, start, end)


def _judge_parts(judge: _Judge, tokens: Sequence[Token], parser: Parser, start: int, end: int) -> _Verdict:
    """The sentence has words the grammar does not know. Parts of it may still be plainly wrong."""
    known = VOCABULARY | GLUE | judge.records.memo_words
    strange = [(t.start, t.end) for t in tokens if t.kind == "w" and t.text not in known and t.text != "'s"]
    if not strange:
        strange_words: tuple[tuple[int, int], ...] = ()
    else:
        strange_words = _merge(strange, judge.flat)
    problems: list[Problem] = []
    confirmed: list[tuple[int, int]] = []
    rows: list[Row] = []
    judge.narrowed = True
    try:
        if _HEDGE_RE.search(judge.flat[start:end]) is None:
            opinions = [t for t in tokens if JUDGEMENT_RE.fullmatch(t.text)]
            if opinions and all(any(t.start == a for t in opinions) for a, _ in strange):
                truth, rows, problems = _judge_calmly(judge, [t for t in tokens if t not in opinions], parser)
                if truth:
                    words = ", ".join(f'"{judge.flat[t.start : t.end]}"' for t in opinions[:3])
                    return _Verdict("NEEDS_A_PERSON", f"The figures agree with your records. Whether {words} is the right word is for a person to say.", tuple(dict.fromkeys(rows)), (), ((start, end),),
                                    tuple((t.start, t.end) for t in opinions))
            aside = _brackets_with(tokens, strange)
            if not problems and aside:  # "Downtown Branch (123 Main St, Anytown): 8 deposits": the rest can still be compared
                left = [t for t in tokens if not any(a <= t.start and t.end <= b for a, b in aside)]
                truth, rows, problems = _judge_calmly(judge, left, parser)
                if truth:
                    confirmed = [(left[0].start, aside[0][0]), *([(aside[-1][1], left[-1].end)] if left[-1].start >= aside[-1][1] else [])]
            if not problems and not rows:
                rows, problems = _judge_a_list(judge, tokens, parser)
            if not problems and not rows:
                rows, problems, confirmed = _judge_islands(judge, tokens, parser, strange)
    finally:
        judge.narrowed = False
    evidence = tuple(dict.fromkeys(rows))
    if problems and any(t.text == "respectively" for t in tokens):
        problems = []  # a part of it says nothing about which goes with which
    if problems:
        return _Verdict("CONTRADICTS", problems[0].found, evidence, tuple(problems), tuple(confirmed), strange_words)
    if strange_words:
        words = ", ".join(f'"{judge.flat[a:b]}"' for a, b in strange_words[:10]) + ("." if len(strange_words) <= 10 else f", and {len(strange_words) - 10} more.")
        if all(set(name_words(judge.flat[a:b])) <= judge.records.heading_words for a, b in strange_words):
            names = ", ".join(f'"{judge.flat[a:b]}"' for a, b in strange_words)
            return _Verdict("NEEDS_A_PERSON", f"Your records name {names} above their table and say no more about it. Please compare this by hand.", evidence, (), tuple(confirmed), strange_words)
        lead = "Part of it agrees with your records. They" if confirmed or evidence else "Your records"
        return _Verdict("NEEDS_A_PERSON", f"{lead} say nothing about {words}", evidence, (), tuple(confirmed), strange_words)
    return _Verdict("NEEDS_A_PERSON", "I could not work out what this sentence claims. Please compare it by hand.", evidence, (), tuple(confirmed), ((start, end),))


def _brackets_with(tokens: Sequence[Token], strange: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """The brackets that hold every word nobody knows, when there are such words and none stands outside them."""
    spans: list[tuple[int, int]] = []
    opened = -1
    for token in tokens:
        if token.kind == "(":
            opened = token.start
        elif token.kind == ")" and opened >= 0:
            if any(opened <= a and b <= token.end for a, b in strange):
                spans.append((opened, token.end))
            opened = -1
    return spans if spans and all(any(a <= x and y <= b for a, b in spans) for x, y in strange) else []


def _again(parser: Parser, tokens: Sequence[Token]) -> Parser:
    return Parser(tokens, printed=parser.printed, home_known=parser.home_known, pronoun_safe=parser.pronoun_safe, memo_words=parser.memo_words, inherited=parser.inherited, period=parser.inherited_period, account_words=parser.account_words)


def _judge_calmly(judge: _Judge, tokens: Sequence[Token], parser: Parser) -> tuple[bool | None, list[Row], list[Problem]]:
    """The same sentence without its words of judgement: "structured", "suspicious"."""
    if not tokens:
        return None, [], []
    wrong: list[Problem] = []
    readings = 0
    try:
        for claims in _again(parser, tokens).sentences():
            truth, rows, problems, _ = _judge_reading(judge, claims)
            if truth:
                return True, rows, []
            readings += 1
            if truth is None:
                wrong = []
                break
            wrong = wrong or problems
            if readings >= MAX_READINGS:
                break
    except TooLong:
        return None, [], []
    return (False, [], wrong) if wrong else (None, [], [])


def _judge_a_list(judge: _Judge, tokens: Sequence[Token], parser: Parser) -> tuple[list[Row], list[Problem]]:
    """ "Checks payable to Doe's Auto Sales were as follows: 06/04 $9,800; 06/05 $9,800": every entry must exist."""
    colon = next((i for i, t in enumerate(tokens) if t.text == ":"), None)
    if colon is None:
        return [], []
    fresh = _again(parser, tokens)
    try:
        entries = next((found for found, j in fresh.items(colon + 1) if fresh.is_end(j)), None)
        if entries is None or not all({"amount", "day"} <= {c.kind for c in entry} for entry in entries):
            return [], []
        named = [g for i in range(colon) for g, _ in fresh.group(i, ()) if g.label != "transaction" and g.end <= tokens[colon].start]
    except TooLong:
        return [], []
    if not named:
        return [], []
    head = named[0]
    found = Items(entries, tokens[colon + 1].start, tokens[-1].end)
    group = replace(head, quant="bare", number=None, whole=None, pick="", bits=Bits(), conds=tuple(c for c in head.conds if c.kind in ("way", "method", "day")))
    finding = judge.claim(Claim("rows", head.start, tokens[-1].end, group, Bits(lists=(found,))))
    return list(finding.rows), list(finding.problems) if finding.truth is False else []


def _judge_islands(judge: _Judge, tokens: Sequence[Token], parser: Parser, strange: Sequence[tuple[int, int]]) -> tuple[list[Row], list[Problem], list[tuple[int, int]]]:
    """Clauses that can be read on their own, between words that cannot."""
    rows: list[Row] = []
    problems: list[Problem] = []
    confirmed: list[tuple[int, int]] = []
    position = 0
    for begin in [0, *(i + 1 for i, t in enumerate(tokens) if t.text in (",", ";", ":", "and", "while", "but"))]:
        if begin < position or begin >= len(tokens):
            continue
        longest, claims = 0, list[Claim]()
        parser.steps = 0
        try:
            for claim, j in parser.clause(begin, ()):
                stops = j >= len(tokens) or tokens[j].kind != "w" or tokens[j].text in _AFTER_A_CLAUSE
                if stops and j - begin >= 3 and j >= longest:
                    claims = [*claims, claim] if j == longest else [claim]
                    longest = j
        except TooLong:
            continue
        if not claims:
            continue
        clean_start = begin == 0 or begin == position + 1 or (begin == position + 2 and tokens[begin - 1].text in ("and", "while", "but"))
        # A full stop in the middle belongs to a word nobody knows ("Sp. z o.o."), and the clause goes on after it.
        clean_end = longest >= len(tokens) or tokens[longest].kind == ";" or (tokens[longest].kind == "." and longest == len(tokens) - 1) or (longest + 1 < len(tokens) and tokens[longest].text == "," and tokens[longest + 1].text in ("and", "while", "but"))
        judge.narrowed = not (clean_start and clean_end)
        position = longest
        answers = [_judge_reading(judge, (c,)) for c in dict.fromkeys(claims)]
        # "a dividend and [an interest payment, which together came to ...]": a part that starts in the middle may lack half
        # of its subject, and one that counts time from another event may count from the wrong one.
        apart = begin >= 1 and (tokens[begin - 1].text == ";" or (begin >= 2 and tokens[begin - 1].text in ("and", "while", "but") and tokens[begin - 2].text == ","))
        plain_event = all((c.form == "money" and not c.scope.measures) or (c.group is not None and c.group.quant == "a" and not c.group.bits.measures and not c.scope.measures) for c in claims)
        timed = any(x.kind == "rel" for c in claims for x in _every_cond(c))
        firm = not timed and (clean_start or (apart and plain_event))
        agreed = next((a for a in answers if a[0]), None)
        if agreed is not None:
            confirmed.append((claims[0].start, claims[0].end))
            rows += agreed[1]
        elif firm and all(a[0] is False for a in answers):
            # "was transferred [from savings]": cut off before the words that say which way it went
            cut = longest < len(tokens) and tokens[longest].text in ("from", "to", "into", "out", "in", "by", "through", "via")
            if longest + 1 < len(tokens) and tokens[longest].text == "," and (tokens[longest + 1].kind == "N" or tokens[longest + 1].text in _METHOD_LIST) and any(t.text in ("and", "or") for t in tokens[longest + 2 : longest + 8]):
                continue  # "by wire, Zelle and cash withdrawal": the list goes on, and what was read is only its first part
            problems += [p for p in answers[0][2] if not (cut and p.code in ("DIRECTION_REVERSED", "METHOD_DIFFERS", "COUNT_DIFFERS", "TOTAL_DIFFERS", "PARTY_DIFFERS"))]
    return rows, problems, confirmed


def _every_cond(claim: Claim) -> list[Cond]:
    parts = claim.other if isinstance(claim.other, tuple) else ()
    return [*claim.scope.conds, *(claim.group.conds if claim.group is not None else ()), *(x for p in parts if isinstance(p, Claim) for x in _every_cond(p))]


_METHOD_LIST = frozenset("zelle venmo ach wire wires check checks cash card cards atm paypal transfer transfers debit credit crypto bitcoin".split())
_AFTER_A_CLAUSE = frozenset("and while but as for by which who to from after before with in at because since although though when where during through despite resulting".split())


# ── What the sentence before was about ──────────────────────────────────────────────────

_POINTS_BACK = re.compile(r"(?:the\s+)?(?:these|those|such|aforementioned|above|foregoing|said|this|that)\b|.{0,24}\bof (?:these|those)\b", re.IGNORECASE)
_SPEAKS_OF_THE_ACCOUNT = re.compile(r"\b(?:only|all|every|any|none|never|always|total|totals|altogether|percent|percentage|majority|most|entire|whole|other|others|combined|aggregate|sole|single)\b|%", re.IGNORECASE)
_OF_THE_WHOLE = re.compile(r"\b(?:overall|throughout|(?:entire|whole) (?:period|account|statement|review|history)|review period|period (?:under|of) review)\b", re.IGNORECASE)
_SPEAKS_OF_ALL = frozenset({"the", "every", "whole", "no", "only", "most", "half", "nearly", "but"})
_VAGUE = frozenset("frequent several numerous multiple many structured suspicious unusual regular repeated large various substantial".split())
# "These were the only wires", "they made up half of all deposits": to compare them with the rest, the rest must be looked at too.
_COMPARES = frozenset(
    "only largest biggest highest smallest lowest first last earliest latest most least other others another any never no none without else majority half percent percentage share quarter third remaining remainder rest".split()
)
_SOME_FIRM = re.compile(r"\b(?:the|this) (?:company|business|firm|entity|corporation)\b", re.IGNORECASE)  # after "wires were sent to Kestrel Row LLC", that may be Kestrel Row
_NOT_CLEAR = "It is not clear which transactions this points back to. The records bear it out for some readings only, or for none that is certain."


@dataclass(frozen=True)
class _Said:
    """What one statement was about, for the statements after it: "In March he made ten cash deposits. These deposits ..."."""

    rows: int  # a mask over the records
    sure: bool  # false when the statement has words that may narrow it to fewer rows than were found
    period: tuple[date, date] | None
    block: int  # the paragraph it stands in
    stated: bool = False  # it says "in March" or "between ... and ...", and does not only tell of single days
    label: str = ""  # what its transactions are called, when it speaks of one kind only: "cash deposit"
    right: bool = False  # the records bear it out, so what points back to it stands on firm ground
    another_day: bool = False  # it gives a day of its own and was not understood: "that day" after it is not the day of the sentence before it


def _about_a_set(claims: Sequence[Claim]) -> bool:
    """Whether it counts, adds up or speaks of all of something, and does not tell of a single event."""
    return all(
        c.form != "money" and (c.group is None or (c.group.quant not in ("a", "another", "bare", "mass") or bool(c.scope.measures or c.group.bits.measures)) and (c.group.quant != "count" or (c.group.number or 0) > 1 or bool(c.group.bound)))
        for c in claims
    )


def _every_claim(claims: Iterable[Claim]) -> Iterator[Claim]:
    for claim in claims:
        yield claim
        yield from _every_claim(p for p in (claim.other if isinstance(claim.other, tuple) else (claim.other,)) if isinstance(p, Claim))


def _groups_of(claims: Iterable[Claim]) -> list[Group]:
    out: list[Group] = []
    for claim in claims:
        parts = claim.other if isinstance(claim.other, tuple) else (claim.other,)
        out += [g for g in (claim.group, *(p for p in parts if isinstance(p, Group))) if g is not None]
        for cond in (*claim.scope.conds, *(claim.group.conds if claim.group is not None else ())):  # "two days after the second deposit"
            if cond.kind == "rel" and cond.value.anchor is not None:
                out += [cond.value.anchor] if isinstance(cond.value.anchor, Group) else _groups_of([cond.value.anchor]) if isinstance(cond.value.anchor, Claim) else []
        out += _groups_of(p for p in parts if isinstance(p, Claim))
    return out


class _Context:
    """Judges a statement again on the transactions the report has just spoken of.

    "Ten cash deposits were made in March. These deposits totaled $95,000." The second sentence is true or false of the ten,
    not of every cash deposit on file. When the readings disagree, a person has to say which was meant.
    """

    def __init__(self, judge: _Judge, said: Sequence[_Said], block: int, again: Callable[[int, bool], _Verdict]) -> None:
        self.said = said
        self.judge = judge
        self.near = [s for s in said if s.block == block]
        self.far = [s for s in said if s.block == max((x.block for x in said if x.block < block and x.rows), default=-1)]
        self.again = again  # (the rows that count, only by figures) -> what becomes of the sentence

    def settle(self, first: _Verdict, dated: bool, spelled_out: bool = False, counted_before: bool = False) -> _Verdict:
        """`spelled_out`: the sentence said "they" or "the first", and was given the noun of the sentence before.

        `counted_before`: it said "the three wires", and the account has more than three.
        """
        if not first.claims or (first.status not in ("MATCHES", "CONTRADICTS") and not spelled_out and not counted_before):
            return first
        judge, everything = self.judge, self.judge.everything
        whole = bool(_OF_THE_WHOLE.search(judge.flat[first.claims[0].start : max(c.end for c in first.claims)]))
        pointing: list[tuple[int, bool]] = []  # the rows a set could be, and whether it is several
        generic = elliptic = plainly = False
        others = 0  # rows that a set could be which does not point back: "It was followed by a wire of $9,000"
        for claim in _every_claim(first.claims):
            if claim.group is None:
                others |= judge._select(c for c in claim.scope.conds if c.kind in ("method", "way"))[0]
        named: list[tuple[int, int, bool]] = []  # where the sets are named, and whether each plainly points back
        groups = _groups_of(first.claims)
        for group in groups:
            words = judge.flat[group.start : max(group.head[1], group.start)].strip().lower()
            bare_amount = _is_an_amount(group, words)
            back = _POINTS_BACK.match(words) is not None or bare_amount or (spelled_out and group.head[0] == group.head[1])  # the noun was put in: the report has no word there
            fits = 0
            for meaning in group.meanings:
                # "The last of them, on May 21, was for $3,488": the day tells about the last one. It does not say what it is the last of.
                choosing = judge._told_of_pick(group, judge._apart_from_the_rest(group))[0] if group.pick else group.conds
                yes, maybe = judge._select((*(c for c in choosing if c.kind != "rel" and not (group.pick and c.kind in ("day", "amount"))), *meaning))
                fits |= yes | maybe
            if not back and (whole or not (group.quant in _SPEAKS_OF_ALL or group.pick)):
                others |= fits
                continue
            pointing.append((fits, group.plural or bool(group.pick) or group.quant not in ("the", "a", "bare") or (bare_amount and words not in ("the amount", "this amount", "that amount"))))
            generic = generic or group.label == "transaction"
            plainly = plainly or back
            elliptic = elliptic or bare_amount
            named.append((group.start, max(group.head[1], group.start), back))
        nearest, sure, wider = everything, True, [everything]
        left_out = 0  # rows of the same kind that the sentence before was not about
        found = False
        if counted_before and len(pointing) != 1:
            return first
        for fits, several in pointing:
            rows, certain, unions = self._spoken_of(fits, several, self.near)
            if not rows:  # a new paragraph, but it still speaks of what the last one told
                rows, still, unions = self._spoken_of(fits, several, self.far)
                if first.status == "MATCHES" and not plainly and not still:
                    rows, still, unions = 0, True, []  # "The cash deposits ..." opens a paragraph: they may well be all there are
                certain = certain and still
            sure = sure and certain
            if rows:
                found = True
                nearest &= ~fits | rows
                left_out |= fits & ~rows
                wider += [everything & ~fits | u for u in unions]
        # In "they were the largest wires on the account", "the largest wires" is what they are compared with.
        if found and self._compares_with_the_rest(first, [(a, b) for a, b, back in named if back or not plainly]):
            return _open(first, "This compares the transactions just spoken of with others, which a person has to do.")
        if elliptic and not found:
            return _open(first, "The sentence does not say which transactions the amount is about.")
        if not found and not dated and not whole:
            last = next((s for s in reversed(self.near) if s.period is not None), None)
            if last is not None and first.status == "MATCHES" and not last.stated and _about_a_set(first.claims):
                last = None  # after a sentence about one day, "five of the cash deposits were made at Eastgate" is about the account
            if last is not None:
                yes, maybe = judge._select((Cond("day", last.period),))
                nearest = yes | maybe
        if dated and found and first.status == "MATCHES" and not plainly and not all(any(r is judge.rows[i] for i in range(len(judge.rows)) if nearest >> i & 1) for r in first.rows):
            return first  # "The largest deposit was $9,800 on April 6", after a sentence about March: its own day says that it is not about those
        if not sure:
            return _open(first, "The sentence before may speak of fewer transactions than your records show, so it is not certain which this one means." if first.status == "MATCHES" else _NOT_CLEAR)
        if nearest == everything:
            return first
        now = self.again(nearest, first.status == "CONTRADICTS" and not (plainly and found))  # "these" are the ones just named, with or without a figure
        if now.status == "MATCHES" and first.status == "CONTRADICTS" and not plainly and (not found or _SPEAKS_OF_THE_ACCOUNT.search(judge.flat[first.claims[0].start : max(c.end for c in first.claims)])):
            # After a sentence about March 12, "the customer sent only one wire" is true of that day and false of the account. What came before never makes such a sentence green.
            what = "the transactions the report has just spoken of" if found else "the dates the report has just spoken of"
            return _open(first, f"This is true of {what}, but not of the whole account. Say which is meant.")
        if now.status == "MATCHES":
            return now
        if first.status == "MATCHES":
            what = "the transactions the report has just spoken of" if found else "the dates the report has just spoken of"
            return _open(first, f"This is true of the whole account, but not of {what}. Check which is meant.")
        certain = not (generic and len(groups) > 1) and not others & left_out
        others_too = [w for w in dict.fromkeys(wider) if w not in (nearest, everything)]
        others_too = others_too if len(others_too) <= 5 else [*others_too[:4], others_too[-1]]  # the nearest and the widest, or a long paragraph takes seconds
        if now.status == "CONTRADICTS" and certain and all(self.again(w, True).status == "CONTRADICTS" for w in others_too):
            # What the file holds is said of the whole file: "your records have no such wire" must not be said of a part of it.
            of_a_part = any(p.found.startswith("Your records have no") or p.code == "COUNT_DIFFERS" for p in now.problems) and not any(p.code == "COUNT_DIFFERS" for p in first.problems)
            return now if found and now.problems and not of_a_part else first
        return _open(first, _NOT_CLEAR)

    def _compares_with_the_rest(self, first: _Verdict, named: Sequence[tuple[int, int]]) -> bool:
        start, end = first.claims[0].start, max(c.end for c in first.claims)
        words = [(m.group(0).lower(), start + m.start()) for m in re.finditer(r"[A-Za-z]+", self.judge.flat[start:end])]
        return any(word in _COMPARES and not any(a <= at < b for a, b in named) for word, at in words)

    @staticmethod
    def _spoken_of(fits: int, several: bool, said: Sequence[_Said]) -> tuple[int, bool, list[int]]:
        """The set a phrase points back to: the last one named, or the single events told one after the other. And every wider one."""
        run = chosen = union = events = 0
        sure, unions = True, list[int]()
        for s in reversed(said):
            rows = s.rows & fits
            if not chosen:
                sure = sure and s.sure
            if not rows:
                continue
            union |= rows
            unions.append(union)
            if chosen:
                continue
            if not several or (rows.bit_count() > 1 and run.bit_count() < 2):
                chosen = rows
            elif rows.bit_count() > 1:
                chosen = run
            else:
                run |= rows
                events += 1
        chosen = chosen or (run if run.bit_count() > 1 else 0)
        if run.bit_count() < events:  # two payments of the same amount on one day: which row each sentence meant is not certain
            sure = False
        return chosen, sure, [u for u in unions if u.bit_count() > 1 or not several]


_PLACES = frozenset({"at", "place_is", "both"})
_PARTIES = frozenset("senders companies people individuals parties recipients beneficiaries payees counterparties entities firms persons customers businesses originators remitters".split())
_AS_IN_THE_RECORDS = frozenset("namely identified listed shown named in the records export statement file as".split())
_THRESHOLD_WORDS = frozenset("reporting ctr currency transaction report federal bsa cash".split())


def _without_what_is_known(tokens: Sequence[Token]) -> list[Token]:
    """Leave out what needs no records: that $10,000 is the reporting threshold (31 CFR 1010.311), and how many names a list has.

    "Below the $9,000 reporting threshold" and "at three branches: Eastgate and Millbrook" are not left out, because they are not so.
    """
    out = list(tokens)
    for i in range(2, len(out)):  # nobody is a source of outgoing funds, or a recipient of incoming ones
        wrong_way = {"source": ("outgoing", "outbound"), "sender": ("outgoing", "outbound"), "recipient": ("incoming", "inbound"), "beneficiary": ("incoming", "inbound"), "receiver": ("incoming", "inbound")}.get(out[i - 2].text, ())
        if out[i - 1].text == "of" and out[i].text in wrong_way:
            out[i] = replace(out[i], text=f"{out[i].text} the wrong way")
            return out
    for i, token in enumerate(out):
        if token.kind == "M" and token.fact is not None:
            end = next((j for j in range(i + 1, min(i + 7, len(out))) if out[j].text not in _THRESHOLD_WORDS), len(out))
            if end < len(out) and out[end].text in ("threshold", "limit", "requirement", "level") and end > i + 1:
                if token.fact.amount != 10_000 or token.fact.currency != "USD":
                    out[end] = replace(out[end], text="a threshold that does not exist")
                    return out
                first = i - 1 if i and out[i - 1].text in ("the", "a") else i
                return [*out[:first], token, *out[end + 1 :]]
    for i, token in enumerate(out):
        if token.kind != "Q" or token.fact is None or i == 0 or out[i - 1].text not in ("at", "in", "from", "to", "by"):
            continue
        whose = ("branches", "locations", "offices") if out[i - 1].text in ("at", "in") else _PARTIES
        noun = next((j for j in range(i + 1, min(i + 4, len(out))) if out[j].text in whose), None)
        if noun is None or any(t.text not in ("different", "separate", "distinct", "bank", "other", "unrelated") for t in out[i + 1 : noun]) or noun + 1 >= len(out):
            continue
        named = noun + 2 if out[noun + 1].text in (":", ",") else 0
        told = next((k for k in range(named, min(named + 7, len(out))) if out[k].text in ("namely", "as") and all(t.text in _AS_IN_THE_RECORDS for t in out[named : k + 1])), None) if named else None
        named = told + 1 if told is not None else named
        if not named or (out[noun + 1].text == "," and told is None):
            continue
        rest = [t.text for t in out[named:] if t.text != "."]
        listed = sum(1 for k, w in enumerate(rest) if w == "," or (w == "and" and rest[k - 1] != ",")) + 1
        if listed == int(token.fact.amount) and all(t.kind in ("w", "N", ",") for t in out[named:-1]):
            return [*out[:i], *out[named:]]
    return out


_TIMES_AS_MUCH = {"twice": 200, "double": 200, "three": 300, "four": 400, "five": 500}


def _times_as_much(tokens: list[Token]) -> list[Token]:
    """ "The credits were more than twice the payroll deposits": more than 200 percent of them. "Credits came to $9 and debits to $8": debits came to $8."""
    text = [t.text for t in tokens]
    for i in range(1, len(tokens) - 2):
        if text[i] not in _TIMES_AS_MUCH or text[i - 1] not in ("than", "to", "were", "was", "about", "roughly"):
            continue
        end = i + 2 if text[i + 1] == "times" else i + 1
        if text[i] in ("three", "four", "five") and end == i + 1:
            continue
        while end < len(tokens) and text[end] in ("the", "amount", "sum", "total", "value", "of", "as", "much"):
            end += 1
        verb = next((k for k in range(i - 1, max(-1, i - 6), -1) if text[k] in ("were", "was", "totaled", "came", "amounted", "equaled")), None)
        if verb is None or end >= len(tokens) or tokens[end].kind not in ("w", "N"):
            return tokens
        limit = [t for t in tokens[verb + 1 : i] if t.text not in ("to", "for")]
        rate = Token("R", f"{_TIMES_AS_MUCH[text[i]]} percent", tokens[i].start, tokens[end - 1].end, fact=Fact("PERCENT", tokens[i].start, tokens[end - 1].end, amount=Decimal(_TIMES_AS_MUCH[text[i]])))
        return [*tokens[:verb], replace(tokens[verb], text="were"), *limit, rate, Token("w", "of", rate.end, rate.end), *tokens[end:]]
    for i in range(3, len(tokens) - 3):  # "Credits came to $18,709 and debits to $16,463"
        if text[i] == "and" and tokens[i - 1].kind == "M" and text[i - 2] == "to" and text[i - 3] in ("came", "amounted"):
            to = next((k for k in range(i + 2, min(i + 5, len(tokens) - 1)) if text[k] == "to"), None)
            if to is not None and text[to - 1] not in ("came", "amounted") and tokens[to + 1].kind == "M" and all(t.kind == "w" for t in tokens[i + 1 : to]):
                return [*tokens[:to], replace(tokens[i - 3], start=tokens[to].start, end=tokens[to].start), *tokens[to:]]
    return tokens


def _came_from(tokens: list[Token]) -> list[Token]:
    """ "The wires were sent by Castlebray, Ostrova and Thornquist": they came from them."""
    for i in range(1, len(tokens) - 3):
        if tokens[i].text in ("was", "were") and tokens[i + 1].text in ("sent", "wired", "originated") and tokens[i + 2].text == "by" and tokens[i + 3].kind == "N" and (name := tokens[i + 3].name) is not None and name.key != HOME and not name.place:
            return [*tokens[:i], replace(tokens[i], text="came", end=tokens[i + 1].end), replace(tokens[i + 2], text="from"), *tokens[i + 3 :]]
    return tokens


def _share_in_full(tokens: list[Token]) -> list[Token]:
    """ "Sable Reef accounted for 71 percent of all incoming wires": the wires from Sable Reef did."""
    if len(tokens) < 7 or tokens[0].kind != "N" or tokens[0].name is None or tokens[0].name.key == HOME or [t.text for t in tokens[1:3]] != ["accounted", "for"]:
        return tokens
    share = next((k for k in range(3, 6) if tokens[k].kind == "R"), None)
    if share is None or tokens[share + 1].text != "of":
        return tokens
    first = share + 3 if tokens[share + 2].text in ("all", "the") else share + 2
    sets = [t for t in tokens[first:] if t.kind != "."]
    if not 1 < len(sets) <= 4 or sets[0].text not in ("incoming", "inbound", "outgoing", "outbound") or any(t.kind != "w" for t in sets):
        return tokens
    at = tokens[0].start
    lead = [replace(t, start=at, end=at) for t in sets]
    return [*lead, Token("w", "from" if sets[0].text in ("incoming", "inbound") else "to", at, at), *tokens]


_WENT_OUT, _CAME_IN = frozenset("debited withdrawn sent left paid disbursed".split()), frozenset("credited received deposited arrived".split())


def _way_said_once(tokens: list[Token]) -> list[Token]:
    """ "$44,300 was debited through a cashier's check and an outgoing wire": the wire is outgoing already, and saying it again tells nothing new."""
    text = [t.text for t in tokens]
    for i in range(3, len(tokens) - 1):
        same = _WENT_OUT if text[i] in ("outgoing", "outbound") else _CAME_IN if text[i] in ("incoming", "inbound") else None
        if same is None or text[i - 1] not in ("a", "an") or text[i - 2] != "and" or text[i + 1] not in ("wire", "transfer"):
            continue
        by = next((k for k in range(i - 3, 0, -1) if text[k] in ("through", "by", "via")), None)
        if by is not None and i - by <= 9 and same & set(text[:by]) and not (_WENT_OUT | _CAME_IN) - same & set(text[:i]):
            return [*tokens[: i - 1], replace(tokens[i - 1], text="a"), *tokens[i + 1 :]]
    return tokens


def _in_full(tokens: Sequence[Token]) -> list[Token]:
    """ "The first deposit was for $9,700 and the second for $9,600": the second deposit was for $9,600."""
    text = [t.text for t in tokens]
    for i in range(1, len(tokens) - 3):
        if text[i] not in _WHICH_OF_THEM or text[i - 1] != "the":
            continue
        verb = next((j for j in range(i + 2, min(i + 6, len(tokens))) if text[j] in ("was", "were", "went", "came", "occurred", "posted", "took")), None)
        if verb is None or any(t.kind != "w" for t in tokens[i + 1 : verb]):
            continue
        noun = text[i + 1 : verb]
        for k in range(verb + 2, len(tokens) - 1):
            if text[k] not in _WHICH_OF_THEM or text[k - 1] != "the" or text[k - 2] not in ("and", ",", ";", "while"):
                continue
            named = k + 1 + (len(noun) if text[k + 1 : k + 1 + len(noun)] == noun else 0)  # "and the second deposit for $9,600"
            if named < len(tokens) and text[named] in ("for", "on", "at", "to", "from", "in", "by"):
                more = [replace(t, start=tokens[named - 1].end, end=tokens[named - 1].end) for t in tokens[i + 1 if named == k + 1 else verb : verb + 1]]
                return _in_full([*tokens[:named], *more, *tokens[named:]])
    return list(tokens)


_DOES = frozenset(
    "was were had have totaled totalled totaling amounted came added summed ranged averaged occurred took went posted followed included consisted involved brought ran exceeded fell varied equaled "
    "arrived cleared originated each all both together combined collectively is are".split()
)
_WHICH_OF_THEM = frozenset("first second third fourth fifth sixth last latest earliest largest biggest highest smallest lowest final larger smaller earlier later".split())
_OF_TWO = {"larger": "largest", "bigger": "largest", "smaller": "smallest", "later": "last", "earlier": "first"}
_BEFORE_WHAT_IT_DID = frozenset("for on at in went followed posted occurred came took arrived of being from to by dated made sent received , .".split()) | _DOES


def _spelled_out(tokens: Sequence[Token], label: str) -> list[Token] | None:
    """ "They totaled $30,000" after a sentence about cash deposits: "these cash deposits totaled $30,000". None when nothing stands for them."""
    many, one = say_count(2, label)[2:].split(), label.split()
    out: list[Token] = []
    changed = False

    def text(i: int) -> str:
        return tokens[i].text if 0 <= i < len(tokens) else "."

    def put(words: Sequence[str], at: int) -> None:
        nonlocal changed
        changed = True
        out.extend(Token("w", w, at, at) for w in words)

    i = 0
    while i < len(tokens):
        token, word, follows = tokens[i], tokens[i].text, text(i + 1)
        opens = i == 0 or text(i - 1) in (",", "together", "total", "all", "altogether", "combined", "and", ";", "that")
        if word == "they" and opens and follows in _DOES:
            put(("these", *many), token.start)
        elif word in ("these", "those", "both") and follows in _DOES and text(i - 1) != "of":
            out.append(token)
            put(many, token.end)
        elif word == "it" and i == 0 and follows in _DOES:
            put(("the", *one), token.start)
        elif word in ("them", "these", "those") and text(i - 1) == "of" and (follows in _DOES or not follows[:1].isalnum()):
            put(("the", *many), token.start)
        elif word == "each" and i == 0 and follows in _DOES:
            out.append(token)
            put(one, token.end)
        elif word in _OF_TWO and text(i - 1) == "the" and (follows in _BEFORE_WHAT_IT_DID - {"of"} or follows == "one"):  # "the larger one, for $6,200, was made at Westbrook"
            out.append(replace(token, text=_OF_TWO[word]))
            put(one, token.end)
            i += follows == "one"
        elif token.kind == "Q" and i == 0 and follows in _DOES and word != "one":  # "Two went to Kestrel Bay and one to Bastian Orlovane"
            out.append(token)
            put(many, token.end)
        elif word in _WHICH_OF_THEM and text(i - 1) == "the" and follows in _BEFORE_WHAT_IT_DID and not (follows == "of" and text(i + 2) not in ("$",) and tokens[min(i + 2, len(tokens) - 1)].kind != "M"):
            out.append(token)
            put(one, token.end)
        elif token.kind == "Q" and text(i - 1) in _WHICH_OF_THEM and text(i - 2) == "the" and follows in _BEFORE_WHAT_IT_DID:
            if word == "one":  # "the last one was for $300"
                put(one, token.start)
            else:  # "the first two were for $800 each"
                out.append(token)
                put(many, token.end)
        elif word in _WHICH_OF_THEM and i > 1 and tokens[i - 1].kind == "Q" and text(i - 2) == "the" and follows in _BEFORE_WHAT_IT_DID:  # "the two largest were"
            out.append(token)
            put(many, token.end)
        elif token.kind == "Q" and text(i - 1) in ("those", "these", "the", "all") and (follows in _DOES or not follows[:1].isalnum()):
            out.append(token)
            put(many, token.end)
        elif word == "total" and text(i - 1) in ("the", "combined") and i <= 2 and follows in ("was", "came", "amounted", "is"):
            out.append(token)
            put(("of", "the", *many), token.end)
        else:
            out.append(token)
        i += 1
    return _in_full(out) if changed else None


def _is_an_amount(group: Group, words: str) -> bool:
    """ "The total amount was $518,501.60": of what, the sentence does not say."""
    return group.label == "transaction" and all(c.kind == "currency" for c in group.conds) and re.search(r"\bamounts?$", words) is not None


def _only_an_amount(judge: _Judge, verdict: _Verdict) -> bool:
    return verdict.status in ("MATCHES", "CONTRADICTS") and any(_is_an_amount(g, judge.flat[g.start : max(g.head[1], g.start)].strip().lower()) for g in _groups_of(verdict.claims))


def _from_before(judge: _Judge, own_judge: _Judge | None, tokens: Sequence[Token], parser: Parser, piece: Piece, said: Sequence[_Said], block: int) -> _Verdict | None:
    """What becomes of an open sentence when "they", "the second" and "two days later" are taken from the sentence before."""
    last = next((s for s in reversed(said) if s.block == block and (s.rows or not s.sure)), None)
    if last is None or not last.rows or not last.sure:
        return None
    since = any(s.another_day for s in said[max(i for i, s in enumerate(said) if s is last) + 1 :])
    rows = judge._rows_of(last.rows)
    for each in (judge, own_judge):
        if each is not None:
            each.told = tuple(rows)
    try:
        written = _spelled_out(tokens, last.label) if last.label and " or " not in last.label else None
        words = written or tokens
        verdict = _judge_for(judge, own_judge, words, _again(parser, words), piece)
        if written is not None:
            again = partial(_judge_within, judge, own_judge, words, parser, piece)
            verdict = _Context(judge, said, block, again).settle(verdict, True, spelled_out=True)
        elif any((g.number is not None and g.quant in ("the", "those") and not g.pick) or _POINTS_BACK.match(judge.flat[g.start : max(g.head[1], g.start)]) for g in _groups_of(verdict.claims)):  # "The three wires came to $109,500": which three was said before
            verdict = _Context(judge, said, block, partial(_judge_within, judge, own_judge, words, parser, piece)).settle(verdict, True, counted_before=True)
        elif not any(c.kind == "rel" and c.value.anchor is None for claim in verdict.claims for c in _every_cond(claim)):
            return None  # nothing in it was taken from before
    finally:
        for each in (judge, own_judge):
            if each is not None:
                each.told = ()
    if since and any(c.kind == "rel" and c.value.anchor is None for claim in verdict.claims for c in _every_cond(claim)):
        return None  # "that day" is the day of a sentence that was not understood
    if verdict.status == "MATCHES" or (verdict.status == "CONTRADICTS" and last.right):
        return verdict
    return None


def _judge_for(judge: _Judge, own_judge: _Judge | None, tokens: Sequence[Token], parser: Parser, piece: Piece) -> _Verdict:
    verdict = _judge_sentence(judge, tokens, parser, piece.start, piece.end)
    if own_judge is None:
        return verdict
    others = frozenset(t.name.key for t in tokens if t.name is not None and t.name.key.startswith(("party:", "account:")))
    cited = judge.records.chosen and not any(t.text in _SAYS_WHOSE or (t.name is not None and t.name.key == HOME) for t in tokens)
    return _settle_whose(_judge_sentence(own_judge, tokens, parser, piece.start, piece.end), verdict, others, of_those_cited=cited)


def _judge_within(judge: _Judge, own_judge: _Judge | None, tokens: Sequence[Token], parser: Parser, piece: Piece, rows: int, only_by_figures: bool) -> _Verdict:
    """The same sentence, as if the file held only these rows."""
    near = _Judge(judge.flat, judge.records)
    near.everything = rows
    near.told = judge.told
    near.by_figures_only = judge.by_figures_only or only_by_figures
    own = None
    if own_judge is not None:
        kept = {r.record_id for r in judge._rows_of(rows)}
        own = _Judge(judge.flat, own_judge.records)
        own.told = judge.told
        own.everything = sum(1 << i for i, r in enumerate(own.rows) if r.record_id in kept)
        own.by_figures_only = near.by_figures_only
    return _judge_for(near, own, tokens, _again(parser, tokens), piece)


def _what_was_said(judge: _Judge, verdict: _Verdict, tokens: Sequence[Token], parser: Parser, reading: Reading, block: int, place_of: Mapping[str, int]) -> _Said:
    rows = 0
    for record_id in (*(r.record_id for r in verdict.rows), *(i for p in verdict.problems for i in p.record_ids)):
        rows |= place_of.get(record_id, 0)
    days = [d for f in reading.facts if f.kind in ("DAY", "SPAN") for d in (f.first, f.last) if d is not None]
    period = (min(days), max(days)) if days else None
    sure = True
    alike = Counter((r.day, r.amount, r.kind, r.inflow) for r in judge.rows) if verdict.status == "MATCHES" and len(verdict.rows) == 1 else Counter[Any]()
    if any(alike[(r.day, r.amount, r.kind, r.inflow)] > 1 for r in verdict.rows):
        sure = False  # two deposits of the same amount on one day: which of them was meant is not known
    elif verdict.status == "NEEDS_A_PERSON" and rows:
        sure = False
    elif verdict.status == "NEEDS_A_PERSON":
        group, _ = _lead_of(_again(parser, tokens), reading) if tokens else (None, None)
        if group is not None:
            when = (Cond("day", period),) if period is not None else ()
            for meaning in group.meanings:
                yes, maybe = judge._select((*(c for c in group.conds if c.kind != "rel"), *meaning, *when))
                rows |= yes | maybe
        known = VOCABULARY | GLUE | judge.records.memo_words
        sure = (group is None and not any(f.kind == "MONEY" for f in reading.facts)) or _only_vague([t.text for t in tokens if t.kind == "w" and t.text not in known and t.text != "'s"])
    labels = {g.label for g in _groups_of(verdict.claims)} | {judge._label_for(c.scope.conds) for c in verdict.claims if c.form == "money"}
    return _Said(rows, sure, period, block, any(f.kind == "SPAN" for f in reading.facts), labels.pop() if len(labels) == 1 else "", verdict.status == "MATCHES")


def _only_vague(strange: Sequence[str]) -> bool:
    """ "Mr. Smith made frequent cash deposits": it stays open for a word that does not make them fewer."""
    return bool(strange) and all(word in _VAGUE for word in strange)


def _open(verdict: _Verdict, reason: str) -> _Verdict:
    spans = tuple((c.start, c.end) for c in verdict.claims)
    return _Verdict("NEEDS_A_PERSON", reason, verdict.rows, (), (), spans, verdict.claims)


# ── The whole report ─────────────────────────────────────────────────────────────────────────────


def _merge(spans: Iterable[tuple[int, int]], flat: str) -> tuple[tuple[int, int], ...]:
    out: list[tuple[int, int]] = []
    for start, end in sorted(set(spans)):
        if out and (start <= out[-1][1] or not flat[out[-1][1] : start].strip(" ,")):
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return tuple(out)


def _is_heading(flat: str, piece: Piece, reading: Reading) -> bool:
    body = flat[piece.start : piece.end]
    if any(f.kind in ("MONEY", "DAY", "SPAN", "PARTY", "ACCOUNT", "COUNTRY", "NUMBER") for f in reading.facts):
        return False
    words = [w.lower() for w in re.findall(r"[A-Za-z]+", body)]
    return not words or (len(words) <= 9 and set(words) <= HEADING_WORDS and not body.rstrip().endswith("."))


def check_report(
    text: str,
    ledger: CanonicalLedger | None = None,
    *,
    subject_id: str | None = None,
    holder: str | None = None,
    account_number: str | None = None,
) -> ReportCheck:
    """Check every statement of a written report. Without records, only contradictions inside the report are found."""
    records = Records(ledger, subject_id=subject_id, holder=holder, account_number=account_number) if ledger is not None else None
    return check_text(text, records)


def check_text(text: str, records: Records | None, *, by_figures_only: bool = False) -> ReportCheck:
    """The same check with records that are already arranged, for callers with many texts and one ledger.

    `by_figures_only` accepts a sentence only when an exact figure in it settles which records are meant.
    """
    if not text.strip():
        raise ValueError("The report is empty")
    if len(text) > MAX_REPORT_CHARACTERS:
        raise ValueError(f"The report is longer than {MAX_REPORT_CHARACTERS:,} characters")
    flat = plain(text)
    pieces = split_statements(text)
    used = {r.currency for r in records.rows} if records is not None else set()
    reader = StatementReader(currency=used.pop() if len(used) == 1 else "")
    covered = (records.first, records.last) if records is not None and records.first is not None and records.last is not None else None

    readings: list[Reading] = []
    values: list[list[Any]] = []
    year: int | None = None
    for index, piece in enumerate(pieces):
        facts = reader.read(flat, piece.start, piece.end)
        after = settle_years(facts, covered=covered, fallback_year=year)
        readings.append(Reading.of(flat, index, piece, join_date_ranges(flat, facts)))
        plainly = reader.read(flat, piece.start, piece.end, only_values=True)
        settle_years(plainly, covered=covered, fallback_year=year)
        values.append([f for f in join_date_ranges(flat, plainly) if f.kind != "RANGE"])
        year = after
    inside: dict[int, list[Problem]] = {}
    for index, problem in find_contradictions(flat, readings):
        inside.setdefault(index, []).append(problem)

    hidden = hidden_characters(text)
    accounts = {re.sub(r"\D", "", f.word)[-6:] for r in readings for f in r.facts if f.kind == "ACCOUNT"}
    one_account = len(accounts) <= 1 or (records is not None and records.account_known)
    judge = _Judge(flat, records) if records is not None else None
    own_judge = _Judge(flat, records.own) if records is not None and records.own is not None else None
    for each in (judge, own_judge):
        if each is not None:
            each.by_figures_only = by_figures_only

    results: list[Statement] = []
    mentioned: set[str] = set()
    strangers: Counter[str] = Counter()
    lead: tuple[int, Group | None, Cond | None] | None = None
    listed: dict[int, list[Row]] = {}
    borne_out: dict[int, Statement] = {}  # statements that contradict an earlier one and agree with the records
    pronoun_safe = True
    near, far = list[_Said](), list[_Said]()
    block, last_piece = 0, None
    place_of = {r.record_id: 1 << i for i, r in enumerate(records.rows)} if records is not None else {}
    for reading, facts in zip(readings, values, strict=True):
        piece = reading.piece
        if last_piece is not None and re.search(r"\n[^\S\n]*\n", text[last_piece.end : piece.start]) and not (piece.item and piece.lead is not None and piece.lead in (last_piece.lead, reading.index - 1)):
            block += 1
            if any(s.rows for s in near):  # the last paragraph that spoke of transactions
                far = near
            near = []
        last_piece = piece
        body = text[piece.start : piece.end]
        problems = list(inside.get(reading.index, []))
        if _is_heading(flat, piece, reading) or (not problems and is_method_note(body)):
            results.append(Statement(reading.index + 1, body, piece.start, piece.end, "NO_CLAIM", "Says nothing about the customer or the money."))
            continue
        if records is None or judge is None:
            results.append(_without_records(reading, body, problems))
            continue
        tokens = _in_full(_came_from(_times_as_much(_share_in_full(_way_said_once(_without_what_is_known(tokenize(flat, piece.start, piece.end, facts, records)))))))
        under = lead if piece.item and lead is not None and piece.lead == lead[0] else None
        parser = Parser(tokens, printed=records.printed, home_known=records.home_known, pronoun_safe=pronoun_safe, memo_words=records.memo_words, inherited=under[1] if under else None, period=under[2] if under else None,
                        account_words=records.account_words)
        # The same words, read with the same dates in the same place of a list, are judged once. Only what is typed is judged again.
        around = (*far, *near)
        same = (flat[piece.start : piece.end], pronoun_safe, by_figures_only, under[1:] if under else None, tuple((s.rows, s.sure, s.period, s.stated, s.block == block, s.label, s.right) for s in around), tuple((f.kind, f.start - piece.start, f.amount, f.currency, f.first, f.last, f.minute, f.problem) for f in facts))
        remembered = records.judged.get(same)
        try:
            if remembered is not None:
                verdict = _moved_by(remembered[1], piece.start - remembered[0])
            elif not tokens:
                verdict = _Verdict("NEEDS_A_PERSON", "Your records do not show this either way.")
            else:
                verdict = _judge_for(judge, own_judge, tokens, parser, piece)
                if around:
                    verdict = _Context(judge, around, block, partial(_judge_within, judge, own_judge, tokens, parser, piece)).settle(verdict, any(f.kind in ("DAY", "SPAN") for f in facts) or any(c.dated() for c in verdict.claims))
                    if verdict.status == "NEEDS_A_PERSON":
                        verdict = _from_before(judge, own_judge, tokens, parser, piece, around, block) or verdict
                    if (of_the_cash := _of_the_cash_before(judge, verdict, around[-1])) is not None and of_the_cash is not (verdict.status == "MATCHES"):
                        verdict = _open(verdict, "Whether this is true depends on whether only the cash is meant that the report has just spoken of. Check which is meant.")
                elif _only_an_amount(judge, verdict):
                    verdict = _open(verdict, "The sentence does not say which transactions the amount is about.")
                if verdict.status == "CONTRADICTS" and any(t.text in ("fees", "fee") for t in tokens) and not any(g.label.endswith("fee") for g in _groups_of(verdict.claims)) and "fee" not in {k for c in verdict.claims for x in _every_cond(c) if x.kind == "method" for k in x.value}:
                    verdict = _open(verdict, "I could not work out which fees this means. Please compare it by hand.")  # "$155.40 in fees" was taken for a payment
                if verdict.status == "CONTRADICTS" and not pronoun_safe and _SOME_FIRM.search(flat, piece.start, piece.end):
                    verdict = _open(verdict, "The company meant here may be the one named before, and not the customer.")
            if remembered is None:
                if len(records.judged) >= _REMEMBERED:
                    records.judged.clear()
                said = _what_was_said(judge, verdict, tokens, parser, reading, block, place_of)
                if verdict.status == "CONTRADICTS" and said.rows and any(s.right for s in near):  # "They totaled $9": a wrong figure about the right ones
                    all_told = reduce(or_, (s.rows for s in near if s.right))
                    whole = near[-1].rows if near[-1].right and said.rows & ~near[-1].rows == 0 else said.rows
                    if said.rows & ~all_told == 0:
                        said = replace(said, rows=whole, right=True, label=said.label or near[-1].label)
                records.judged[same] = (piece.start, verdict, said)
            else:
                said = replace(remembered[2], block=block)
        except Exception:  # one sentence that trips the checker must not cost the user the rest of the report
            verdict, said = _Verdict("NEEDS_A_PERSON", TRIPPED, (), (), (), ((piece.start, piece.end),)), _Said(0, False, None, block)
        if not said.rows and any(f.kind in ("DAY", "SPAN") for f in reading.facts):
            said = replace(said, another_day=True)
        near.append(said)
        if piece.item and piece.lead is not None:
            listed.setdefault(piece.lead, []).extend(verdict.rows)
        names = [t.name for t in tokens if t.name is not None and not t.name.place]
        if names:
            pronoun_safe = names[-1].key == HOME
        elif re.search(r"\b[A-Z][a-z]+\s+(?:[A-Z]\.\s+)?[A-Z][a-z]+\b", flat[piece.start : piece.end]):
            pronoun_safe = False
        if flat[piece.start : piece.end].rstrip().endswith(":"):
            lead = (reading.index, *_lead_of(parser, reading))
        if verdict.status != "NEEDS_A_PERSON":  # the records settle how many there were, and say more than "earlier the report lists six"
            problems = [p for p in problems if p.code != "LISTED_OTHERWISE"]
        concluded = _with_its_account(_conclude(reading, body, verdict, problems, hidden, one_account), reading, records)
        if problems and verdict.status == "MATCHES":
            borne_out[len(results)] = _conclude(reading, body, verdict, [], hidden, one_account)
        results.append(replace(concluded, figures=_look_up(flat, tokens, records, reading.facts)) if concluded.status == "NEEDS_A_PERSON" else concluded)
        strangers.update(_names_not_on_file(flat, piece, tokens))
        mentioned.update(r.record_id for r in verdict.rows)

    of_the_customer = records.own or records if records is not None else None
    if of_the_customer is not None:
        results = _lists_left_out(_told_right_later(results, borne_out), readings, listed, of_the_customer)
    written = {f.amount for r in readings for f in r.facts if f.kind == "MONEY"}
    unmentioned = tuple(r.record_id for r in of_the_customer.rows if r.record_id not in mentioned and r.amount not in written) if of_the_customer is not None else ()
    return ReportCheck(
        tuple(results), len(of_the_customer.rows) if of_the_customer is not None else 0,
        of_the_customer.first.isoformat() if of_the_customer is not None and of_the_customer.first else None,
        of_the_customer.last.isoformat() if of_the_customer is not None and of_the_customer.last else None, unmentioned, records is not None,
        tuple(name for name, _ in strangers.most_common(5)),
    )


_REMEMBERED = 4_000


def _moved_by(verdict: _Verdict, by: int) -> _Verdict:
    """The same verdict for the same sentence further on in the text."""
    if not by:
        return verdict
    return replace(
        verdict, problems=tuple(replace(p, start=p.start + by, end=p.end + by) for p in verdict.problems), confirmed=tuple((a + by, b + by) for a, b in verdict.confirmed),
        unconfirmed=tuple((a + by, b + by) for a, b in verdict.unconfirmed), claims=(),
    )


def _look_up(flat: str, tokens: Sequence[Token], records: Records, facts: Sequence[Fact]) -> tuple[Figure, ...]:
    """Where each amount of an open sentence stands in the records, once each, so that a person can settle it quickly."""
    out: list[Figure] = []
    nouns = [f.noun for f in facts if f.kind == "NOUN" and f.noun is not None]
    spoken_of = {k for n in nouns if n.kinds for k in n.kinds} if nouns and all(n.kinds for n in nouns) else set()
    told: set[tuple[Decimal, str]] = set()
    for token in tokens:
        fact = token.fact
        if token.kind != "M" or fact is None or fact.problem:
            continue
        if (fact.amount, fact.currency) in told:
            continue
        told.add((fact.amount, fact.currency))
        rows = [r for r in records.rows if r.amount == fact.amount and _money_agrees(fact.currency, r)]
        rows = [r for r in rows if r.kind in spoken_of] or rows  # a sentence about cash is not explained with checks
        if rows:
            shown = "; ".join(f"{KIND_LABELS[r.kind]} on {say_day(r.day)}" for r in rows[:3]) + (f"; and {len(rows) - 3} more" if len(rows) > 3 else "")
            found = f"{shown}{say_rows(rows)}"
        else:
            held = [r for r in records.rows if r.balance == fact.amount]
            found = f"the balance after {say_day(held[0].day)}{say_rows(held[:1])}" if held else "no single transaction has this amount"
            rows = held[:1]
        out.append(Figure(token.start, token.end, flat[token.start : token.end], found, tuple(r.record_id for r in rows[:20])))
    return tuple(out)


_PROPER_RE = re.compile(r"[A-Z][\w'&.-]*(?:\s+(?:of|and|the|&)\s+[A-Z][\w'&.-]*|\s+[A-Z][\w'&.-]*)+")


def _names_not_on_file(flat: str, piece: Piece, tokens: Sequence[Token]) -> set[str]:
    """Names of two words or more that the records do not know, such as the holder of a statement that prints none."""
    known = [(t.start, t.end) for t in tokens if t.kind != "w"]
    out: set[str] = set()
    if not re.search(r"[.!?:;][\"'\u201d\u2019)]*\s*$", flat[piece.start : piece.end]):
        return out  # a title, such as "Draft Narrative"
    for m in _PROPER_RE.finditer(flat, piece.start, piece.end):
        name = re.sub(r"^(?:The|A|An|On|In|At|During|Between|From|When|After|Before|Mr|Mrs|Ms|Dr)\.?\s+", "", m.group(0)).rstrip(".")
        if " " in name and not any(a < m.end() and m.start() < b for a, b in known) and not {w.lower() for w in name.split()} <= HEADING_WORDS | VOCABULARY:
            out.add(name.removesuffix("'s"))
    return out


def _lead_of(parser: Parser, reading: Reading) -> tuple[Group | None, Cond | None]:
    """What a line such as "The following wires were sent in June 2024:" hands down to the lines below it."""
    parser.steps = 0
    found: Group | None = None
    try:
        for begin in range(parser.n):
            found = next((g for g, _ in parser.group(begin, ()) if g.label != "transaction" or g.quant != "bare"), None)
            if found is not None:
                break
    except TooLong:
        found = None
    period = Cond("day", reading.period) if reading.period is not None else None
    if found is not None:
        found = replace(found, conds=tuple(c for c in found.conds if c.kind not in ("amount", "day", "rel")), number=None, whole=None, pick="", bits=Bits())
    return found, period


def _without_records(reading: Reading, body: str, problems: list[Problem]) -> Statement:
    piece = reading.piece
    if problems:
        return Statement(reading.index + 1, body, piece.start, piece.end, "CONTRADICTS", problems[0].found, tuple(problems))
    return Statement(reading.index + 1, body, piece.start, piece.end, "NEEDS_A_PERSON", "Not compared with any records yet.")


def _conclude(reading: Reading, body: str, verdict: _Verdict, problems: list[Problem], hidden: Sequence[int], one_account: bool) -> Statement:
    piece = reading.piece
    unseen = [(i, i + 1) for i in hidden if piece.start <= i < piece.end]
    evidence = tuple(r.record_id for r in verdict.rows)
    if one_account:
        problems = [*problems, *(p for p in verdict.problems if not any(p.start == q.start for q in problems))]
    if problems:
        ordered = tuple(sorted(problems, key=lambda p: (p.start, p.code)))
        return Statement(reading.index + 1, body, piece.start, piece.end, "CONTRADICTS", ordered[0].found, ordered, verdict.confirmed, verdict.unconfirmed, evidence)
    if verdict.status == "MATCHES" and not unseen and one_account and evidence:
        return Statement(reading.index + 1, body, piece.start, piece.end, "MATCHES", verdict.reason, (), verdict.confirmed, (), evidence)
    reason = "Contains characters a reader cannot see." if unseen else verdict.reason if verdict.status == "NEEDS_A_PERSON" else "The report speaks of more than one account, and these records are of one."
    return Statement(reading.index + 1, body, piece.start, piece.end, "NEEDS_A_PERSON", reason, (), verdict.confirmed, (*verdict.unconfirmed, *unseen), evidence)


def _with_its_account(statement: Statement, reading: Reading, records: Records) -> Statement:
    """Say what became of an account number, which is easily taken for checked when nothing is said about it."""
    if statement.status != "NEEDS_A_PERSON":
        return statement
    numbers = [f for f in reading.facts if f.kind == "ACCOUNT" and re.search(r"\d", f.word) and not records.owns_number(f.word, f.word)]
    before = statement.text[: numbers[0].start - statement.start].lower() if numbers else ""
    # "$250 moved to the savings account ending in 2205", "the Visa card ending in 4417": another account, and nothing to compare with this one.
    if not numbers or re.search(r"\b(?:to|from|into|savings|card|external|linked|another|other|second)\b(?:\W+\w+){0,5}\W*$", before):
        return statement
    said = numbers[0].word.strip(" .,#") or numbers[0].word
    known = sorted(n for n in records.account_numbers if re.search(r"\d{4}", n))
    told = f"Your records are of account {known[0]}, not {said}." if len(known) == 1 else f"Your records do not give the number of the account, so {said} was not compared." if not records.account_known else ""
    return replace(statement, reason=f"{statement.reason} {told}") if told else statement


def _told_right_later(results: list[Statement], borne_out: Mapping[int, Statement]) -> list[Statement]:
    """Two statements contradict each other, the records bear out the later one, and the earlier one is red already: one mistake."""
    out = list(results)
    for index, agreeing in borne_out.items():
        figures = {f.rstrip(".,") for p in out[index].problems for f in re.findall(r"[$€£][\d,.]+", p.found)}
        if figures and any(s.status == "CONTRADICTS" and s.record_ids + tuple(i for p in s.problems for i in p.record_ids) and all(f in s.text for f in figures) for s in results[:index]):
            out[index] = agreeing
    return out


def _lists_left_out(results: list[Statement], readings: Sequence[Reading], listed: Mapping[int, list[Row]], records: Records) -> list[Statement]:
    """A list spread over several lines that claims to be complete, but leaves out a record."""
    out = list(results)
    for lead, rows in listed.items():
        if len(rows) < 2:
            continue
        reading = readings[lead]
        noun = next((c.noun.noun for c in reading.counted), None)
        body = reading.piece
        text = out[lead].text.lower()
        if noun is None or not ("following" in text or "as follows" in text) or any(f.kind in ("NOT", "UNREAL") for f in reading.facts):
            continue
        first, last = reading.period or (min(r.day for r in rows), max(r.day for r in rows))
        ids = {r.record_id for r in rows}
        # What a wrong entry of the list speaks of is reported there, and not a second time here.
        told = [(f.first, f.last) for s, r in zip(out, readings, strict=True) if r.piece.lead == lead and s.status == "CONTRADICTS" for f in r.facts if f.first is not None and f.last is not None]
        ids |= {r.record_id for r in records.rows if any(a <= r.day <= b for a, b in told)}
        missing = [
            r for r in records.rows
            if r.record_id not in ids and first <= r.day <= last and (noun.kinds is None or r.kind in noun.kinds) and (noun.inflow is None or r.inflow == noun.inflow)
        ]
        if not missing or any(p.code == "LEFT_OUT" for p in out[lead].problems):
            continue
        named = "; ".join(f"{say_money(r.amount, r.currency)} on {say_day(r.day)}" for r in missing[:5])
        found = f"The list below leaves out {say_count(len(missing), noun.label)} in your records: {named}."
        problem = Problem("LEFT_OUT", body.start, body.end, re.sub(r"\s+", " ", out[lead].text), found, tuple(r.record_id for r in missing))
        old = out[lead]
        out[lead] = Statement(old.number, old.text, old.start, old.end, "CONTRADICTS", found, (*old.problems, problem), old.confirmed, old.unconfirmed, old.record_ids)
    return out
