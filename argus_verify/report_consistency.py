"""Find where a report contradicts itself. Needs no bank records.

Each check below is plain arithmetic or a plain comparison between two things the same report says:
eight deposits of at most $9,900 cannot add up to $88,400, and one account cannot have two numbers.
A check that is not sure stays silent, because a false alarm costs a reviewer more than a hint is worth.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from itertools import combinations

from .report_text import Amount, Counted, Fact, Noun, Piece, Problem, counted_nouns, read_amounts


@dataclass(frozen=True)
class Reading:
    """One statement together with the facts found in it."""

    index: int
    piece: Piece
    facts: list[Fact]
    counted: list[Counted]
    amounts: list[Amount]

    @staticmethod
    def of(flat: str, index: int, piece: Piece, facts: list[Fact]) -> Reading:
        return Reading(index, piece, facts, counted_nouns(flat, facts, piece.start), read_amounts(flat, facts))

    @property
    def period(self) -> tuple[date, date] | None:
        for fact in self.facts:
            if fact.kind == "SPAN" and fact.first is not None and fact.last is not None:
                return fact.first, fact.last
        return None


@dataclass(frozen=True)
class _Batch:
    """ "8 cash deposits totaling $88,400"."""

    reading: Reading
    noun: Noun
    count: int
    total: Decimal | None
    near: bool
    start: int
    end: int
    period: tuple[date, date] | None


@dataclass(frozen=True)
class _Range:
    """ "each deposit ranged from $8,500 to $9,900"."""

    reading: Reading
    noun: Noun
    low: Decimal
    high: Decimal
    start: int
    end: int
    period: tuple[date, date] | None
    part: bool  # speaks about only some of them


def money(value: Decimal) -> str:
    return f"${value:,.0f}" if value == value.to_integral_value() else f"${value:,.2f}"


def _same_thing(a: Noun, b: Noun) -> bool:
    if a.inflow is not None and b.inflow is not None and a.inflow != b.inflow:
        return False
    if a.kinds is None or b.kinds is None:
        return a.inflow == b.inflow and a.inflow is not None
    return bool(a.kinds & b.kinds)


def _words(flat: str, start: int, end: int) -> str:
    return re.sub(r"\s+", " ", flat[start:end]).strip()


def _batches(flat: str, readings: Sequence[Reading]) -> list[_Batch]:
    out: list[_Batch] = []
    for reading in readings:
        for counted in reading.counted:
            if counted.number is None or counted.part_of is not None or counted.noun.noun is None:
                continue
            after = [a for a in reading.amounts if a.fact.start >= counted.noun.end]
            following = next((c.noun.start for c in reading.counted if c.noun.start > counted.noun.start and c.number is not None), reading.piece.end)
            total = next((a for a in after if a.role == "total" and a.fact.start < following), None)
            if total is None and after and re.fullmatch(r"\s*,\s*", flat[counted.noun.end : after[0].fact.start]) and flat[after[0].fact.end : after[0].fact.end + 1] == ")":
                total = after[0]
            period = reading.period
            if period is None and reading.piece.lead is not None:
                period = next((r.period for r in readings if r.index == reading.piece.lead), None)
            out.append(
                _Batch(
                    reading, counted.noun.noun, int(counted.number.amount), total.fact.amount if total else None, bool(total and total.near),
                    counted.number.start, total.fact.end if total else counted.noun.end, period,
                )
            )
    return out


_UNIVERSAL_RE = re.compile(r"\b(?:each|all|every|individual(?:ly)?|always)\b", re.IGNORECASE)


def _ranges(flat: str, readings: Sequence[Reading]) -> list[_Range]:
    out: list[_Range] = []
    last_noun: Noun | None = None
    last_period: tuple[date, date] | None = None  # of the statement just before, never further back
    for reading in readings:
        for amount in reading.amounts:
            if amount.role != "low" or amount.partner is None or amount.partner.amount < amount.fact.amount:
                continue
            before = [c for c in reading.counted if c.noun.start < amount.fact.start]
            noun = before[-1].noun.noun if before else last_noun
            if noun is None:
                continue
            clause = re.split(r"[;.]\s", flat[reading.piece.start : amount.fact.start])[-1]
            part = bool(before and before[-1].part_of is not None)
            described = any(f.kind == "RANGE" and f.word.startswith("rang") for f in amount.cues)
            if not part and not described and _UNIVERSAL_RE.search(clause) is None:
                continue
            start = min([amount.fact.start, *(c.start for c in amount.cues)])
            out.append(_Range(reading, noun, amount.fact.amount, amount.partner.amount, start, amount.partner.end, reading.period or last_period, part))
        if reading.counted:
            last_noun = next((c for c in reading.counted if c.number is not None), reading.counted[0]).noun.noun
        last_period = reading.period
    return out


def _within(inner: tuple[date, date] | None, outer: tuple[date, date] | None) -> bool:
    return inner is not None and outer is not None and outer[0] <= inner[0] and inner[1] <= outer[1]


def _impossible_totals(flat: str, batches: Sequence[_Batch], ranges: Sequence[_Range]) -> list[tuple[int, Problem]]:
    out: list[tuple[int, Problem]] = []
    whole = [r for r in ranges if not r.part]
    for batch in batches:
        if batch.total is None:
            continue
        candidates = [r for r in whole if _same_thing(batch.noun, r.noun)]
        close_by = [r for r in candidates if r.reading.index in (batch.reading.index, batch.reading.index + 1)]
        if not close_by:
            close_by = [r for r in candidates if _within(batch.period, r.period)]
            if len({(r.low, r.high) for r in close_by}) != 1:
                continue
        chosen = min(close_by, key=lambda r: abs(r.start - batch.start))
        if chosen.reading.index == batch.reading.index + 1 and chosen.reading.counted and any(c.number for c in chosen.reading.counted):
            continue
        slack = batch.total / 10 if batch.near else Decimal(1)
        low, high = batch.count * chosen.low, batch.count * chosen.high
        if batch.total > high + slack or batch.total < low - slack:
            out.append(
                (
                    batch.reading.index,
                    Problem(
                        "TOTAL_IMPOSSIBLE", batch.start, batch.end, _words(flat, batch.start, batch.end),
                        f"The report says each was between {money(chosen.low)} and {money(chosen.high)}. "
                        f"{batch.count} of those come to between {money(low)} and {money(high)}, so {money(batch.total)} is not possible.",
                    ),
                )
            )
    return out


def _outside_own_range(flat: str, ranges: Sequence[_Range]) -> list[tuple[int, Problem]]:
    out: list[tuple[int, Problem]] = []
    for part in (r for r in ranges if r.part):
        whole = [r for r in ranges if not r.part and _same_thing(r.noun, part.noun) and 0 <= part.reading.index - r.reading.index <= 1 and r.start < part.start]
        if whole and (part.high > whole[-1].high or part.low < whole[-1].low):
            out.append(
                (
                    part.reading.index,
                    Problem(
                        "RANGE_OUTSIDE_RANGE", part.start, part.end, _words(flat, part.start, part.end),
                        f"The report says all of them were between {money(whole[-1].low)} and {money(whole[-1].high)}.",
                    ),
                )
            )
    return out


_NAME_RE = re.compile(r"(?:[A-Z][\w'&.]+|[A-Z]\.)(?:\s+(?:[A-Z][\w'&.]+|[A-Z]\.|of|and|&))*")
_NOT_NAMES = frozenset("the this that these those account accounts between on in from to and mr mrs ms".split())


def _holders(flat: str, start: int, position: int) -> set[str]:
    """Names just before an account number: the people or firms the report ties it to."""
    window = flat[max(start, position - 110) : position]
    return {
        m.group(0).strip().lower()
        for m in _NAME_RE.finditer(window)
        if len(m.group(0)) > 3 and " " in m.group(0).strip() and m.group(0).split()[0].lower() not in _NOT_NAMES
    }


def _slipped(a: str, b: str) -> bool:
    """True when one number looks like the other with two digits swapped, or one digit missing or changed."""
    if a == b:
        return False
    if len(a) == len(b):
        wrong = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
        if len(wrong) == 2 and wrong[1] == wrong[0] + 1 and a[wrong[0]] == b[wrong[1]] and a[wrong[1]] == b[wrong[0]]:
            return True
        return len(wrong) == 1 and wrong[0] < len(a) - 1
    short, long = sorted((a, b), key=len)
    return len(long) - len(short) == 1 and any(long[:i] + long[i + 1 :] == short for i in range(len(long)))


def _two_account_numbers(flat: str, readings: Sequence[Reading]) -> list[tuple[int, Problem]]:
    seen: list[tuple[str, int, Fact, set[str]]] = []
    for reading in readings:
        for fact in reading.facts:
            if fact.kind == "ACCOUNT" and len(re.sub(r"\D", "", fact.word)) >= 6:
                seen.append((re.sub(r"[^0-9Xx*]", "", fact.word), reading.index, fact, _holders(flat, reading.piece.start, fact.start)))
    out: list[tuple[int, Problem]] = []
    reported: set[tuple[str, str]] = set()
    for (a, _, first, holders_a), (b, index_b, second, holders_b) in combinations(seen, 2):
        shared = holders_a & holders_b
        if (a, b) in reported or not shared or not _slipped(a, b):
            continue
        reported.update({(a, b), (b, a)})
        name = _original_case(flat, max(shared, key=len))
        out.append(
            (
                index_b,
                Problem("ACCOUNT_NUMBER_DIFFERS", second.start, second.end, _words(flat, second.start, second.end),
                        f"Earlier the report gives the account of {name} as {first.word}. One of the two numbers is mistyped."),
            )
        )
    return out


def _original_case(flat: str, lowered: str) -> str:
    at = flat.lower().find(lowered)
    return flat[at : at + len(lowered)] if at >= 0 else lowered


_OCCASION_RE = re.compile(r"\s+(?:separate\s+|different\s+|individual\s+)?(?:occasions|dates|days|times)\b", re.IGNORECASE)


def _miscounted_lists(flat: str, readings: Sequence[Reading]) -> list[tuple[int, Problem]]:
    """ "On five occasions as follows", then six dates."""
    out: list[tuple[int, Problem]] = []
    for reading in readings:
        body = flat[reading.piece.start : reading.piece.end]
        listing = re.search(r"\bas follows\b|\bthe following\b|:", body, re.IGNORECASE)
        if listing is None:
            continue
        for fact in reading.facts:
            if fact.kind != "NUMBER" or not 2 <= fact.amount <= 60:
                continue
            counted = next((c for c in reading.counted if c.number is fact and c.part_of is None), None)
            if counted is None and _OCCASION_RE.match(flat[fact.end : fact.end + 40]) is None:
                continue
            days = [f for f in reading.facts if f.kind == "DAY" and f.start > fact.end and f.start > reading.piece.start + listing.start()]
            run = [d for i, d in enumerate(days) if i == 0 or len(flat[days[i - 1].end : d.start]) <= 24]
            if len(run) != len(days) or len(days) < 2 or len(days) == int(fact.amount):
                continue
            out.append(
                (
                    reading.index,
                    Problem("LIST_MISCOUNTED", fact.start, counted.noun.end if counted else fact.end, _words(flat, fact.start, counted.noun.end if counted else fact.end + 10),
                            f"The list that follows has {len(days)} dates, not {int(fact.amount)}."),
                )
            )
    return out


# Words that leave a list or a count as wide as it was. Any other word ("at Elmwood", "large", "additional", "about", "not") may narrow it, and then
# both can be true. "Structured" is let through: a report that lists the structured deposits and then counts "the cash deposits" means the same ones.
_NARROWS_NOTHING = frozenset(
    "a the all of on in during for from between through and or was were are is been have has had there these made conducted posted completed credited deposited received occurred "
    "account customer subject to into by total totaling totalling overall altogether structured respectively".split()
)
_IN_AN_ENTRY = _NARROWS_NOTHING | {"cash", "deposit", "deposits"}  # "06/03 cash deposit of $9,800"


def _nothing_else_said(flat: str, start: int, end: int, known: Sequence[tuple[int, int]], words: frozenset[str] = _NARROWS_NOTHING) -> bool:
    """Whether the text holds only what is known (the noun, the dates, the amounts) and words that narrow nothing."""
    text = list(flat[start:end])
    for a, b in known:
        for i in range(max(a, start), min(b, end)):
            text[i - start] = " "
    return all(word in words for word in re.findall(r"[a-z0-9$%#']+", "".join(text).lower()))


def _entries(flat: str, facts: Sequence[Fact], start: int, end: int) -> int | None:
    """How many times a date and an amount stand there, and nothing else. None when anything else does."""
    told = [f for f in facts if start <= f.start < end and f.kind in ("DAY", "MONEY")]
    kinds = [f.kind for f in told]
    if not told or len(told) % 2 or kinds not in (["DAY", "MONEY"] * (len(told) // 2), ["MONEY", "DAY"] * (len(told) // 2)):
        return None
    return len(told) // 2 if _nothing_else_said(flat, start, end, [(f.start, f.end) for f in told], _IN_AN_ENTRY) else None


def _listed_and_counted(flat: str, readings: Sequence[Reading], batches: Sequence[_Batch]) -> list[tuple[int, Problem]]:
    """Six cash deposits are listed "as follows" with their dates and amounts, and later the report says there were seven."""
    lists: list[tuple[Reading, Noun, int]] = []
    for reading in readings:
        piece = reading.piece
        listing = re.search(r"\bas follows\s*:", flat[piece.start : piece.end], re.IGNORECASE)
        first = reading.counted[0] if len(reading.counted) >= 1 else None
        if listing is None or first is None or first.noun.noun is None or first.number is not None or first.noun.start > piece.start + listing.start():
            continue
        spans = [(f.start, f.end) for f in reading.facts if f.kind == "SPAN"]
        if not _nothing_else_said(flat, piece.start, piece.start + listing.start(), [(first.noun.start, first.noun.end), *spans]):
            continue
        below = [r for r in readings if r.piece.lead == reading.index and r.piece.item]
        if below:  # one entry to a line
            each = [_entries(flat, r.facts, r.piece.start, r.piece.end) for r in below]
            entries = len(each) if all(n == 1 for n in each) else None
        else:
            entries = _entries(flat, reading.facts, piece.start + listing.end(), piece.end)
        if entries is not None and entries >= 2:
            lists.append((reading, first.noun.noun, entries))
    out: list[tuple[int, Problem]] = []
    for batch in batches:
        piece = batch.reading.piece
        same = [(r, n) for r, noun, n in lists if noun == batch.noun and r.period == batch.period]
        if len(same) != 1 or piece.item or same[0][0].index >= batch.reading.index or same[0][1] == batch.count:
            continue
        counted = [(c.number.start, c.noun.end) for c in batch.reading.counted if c.number is not None and c.number.start == batch.start]
        spans = [(f.start, f.end) for f in batch.reading.facts if f.kind == "SPAN" or (f.kind == "MONEY" and batch.total is not None and f.end == batch.end)]
        if not _nothing_else_said(flat, piece.start, piece.end, [*counted, *spans]):
            continue
        found = f"Earlier the report lists {same[0][1]} of them{' for the same time' if batch.period is not None else ''}."
        out.append((batch.reading.index, Problem("LISTED_OTHERWISE", batch.start, batch.end, _words(flat, batch.start, batch.end), found)))
    return out


def _wrong_sums(flat: str, readings: Sequence[Reading]) -> list[tuple[int, Problem]]:
    """Listed amounts followed at once by a total they do not add up to."""
    out: list[tuple[int, Problem]] = []

    def check(parts: list[Decimal], total: Amount, index: int) -> None:
        actual = sum(parts, Decimal(0))
        slack = total.fact.amount / 20 if total.near else Decimal(1)
        if len(parts) >= 2 and abs(actual - total.fact.amount) >= slack:
            out.append(
                (
                    index,
                    Problem("SUM_WRONG", total.fact.start, total.fact.end, _words(flat, total.fact.start, total.fact.end),
                            f"The {len(parts)} amounts listed before it add up to {money(actual)}."),
                )
            )

    for reading in readings:
        plain_run: list[Amount] = []
        for amount in reading.amounts:
            if amount.role == "plain":
                if plain_run and len(flat[plain_run[-1].fact.end : amount.fact.start]) > 40:
                    plain_run = []
                plain_run.append(amount)
            elif amount.role == "total" and plain_run and re.fullmatch(
                r"[\s,;:()]*(?:for\s+|and\s+|which\s+|together\s+)*", flat[plain_run[-1].fact.end : min([amount.fact.start, *(c.start for c in amount.cues)])], re.IGNORECASE
            ):
                check([a.fact.amount for a in plain_run], amount, reading.index)
                plain_run = []
            else:
                plain_run = []

    lines: list[Reading] = []
    for reading in readings:
        body = _words(flat, reading.piece.start, reading.piece.end)
        if len(reading.amounts) != 1 or len(body) > 90:
            lines = []
            continue
        only = reading.amounts[0]
        if re.match(r"(?:grand\s+|combined\s+)?total\b", body, re.IGNORECASE):
            if lines and all(line.index == reading.index - len(lines) + i for i, line in enumerate(lines)):
                check([line.amounts[0].fact.amount for line in lines], only, reading.index)
            lines = []
        else:
            lines.append(reading)
    return out


_LENGTH_RE = re.compile(r"\b(?:a\s+|an\s+|over\s+|over\s+an?\s+)?(\d{1,3}|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)[\s-](day|week|month)s?[\s-]period\b", re.IGNORECASE)
_SMALL = {"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}


def _wrong_lengths(flat: str, readings: Sequence[Reading]) -> list[tuple[int, Problem]]:
    out: list[tuple[int, Problem]] = []
    for reading in readings:
        spans = [f for f in reading.facts if f.kind == "SPAN" and f.word == "range" and f.first is not None and f.last is not None]
        stated = _LENGTH_RE.search(flat, reading.piece.start, reading.piece.end)
        if len(spans) != 1 or stated is None or spans[0].first is None or spans[0].last is None:
            continue
        number = _SMALL.get(stated.group(1).lower()) or int(stated.group(1))
        days = (spans[0].last - spans[0].first).days + 1
        actual = days / {"day": 1, "week": 7, "month": 30.4}[stated.group(2).lower()]
        if abs(actual - number) > max(1.0, 0.15 * number):
            out.append(
                (
                    reading.index,
                    Problem("PERIOD_LENGTH_WRONG", stated.start(), stated.end(), _words(flat, stated.start(), stated.end()),
                            f"{spans[0].first:%B %d, %Y} to {spans[0].last:%B %d, %Y} is {days} days."),
                )
            )
    return out


def _two_accounts_of_one_thing(flat: str, readings: Sequence[Reading], batches: Sequence[_Batch]) -> list[tuple[int, Problem]]:
    """The same payments to the same place, given with two different counts."""
    placed: list[tuple[_Batch, str]] = []
    for batch in batches:
        if batch.total is None:
            continue
        piece = batch.reading.piece
        after = re.match(r"[^.;]{0,30}?\bto\s+(?:an?\s+)?(?:accounts?\s+)?(?:at\s+|with\s+)?(" + _NAME_RE.pattern + ")", flat[batch.end : piece.end])
        before = re.match(_NAME_RE.pattern, flat[piece.start : batch.start]) if piece.item else None
        name = after.group(1) if after else before.group(0) if before else ""
        if len(name.split()) >= 2:
            placed.append((batch, name.lower()))
    out: list[tuple[int, Problem]] = []
    for (a, name_a), (b, name_b) in combinations(placed, 2):
        if name_a != name_b or a.noun != b.noun or a.count == b.count or a.reading.index == b.reading.index:
            continue
        if a.period is not None and b.period is not None and a.period != b.period:
            continue
        assert a.total is not None
        out.append(
            (
                b.reading.index,
                Problem("COUNT_DIFFERS", b.start, b.end, _words(flat, b.start, b.end),
                        f"Earlier the report says {a.count}, totaling {money(a.total)}, went to {_original_case(flat, name_a)}."),
            )
        )
    return out


def find_contradictions(flat: str, readings: Sequence[Reading]) -> list[tuple[int, Problem]]:
    """Everything the report says that cannot be true if the rest of the report is."""
    out: list[tuple[int, Problem]] = []
    for reading in readings:
        for fact in reading.facts:
            if fact.problem:
                code = {"MONEY": "AMOUNT_MISWRITTEN", "SPAN": "PERIOD_REVERSED"}.get(fact.kind, "DATE_IMPOSSIBLE")
                found = fact.problem[0].upper() + fact.problem[1:] + "."
                out.append((reading.index, Problem(code, fact.start, fact.end, _words(flat, fact.start, fact.end), found)))
    batches = _batches(flat, readings)
    ranges = _ranges(flat, readings)
    out += _impossible_totals(flat, batches, ranges)
    out += _outside_own_range(flat, ranges)
    out += _two_account_numbers(flat, readings)
    out += _miscounted_lists(flat, readings)
    out += _listed_and_counted(flat, readings, batches)
    out += _wrong_sums(flat, readings)
    out += _wrong_lengths(flat, readings)
    out += _two_accounts_of_one_thing(flat, readings, batches)
    return sorted(out, key=lambda item: (item[1].start, item[1].code))
