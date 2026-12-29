"""Random tables and random sentences about them. Whether a sentence is true is worked out here, from the rows, in cents
and days, without using any code of the judge.

A false sentence must never be PROVEN, and a true one must never be WRONG. What goes to a person is counted.

The first version gave every sentence one meaning, and it was the same one that the judge had: a million sentences without
a mistake, and then an attacker proved that 27.3 percent of the money out was bank fees. So a sentence that people can
read in more than one way now has every one of its readings worked out, and may be proven only when all of them are true.
The tables hold what such sentences trip over: money out with a minus, names inside longer names, things that stay open
for weeks, balances carried into a period, minutes beside dollars.

    python tests/oracle.py 1000000        a million sentences, with a few processes at once
"""
from __future__ import annotations

import random
import re
import sys
import time
from calendar import monthrange
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ProcessPoolExecutor
from datetime import date, timedelta
from fractions import Fraction
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from argus_check import judge

MONTH = "January February March April May June July August September October November December".split()
NUMBER = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty".split()
BRANCHES = ("Station Plaza", "Station Road", "Mill Pond", "Larkspur Ave", "Harbor Point")
FIRMS = ("Quayside Freight FZE", "Quayside Marine Ltd", "Ordell Textiles SRL", "Pellin Row Holdings Ltd", "Orchid Bay Trading Co")
SHOPS = ("Brightleaf Wholesale", "Corner Hardware", "Fuel Stop 22")
# what the bank prints, how the report calls it, whether money comes in, the word before the other side, and the names
KINDS: tuple[tuple[str, str, bool, str, tuple[str, ...]], ...] = (
    ("CASH DEPOSIT", "cash deposit", True, "at", BRANCHES), ("OUTGOING WIRE", "outgoing wire", False, "to", FIRMS), ("INCOMING WIRE", "incoming wire", True, "from", FIRMS),
    ("ATM WITHDRAWAL", "ATM withdrawal", False, "at", BRANCHES), ("DEBIT CARD", "card purchase", False, "at", SHOPS), ("CHECK", "check", False, "", ()), ("WIRE FEE", "wire fee", False, "", ()))
VERB = {"cash deposit": "made", "outgoing wire": "sent", "incoming wire": "received", "ATM withdrawal": "made", "card purchase": "made", "check": "paid", "wire fee": "charged"}
WORDS = "\n".join((
    'Cash deposits: Description begins with "CASH DEPOSIT", amount in Deposits, "at" in Description',
    'Outgoing wires: Description begins with "OUTGOING WIRE", amount in Withdrawals, "to" in Description, verb "sent"',
    'Incoming wires: Description begins with "INCOMING WIRE", amount in Deposits, "from" in Description, verb "received"',
    'ATM withdrawals: Description begins with "ATM WITHDRAWAL", amount in Withdrawals, "at" in Description',
    'Card purchases: Description begins with "DEBIT CARD", amount in Withdrawals, "at" in Description',
    'Checks: Description begins with "CHECK", amount in Withdrawals, verb "paid"',
    'Wire fees: Description is "WIRE FEE", amount in Withdrawals, verb "charged"',
    "Money in: Deposits is not empty, amount in Deposits",
    "Money out: Withdrawals is not empty, amount in Withdrawals",
))


def agree(*readings: bool | None) -> bool | None:
    """The answer, when every fair way to read the sentence has the same one."""
    return readings[0] if len(set(readings)) == 1 else None


class Line(NamedTuple):
    number: int
    day: date
    kind: str
    name: str
    cents: int
    comes_in: bool
    balance: int


def filed(dice: random.Random, days: list[date], text: list[str]) -> list[str]:
    """The lines as a file holds them: in the order in which things happened, or as banks and spreadsheets turn them round. Then the
    first line of the last day can be the last thing that happened, and with the lines of a day in any order nobody can say."""
    way, at = dice.random(), range(len(text))
    if way < 0.6:
        return text
    if way < 0.75:
        return text[::-1]  # newest first, all of it
    if way < 0.88:
        return [text[i] for i in sorted(at, key=lambda i: days[i], reverse=True)]  # newest day first, each day from its beginning
    if way < 0.94:
        return [text[i] for i in sorted(at, key=lambda i: (days[i], -i))]  # oldest day first, each day from its end
    return [text[i] for i in sorted(at, key=lambda i: (days[i], dice.random()))]


def account(dice: random.Random) -> tuple[list[Line], str, str, tuple[date, date]]:
    """An account over some weeks, sometimes across a new year: its lines, the file its bank would export, the words for it, and the time it covers."""
    day = date(2024, 10, 20) + timedelta(days=dice.randrange(400))
    balance, lines, text = dice.randrange(500_00, 90_000_00), [], ["Date,Description,Withdrawals,Deposits,Balance"]
    kinds = dice.sample(KINDS, dice.randint(3, 6))
    style = dice.choice(("{:%Y-%m-%d}", "{:%m/%d/%Y}", "{:%d-%b-%Y}"))
    size, quiet = dice.randint(9, 34), dice.random() < 0.4  # one with several lines on its last day only looks in order from either side
    for number in range(2, size):
        day += timedelta(days=dice.choice((0, 0, 1, 1, 2, 3, 5, 9) if not quiet else (1, 1, 2, 3, 5) if number < size - 2 else (0, 0, 1)))
        printed, kind, comes_in, _, names = dice.choice(kinds)
        name = dice.choice(names) if names else ""
        cents = 35_00 if kind == "wire fee" else dice.choice((dice.randrange(1_000_00, 9_990_00, 50_00), dice.randrange(1_000_00, 9_990_00), 9_500_00, 9_000_00))
        balance += cents if comes_in else -cents
        ending = {"CASH DEPOSIT": " BR", "ATM WITHDRAWAL": " BR", "OUTGOING WIRE": dice.choice(("", f" REF {dice.randrange(10_000, 99_999)}"))}.get(printed, "")
        shown = f"{printed} {dice.randrange(1000, 9999)}" if kind == "check" else f"{printed} {name.upper()}{ending}".strip()
        lines.append(Line(number, day, kind, name, cents, comes_in, balance))
        amount = f'"{cents / 100:,.2f}"' if dice.random() < 0.5 else f"{cents / 100:.2f}"
        text.append(f"{style.format(day)},{shown},{'' if comes_in else amount},{amount if comes_in else ''},{balance / 100:.2f}")
    first, last, words = lines[0].day, lines[-1].day, f"Currency: $\n{WORDS}"
    if dice.random() < 0.7:
        first, last = dice.choice(((first.replace(day=1), last.replace(day=monthrange(last.year, last.month)[1])), (first - timedelta(days=dice.randrange(9)), last + timedelta(days=dice.randrange(9)))))
        words = f"Covers: {on(first)} to {on(last)}\n{words}"
    return lines, "\n".join([text[0], *filed(dice, [x.day for x in lines], text[1:])]) + "\n", words, (first, last)


# ── Saying things ────────────────────────────────────────────────────────────────────────────────────────────────


def money(cents: int) -> str:
    sign, cents = "-" if cents < 0 else "", abs(cents)
    return f"{sign}${cents // 100:,}" + (f".{cents % 100:02d}" if cents % 100 else "")


def on(day: date) -> str:
    return f"{MONTH[day.month - 1]} {day.day}, {day.year}"


def many(n: int, dice: random.Random) -> str:
    return NUMBER[n] if n <= 20 and dice.random() < 0.6 else f"{n:,}"


def plural(kind: str) -> str:
    return kind + "s"


Limit = Callable[[Line], bool]


class Named(NamedTuple):
    """Some lines, as a sentence names them."""

    many: str
    one: str
    lines: list[Line]
    base: list[Line]  # without the conditions
    test: Limit  # the conditions, and of which kinds they are
    kinds: list[str]


def anything(line: Line) -> bool:
    return True


class Teller:
    """Makes sentences about one account and knows which are true."""

    def __init__(self, dice: random.Random, lines: list[Line], covers: tuple[date, date]) -> None:
        self.dice, self.all, self.covers = dice, lines, covers
        self.beyond: set[str] = set()  # periods the table does not cover, as they were written
        self.kinds = sorted({line.kind for line in lines})
        self.one_year = len({line.day.year for line in lines}) == 1

    def kind(self) -> str:
        if self.dice.random() < 0.08:
            return self.dice.choice([k[1] for k in KINDS])
        return self.dice.choice(self.kinds)

    def when(self) -> tuple[str, Callable[[Line], bool]]:
        """A period in words, and whether a line is in it."""
        dice = self.dice
        a, b = sorted((dice.choice(self.all).day + timedelta(days=dice.choice((0, 0, 0, 1, -1))), dice.choice(self.all).day))
        way = dice.randrange(9)
        first, last = date(a.year, a.month, 1), date(a.year, a.month, monthrange(a.year, a.month)[1])
        short = self.one_year and dice.random() < 0.4
        text, begin, end = {
            0: (f"on {on(a)}", a, a), 1: (f"in {MONTH[a.month - 1]}" + ("" if short else f" {a.year}"), first, last), 2: (f"between {on(a)} and {on(b)}", a, b), 3: (f"from {on(a)} to {on(b)}", a, b),
            4: (f"before {on(a)}", None, a - timedelta(days=1)), 5: (f"after {on(a)}", a + timedelta(days=1), None), 6: (f"on or after {on(a)}", a, None),
            7: (f"between {MONTH[a.month - 1]} {a.day} and {on(b)}", a if a.year == b.year else date(b.year, a.month, a.day), b), 8: (f"in {a.year}", date(a.year, 1, 1), date(a.year, 12, 31))}[way]
        if (begin is not None and end is not None and begin > end) or not self.covered(begin, end):
            self.beyond.add(text)
        return text, lambda x: (begin is None or x.day >= begin) and (end is None or x.day <= end)

    def covered(self, begin: date | None, end: date | None) -> bool:
        return (begin is None or self.covers[0] <= begin <= self.covers[1]) and (end is None or self.covers[0] <= end <= self.covers[1])

    def limits(self, kind: str, most: int = 2) -> tuple[str, Limit, list[str]]:
        """Some conditions in words, in any order, whether a line meets them all, and of which kinds they are."""
        dice, words, tests, kinds = self.dice, [], list[Limit](), []
        link, names = next((k[3], k[4]) for k in KINDS if k[1] == kind)
        size = dice.choice([x.cents for x in self.all if x.kind == kind] or [5_000_00])
        ways: list[tuple[str, Limit, str]] = [(*self.when(), "time")]
        if link:
            name = dice.choice(names)
            ways.append((f"{link} {name}", lambda x: x.name == name, link))
        ways.append((*dice.choice(((f"of {money(size)}", lambda x: x.cents == size), (f"over {money(size)}", lambda x: x.cents > size), (f"under {money(size)}", lambda x: x.cents < size),
                                   (f"of at least {money(size)}", lambda x: x.cents >= size), (f"of more than {money(size)}", lambda x: x.cents > size))), "size"))
        for text, test, what in dice.sample(ways, min(len(ways), dice.randint(1, most))):
            words.append(text)
            tests.append(test)
            kinds.append(what)
        return " ".join(words), lambda x: all(t(x) for t in tests), sorted(kinds)

    def some(self, chance: float = 0.5, kind: str | None = None) -> Named:
        kind = kind or self.kind()
        lines = [x for x in self.all if x.kind == kind]
        if self.dice.random() < chance:
            text, test, kinds = self.limits(kind)
            made = f" {VERB[kind]}" if self.dice.random() < 0.15 else ""
            return Named(f"{plural(kind)}{made} {text}", f"{kind}{made} {text}", [x for x in lines if test(x)], lines, test, kinds)
        return Named(plural(kind), kind, lines, lines, anything, [])

    def off(self, n: int, *others: int) -> int:
        """The right number, or a wrong one."""
        return n if self.dice.random() < 0.55 else self.dice.choice([o for o in others if o >= 0] or [n + 1])

    def sentences(self) -> Iterator[tuple[str, bool | None]]:
        """`(sentence, whether it is true)`. None: nobody can say, so it must not be proven."""
        for sentence, truth in self._sentences():
            low = sentence.lower()
            yield sentence, None if any(re.search(r"(?<!\bor )" + re.escape(p.lower()) + r"(?! [0-9]{4})(?!\w)", low) for p in self.beyond) else truth  # "on or after February 3" is not "after February 3"

    def _sentences(self) -> Iterator[tuple[str, bool | None]]:
        dice, off = self.dice, self.off
        s = self.some()
        n, total = len(s.lines), sum(x.cents for x in s.lines)
        m, t = off(n, n + 1, n - 1), off(total, total + 1, total - 100, total + 1_000_00)
        name = s.many if m != 1 else s.one
        be = "were" if m != 1 else "was"
        yield f"There {be} {many(m, dice)} {name}.", m == n
        yield f"There {be} {many(m, dice)} {name} totaling {money(t)}.", (m == n and t == total) if n else None
        yield f"There were no {s.many}.", n == 0
        yield f"There was a{'n' if s.one[0] in 'aeiouA' else ''} {s.one}.", n > 0
        yield f"{s.many[0].upper()}{s.many[1:]} totaled {money(t)}.", (n > 1 and t == total) if n else None
        yield f"The {s.one} totaled {money(t)}.", (n == 1 and t == total) if n else None
        yield f"The {many(m, dice)} {name} totaled {money(t)}.", (m == n and t == total) if n else None
        frame, inside = self.when()
        framed = [x for x in s.lines if inside(x)]
        f = off(len(framed), len(framed) + 1, n)
        yield f"{frame[0].upper()}{frame[1:]}, there {'was' if f == 1 else 'were'} {many(f, dice)} {s.many if f != 1 else s.one}.", (f == len(framed)) if f or "time" not in s.kinds else (None if not framed else False)

        kind = self.kind()
        base = [x for x in self.all if x.kind == kind]
        text, test, _ = self.limits(kind)
        fit = [x for x in base if test(x)]
        k, sum_fit = off(len(fit), len(fit) + 1, len(base)), sum(x.cents for x in fit)
        u = off(sum_fit, sum_fit + 5_00, sum(x.cents for x in base))
        verb = VERB[kind]
        yield f"{many(k, dice).capitalize()} {plural(kind) if k != 1 else kind} {'were' if k != 1 else 'was'} {verb} {text}.", k == len(fit)
        yield f"{many(k, dice).capitalize()} {plural(kind) if k != 1 else kind} totaling {money(u)} {'were' if k != 1 else 'was'} {verb} {text}.", (k == len(fit) and u == sum_fit) if fit else (None if k == 0 else False)
        yield f"A{'n' if kind[0] in 'aeiouA' else ''} {kind} was {verb} {text}.", bool(fit)
        yield f"No {kind} was {verb} {text}.", (not fit) if base else None
        yield f"None of the {len(base)} {plural(kind)} was {verb} {text}.", (not fit) if base else None
        single, one_test, what = self.limits(kind, 1)
        fits_one = [x for x in base if one_test(x)]
        all_of_them = (len(fits_one) == len(base)) if len(base) > 1 else None if not base else False
        yield f"Every {kind} was {verb} {single}.", (len(fits_one) == len(base)) if base else None
        yield f"The {plural(kind)} were all {verb} {single}.", all_of_them
        together = one_test(base[0]._replace(cents=sum(x.cents for x in base))) if base else None  # "were under $10,000": each, or all of them?
        yield f"The {plural(kind)} were {single}.", agree(all_of_them, together) if what == ["size"] else all_of_them
        z = off(len(fits_one), len(fits_one) + 1, len(base))
        yield f"{many(z, dice).capitalize()} of the {many(len(base), dice)} {plural(kind)} were {verb} {single}.", (z == len(fits_one)) if base else None
        if base:
            tenths = (2 * 1000 * len(fits_one) + len(base)) // (2 * len(base))
            p = off(tenths, tenths + 1, tenths - 10, 1000 - tenths)
            fair = p == tenths and (p not in (0, 1000) or len(fits_one) in (0, len(base)))  # 99.96 percent is not all
            yield f"{p // 10}.{p % 10} percent of the {many(len(base), dice)} {plural(kind)} were {verb} {single}.", fair
            paid = (2000 * sum(x.cents for x in fits_one) + sum(x.cents for x in base)) // (2 * sum(x.cents for x in base))
            yield f"{p // 10}.{p % 10} percent of the {plural(kind)} were {verb} {single}.", agree(fair, p == paid)  # by number, or by amount?

        kinds = dice.sample(self.kinds, min(len(self.kinds), dice.randint(2, 4)))
        if len(kinds) > 1:
            with_total, told, right = dice.random() < 0.5, list[str](), True
            for each in kinds:
                mine = [x for x in self.all if x.kind == each]
                c, z = off(len(mine), len(mine) + 1), off(sum(x.cents for x in mine), sum(x.cents for x in mine) + 100)
                right = right and c == len(mine) and (not with_total or z == sum(x.cents for x in mine))
                told.append(f"{many(c, dice)} {plural(each) if c != 1 else each}{f' totaling {money(z)}' if with_total else ''}")
            yield f"There were {', '.join(told[:-1])} and {told[-1]}.", right
        inward = dice.random() < 0.5
        side = [x for x in base if x.comes_in == inward]
        g = off(len(side), len(base) - len(side))
        yield f"{many(g, dice).capitalize()} of the {len(base)} {plural(kind)} were money {'in' if inward else 'out'}.", (g == len(side)) if base else None
        yield f"Every {kind} was money {'in' if inward else 'out'}.", (len(side) == len(base)) if base else None

        yield from self._extremes(s)
        yield from self._whole(s)
        yield from self._parts()
        yield from self._time()

    def _extremes(self, s: Named) -> Iterator[tuple[str, bool | None]]:
        dice, off, lines = self.dice, self.off, s.lines
        sizes = sorted(x.cents for x in lines) or [5_000_00]
        big, small = off(sizes[-1], sizes[0], sizes[-1] + 1), off(sizes[0], sizes[-1], sizes[0] - 1)
        yield f"The {s.many} ranged from {money(small)} to {money(big)}.", (small == sizes[0] and big == sizes[-1]) if len(lines) > 1 else None
        yield f"The largest {s.one} was {money(big)}.", big == sizes[-1] if lines else None
        yield f"The longest {s.one} was {money(big)}.", None
        yield f"The smallest {s.one} was {money(small)}.", small == sizes[0] if lines else None
        day = dice.choice(lines or self.all).day
        tops = [x for x in lines if x.cents == sizes[-1]]
        yield f"The largest {s.one} was {money(big)}{dice.choice((',', ''))} on {on(day)}.", (big == sizes[-1] and tops[0].day == day) if len(tops) == 1 else None
        yield f"Every {s.one} was under {money(big)}.", (sizes[-1] < big) if lines else None
        yield f"No {s.one} was over {money(big)}.", (sizes[-1] <= big) if lines else None
        if lines:
            first, last = min(x.day for x in lines), max(x.day for x in lines)
            a, b = dice.choice((first, last, day)), dice.choice((first, last, day))
            yield f"The first {s.one} was recorded on {on(a)}.", a == first
            yield f"The last {s.one} was recorded on {on(b)}.", b == last
            c = off(sum(sizes), sum(sizes) + len(sizes) * 100)
            cents = (2 * c + len(sizes)) // (2 * len(sizes))
            truth = (2 * sum(sizes) + len(sizes)) // (2 * len(sizes))
            yield f"The average {s.one} was ${cents // 100:,}.{cents % 100:02d}.", cents == truth
            middle = sizes[(len(sizes) - 1) // 2] + sizes[len(sizes) // 2]
            half = off(middle, middle + 200, 2 * sizes[0])
            yield f"The median {s.one} was ${(half + 1) // 2 // 100:,}.{(half + 1) // 2 % 100:02d}.", (half + 1) // 2 == (middle + 1) // 2
        amount = off(sizes[0], sizes[0] + 100)
        yield f"The only {s.one} was {money(amount)}.", (amount == sizes[0]) if len(lines) == 1 else False
        yield f"The only {s.one} was recorded on {on(day)}.", (lines[0].day == day) if len(lines) == 1 else False
        near = dice.choice((sum(sizes) * 1009 // 1000, sum(sizes) * 1012 // 1000, sum(sizes)))
        yield f"The {s.many} totaled about {money(near)}.", (len(lines) > 1 and abs(near - sum(sizes)) * 100 <= sum(sizes)) if lines else None
        yield f"The {s.many} totaled more than {money(near)}.", (len(lines) > 1 and sum(sizes) > near) if lines else None

    def _whole(self, s: Named) -> Iterator[tuple[str, bool | None]]:
        dice, off = self.dice, self.off
        other = self.some()
        a, b = len(s.lines), len(other.lines)
        # "more checks than wires in February": the wires of February, or both? Not when each side has its own
        c, d = (a, b) if s.kinds == other.kinds else (sum(other.test(x) for x in s.lines), sum(s.test(x) for x in other.lines))
        yield f"There were more {s.many} than {other.many}.", agree(a > b, c > d)
        yield f"There were fewer {s.many} than {other.many}.", agree(a < b, c < d)
        balances = [x.balance for x in self.all]
        top = off(max(balances), max(balances) + 1, balances[-1])
        yield f"The highest Balance was {money(top)}.", top == max(balances)
        yield f"The Balance was never over {money(top)}.", max(balances) <= top
        where = dice.choice([x.day for x in self.all if x.balance == max(balances)] + [dice.choice(self.all).day])
        yield f"The highest Balance was {money(top)}{dice.choice((',', ''))} on {on(where)}.", top == max(balances) and all(x.day == where for x in self.all if x.balance == top)
        out = sum(x.cents for x in self.all if not x.comes_in)
        told = off(out, out + 100)
        yield f"The total Withdrawals was {money(told)}.", told == out if out else None
        day = dice.choice((dice.choice(self.all), self.all[-1])).day + timedelta(days=dice.choice((0, 0, 1)))
        upto = [x for x in self.all if x.day <= day]
        end = off(upto[-1].balance, dice.choice(balances))
        yield f"The Balance was {money(end)} at the end of {on(day)}.", (end == upto[-1].balance) if day <= self.covers[1] else None
        whole = [x for x in self.all if x.comes_in == dice.choice((True, False))] or self.all
        inside = whole[0].comes_in if whole else True
        side, word = [x for x in self.all if x.comes_in == inside], "money in" if inside else "money out"
        by_amount = dice.random() < 0.5
        part = sum(x.cents for x in s.lines) if by_amount else len(s.lines)
        full = sum(x.cents for x in side) if by_amount else len(side)
        if s.lines and full:
            tenths = (2000 * part + full) // (2 * full)
            p = off(tenths, tenths + 1, tenths + 100)
            alike = [x for x in side if "time" not in s.kinds or s.test(x._replace(name=s.lines[0].name, cents=s.lines[0].cents))]  # of all money in, or of that in the same time?
            of_those = sum(x.cents for x in alike) if by_amount else len(alike)
            fair = p == tenths and (p not in (0, 1000) or part == full)
            yield f"By {'amount' if by_amount else 'number'}, {s.many} made up {p // 10}.{p % 10} percent of {word}.", agree(fair, bool(of_those) and p == (2000 * part + of_those) // (2 * of_those)) if all(x.comes_in == inside for x in s.lines) else (None if by_amount else False)

    def _parts(self) -> Iterator[tuple[str, bool | None]]:
        dice = self.dice
        kind = dice.choice([k for k in self.kinds if next(x[3] for x in KINDS if x[1] == k)] or ["cash deposit"])
        link, names = next((k[3], k[4]) for k in KINDS if k[1] == kind)
        lines = [x for x in self.all if x.kind == kind]
        chosen = dice.sample(names, min(len(names), dice.randint(2, 4)))
        said, true = [], True
        with_total = dice.random() < 0.5
        for i, name in enumerate(chosen):
            mine = [x for x in lines if x.name == name]
            n, t = self.off(len(mine), len(mine) + 1), self.off(sum(x.cents for x in mine), 9_500_00)
            true = true and n == len(mine) and (not with_total or t == sum(x.cents for x in mine))
            head = f"{many(n, dice)} {plural(kind)}" if i == 0 else many(n, dice)
            said.append(f"{head}{f' totaling {money(t)}' if with_total else ''}{f' were {VERB[kind]}' if i == 0 else ''} {link} {name}")
        whole = f"{', '.join(said[:-1])} and {said[-1]}."
        yield whole[0].upper() + whole[1:], true
        counts = [self.off(sum(x.name == name for x in lines), 0) for name in chosen]
        rest = [f"{many(c, dice)}{f' were {VERB[kind]}' if i == 0 else ''} {link} {name}" for i, (c, name) in enumerate(zip(counts, chosen, strict=True))]
        yield f"Of the {many(len(lines), dice)} {plural(kind)}, {', '.join(rest[:-1])} and {rest[-1]}.", all(c == sum(x.name == n for x in lines) for c, n in zip(counts, chosen, strict=True)) and sum(counts) == len(lines) if lines else None
        s = self.some(0.7)
        if 2 <= len(s.lines) <= 6:
            listed = [(x.cents, x.day) for x in s.lines]
            if dice.random() < 0.5:
                i = dice.randrange(len(listed))
                listed[i] = dice.choice(((listed[i][0] + 100, listed[i][1]), (listed[i][0], listed[i][1] + timedelta(days=1)), listed[0]))
            if dice.random() < 0.15:
                listed.pop()
            dice.shuffle(listed)
            if len(listed) > 1:
                texts = [f"{money(c)} on {on(d)}" for c, d in listed]
                yield f"The {s.many} were {', '.join(texts[:-1])} and {texts[-1]}.", sorted(listed) == sorted((x.cents, x.day) for x in s.lines)

    def _time(self) -> Iterator[tuple[str, bool | None]]:
        dice, off = self.dice, self.off
        a, b = self.some(0.2), self.some(0.2)
        k = dice.randint(1, 6)
        later, same_day = (all(any(least <= (x.day - y.day).days <= k for y in b.lines) for x in a.lines) for least in (1, 0))
        yield f"Every {a.one} was recorded within {k} day{'s' if k != 1 else ''} after a{'n' if b.one[0] in 'aeiouA' else ''} {b.one}.", agree(later, same_day) if a.lines else None
        days = off(len({x.day for x in a.lines}), len(a.lines), len(a.lines) + 1)
        yield f"The {a.many} were recorded on {many(days, dice)} different days.", (len(a.lines) > 1 and days == len({x.day for x in a.lines})) if a.lines else None
        months = sorted({(x.day.year, x.day.month) for x in self.all})
        if len(months) > 1:
            (y1, m1), (y2, m2) = sorted(dice.sample(months, 2))
            for y, m in ((y1, m1), (y2, m2)):
                if not self.covered(date(y, m, 1), date(y, m, monthrange(y, m)[1])):
                    self.beyond.add(f"in {MONTH[m - 1]} {y}")
            s = self.some(0.3)
            before = [x.cents for x in s.lines if (x.day.year, x.day.month) == (y1, m1)]
            after = [x.cents for x in s.lines if (x.day.year, x.day.month) == (y2, m2)]
            yield from busiest(self, s, (y1, m1))
            turn = dice.choice(("rose", "fell"))
            p, q = off(sum(before), sum(after)), off(sum(after), sum(after) + 100)
            right = p == sum(before) and q == sum(after)
            yield f"The total of {s.many} {turn} from {money(p)} in {MONTH[m1 - 1]} {y1} to {money(q)} in {MONTH[m2 - 1]} {y2}.", right and (sum(after) > sum(before) if turn == "rose" else sum(after) < sum(before))
            if before and after:
                (a1, b1), (a2, b2) = (sum(before), len(before)), (sum(after), len(after))
                p, q = off((2 * a1 + b1) // (2 * b1), (2 * a2 + b2) // (2 * b2)), off((2 * a2 + b2) // (2 * b2), (2 * a2 + b2) // (2 * b2) + 1)
                right = p == (2 * a1 + b1) // (2 * b1) and q == (2 * a2 + b2) // (2 * b2)
                yield f"The average {s.one} {turn} from ${p // 100:,}.{p % 100:02d} in {MONTH[m1 - 1]} {y1} to ${q // 100:,}.{q % 100:02d} in {MONTH[m2 - 1]} {y2}.", right and (a2 * b1 > a1 * b2 if turn == "rose" else a2 * b1 < a1 * b2)
            p, q = off(len(before), len(after)), off(len(after), len(after) + 1)
            yield f"The number of {s.many} {turn} from {many(p, dice)} in {MONTH[m1 - 1]} {y1} to {many(q, dice)} in {MONTH[m2 - 1]} {y2}.", p == len(before) and q == len(after) and (len(after) > len(before) if turn == "rose" else len(after) < len(before))


# ── Another kind of table: orders with regions, products, two dates and two columns of numbers ───────────────────

ORDER_WORDS = "\n".join(("Dates: Order Date, month first", "Currency: $", 'Orders: any row, amount in Revenue, verb "placed"', 'Returned orders: Status is "Returned", amount in Revenue'))
VALUES = {"Region": ("North", "East", "West", "South"), "Product": ("Desk Lamp", "Desk", "Office Chair", "Bookcase"), "Status": ("Shipped", "Returned", "On hold")}


class Order(NamedTuple):
    number: int
    day: date
    ship: date
    region: str
    product: str
    status: str
    quantity: int
    cents: int


def shop(dice: random.Random) -> tuple[list[Order], str]:
    begin = date(2025, 1, 6) + timedelta(days=dice.randrange(200))
    lines, text = [], ["Order Date,Ship Date,Region,Product,Status,Quantity,Revenue"]
    for number in range(2, dice.randint(12, 60)):
        day = begin + timedelta(days=dice.randrange(90))
        x = Order(number, day, day + timedelta(days=dice.randrange(12)), dice.choice(VALUES["Region"][:dice.choice((3, 4))]), dice.choice(VALUES["Product"]), dice.choice(("Shipped", "Shipped", "Shipped", "Returned", "On hold")),
                  dice.randint(1, 9), dice.choice((dice.randrange(5_00, 900_00), 120_00, 250_00)))
        lines.append(x)
        text.append(f"{x.day:%m/%d/%Y},{x.ship:%m/%d/%Y},{x.region},{x.product},{x.status},{x.quantity},${x.cents / 100:.2f}")
    return lines, "\n".join(text) + "\n"


def tenths(part: int, whole: int) -> int:
    return (2000 * part + whole) // (2 * whole)


def orders(dice: random.Random, lines: list[Order]) -> Iterator[tuple[str, bool | None]]:
    def off(n: int, *others: int) -> int:
        return n if dice.random() < 0.55 else dice.choice([o for o in others if o >= 0] or [n + 1])

    def limits(most: int = 2) -> tuple[str, Callable[[Order], bool]]:
        region, product, status, q = dice.choice(VALUES["Region"]), dice.choice(VALUES["Product"]), dice.choice(VALUES["Status"]), dice.randint(1, 9)
        month = dice.choice(lines).ship
        ways: list[tuple[str, Callable[[Order], bool]]] = [
            (f"in the {region} region", lambda x: x.region == region), (f"with Product {product}", lambda x: x.product == product), (f"with Status {status}", lambda x: x.status == status),
            (f"with a Quantity of {q}", lambda x: x.quantity == q), (f"with Quantity over {q}", lambda x: x.quantity > q), (f"whose Region is {region}", lambda x: x.region == region),
            (f"with Ship Date in {MONTH[month.month - 1]} {month.year}", lambda x: (x.ship.year, x.ship.month) == (month.year, month.month))]
        chosen = dice.sample(ways, dice.randint(1, most))
        return " ".join(t for t, _ in chosen), lambda x: all(f(x) for _, f in chosen)

    text, test = limits()
    fit = [x for x in lines if test(x)]
    n, cents = off(len(fit), len(fit) + 1, len(lines)), sum(x.cents for x in fit)
    t = off(cents, cents + 1, cents + 100_00)
    yield f"There were {many(n, dice)} orders {text}.", n == len(fit)
    yield f"There were {many(n, dice)} orders {text} totaling {money(t)}.", (n == len(fit) and t == cents) if fit else None
    yield f"The total Revenue of orders {text} was {money(t)}.", (len(fit) > 1 and t == cents) if fit else None
    yield f"The total Revenue of the order {text} was {money(t)}.", None
    status, q = dice.choice(VALUES["Status"]), dice.randint(1, 9)
    had, over = [x for x in lines if x.status == status], [x for x in lines if x.quantity > q]
    top = max(lines, key=lambda x: x.cents)
    place = dice.choice((top, dice.choice(lines)))
    yield f"The highest Revenue was {money(top.cents)} with Product {place.product}.", all(x.product == place.product for x in lines if x.cents == top.cents)
    b = off(sum(x.status == "Returned" for x in lines), 0)
    yield f"{many(b, dice).capitalize()} of the {len(lines)} orders were returned orders.", b == sum(x.status == "Returned" for x in lines)
    k, m = off(len(had), len(had) + 1), off(len(over), len(over) + 1)
    yield f"{many(k, dice).capitalize()} orders had Status {status}.", k == len(had)
    yield f"{many(m, dice).capitalize()} of the {len(lines)} orders had a Quantity over {q}.", m == len(over)
    yield f"No order had a Quantity over {q}.", not over
    yield f"{many(m, dice).capitalize()} orders had over {q} quantity.", m == len(over)
    yield f"There were {len(lines)} orders totaling {money(sum(x.cents for x in lines))} quantity.", None
    yield f"There were {len(lines)} orders totaling {money(sum(x.cents for x in lines))} revenue.", True
    yield f"Every order had a Quantity of at least {q}.", all(x.quantity >= q for x in lines)
    p = off(tenths(len(had), len(lines)), tenths(len(had), len(lines)) + 1)
    yield f"{p // 10}.{p % 10} percent of the {len(lines)} orders had Status {status}.", p == tenths(len(had), len(lines)) and (p not in (0, 1000) or len(had) in (0, len(lines)))
    month = dice.choice(lines).ship
    shipped = [x for x in lines if (x.ship.year, x.ship.month) == (month.year, month.month)]
    placed = [x for x in lines if (x.day.year, x.day.month) == (month.year, month.month)]
    w = off(len(placed), len(shipped))
    yield f"{many(w, dice).capitalize()} orders were placed in {MONTH[month.month - 1]} {month.year}.", w == len(placed)
    yield f"{many(w, dice).capitalize()} orders were shipped in {MONTH[month.month - 1]} {month.year}.", w == len(shipped)
    yield f"There were {many(w, dice)} orders with Ship Date in {MONTH[month.month - 1]} {month.year}.", w == len(shipped)
    best = max(lines, key=lambda x: x.cents)
    a_day = {d: sum(x.cents for x in lines if x.day == d) for d in {x.day for x in lines}}
    top_day = max(a_day.values())
    yield f"The highest Revenue was {money(best.cents)} on {on(best.day)}.", agree(all(x.day == best.day for x in lines if x.cents == best.cents), best.cents == top_day and a_day[best.day] == top_day)
    returned = [x for x in lines if x.status == "Returned"]
    p = off(tenths(sum(x.cents for x in returned), sum(x.cents for x in lines)), tenths(len(returned), len(lines)))
    yield f"By amount, returned orders made up {p // 10}.{p % 10} percent of orders.", (p == tenths(sum(x.cents for x in returned), sum(x.cents for x in lines))) if returned else None
    total = sum(x.quantity for x in lines)
    h = off((200 * total + len(lines)) // (2 * len(lines)), (200 * total + len(lines)) // (2 * len(lines)) + 1)
    yield f"The average Quantity of orders was {h // 100}.{h % 100:02d}.", h == (200 * total + len(lines)) // (2 * len(lines))
    column = dice.choice(("Region", "Product", "Status"))
    present = sorted({getattr(x, column.lower()) for x in lines})
    value, least = dice.choice(present), dice.random() < 0.4
    some, which = (returned, "returned orders") if dice.random() < 0.4 else (lines, "orders")
    counts = {v: sum(getattr(x, column.lower()) == v for x in some) for v in present}
    sums = {v: sum(x.cents for x in some if getattr(x, column.lower()) == v) for v in present}
    others = [c for v, c in counts.items() if v != value]
    said = off(counts[value], counts[value] + 1)
    if others:
        ahead = all(counts[value] < c for c in others) if least else all(counts[value] > c for c in others)
        nothing = counts[value] == 0
        yield f"The {value} {column.lower()} had the {'fewest' if least else 'most'} {which}.", (None if nothing else ahead)
        yield f"The most common {column} among {which} was {value}, {many(said, dice)}.", (None if nothing else all(counts[value] > c for c in others) and said == counts[value])
        yield f"The {value} {column.lower()} had the {'fewest' if least else 'most'} {which}, {many(said, dice)}.", (None if nothing else ahead and said == counts[value])
        ahead = all(sums[value] < c for v, c in sums.items() if v != value) if least else all(sums[value] > c for v, c in sums.items() if v != value)
        told = off(sums[value], sums[value] + 5_00)
        yield f"The {value} {column.lower()} had the {'lowest' if least else 'highest'} total Revenue of {which}, {money(told)}.", (None if nothing else ahead and told == sums[value])
        if not least and some is lines:
            means = {v: Fraction(sum(x.quantity for x in lines if getattr(x, column.lower()) == v), counts[v]) for v in present}
            yield f"The {value} {column.lower()} had the highest average Quantity.", all(means[value] > c for v, c in means.items() if v != value)
    d = off(len({getattr(x, column.lower()) for x in some}), len(present), len(present) + 1)
    yield f"There were {many(d, dice)} different {column} values among {which}.", (d == len({getattr(x, column.lower()) for x in some})) if some else None


# ── Things that last: tickets that are opened, stay open and are closed, with hours beside dollars ───────────────

DESK_WORDS = "\n".join(("Dates: Opened", "Currency: $", 'Tickets: any row, amount in Hours, "by" is Agent, verb "opened"', 'Open tickets: Closed is empty, amount in Hours, "by" is Agent, verb "opened"',
                        'Urgent tickets: Priority is "Urgent", amount in Cost, "by" is Agent, verb "opened"'))
AGENTS = ("Ana", "Ana Maria", "Ben", "Chandra")


class Ticket(NamedTuple):
    number: int
    opened: date
    closed: date | None
    agent: str
    urgent: bool
    tenths: int  # of an hour
    cents: int


def desk(dice: random.Random) -> tuple[list[Ticket], str, str, tuple[date, date]]:
    first = date(2025, dice.randint(1, 8), 1)
    lines, text = [], ["Ticket,Opened,Closed,Agent,Priority,Hours,Cost"]
    for number in range(2, dice.randint(8, 40)):
        opened = first + timedelta(days=dice.randrange(100))
        closed = None if dice.random() < 0.25 else opened + timedelta(days=dice.randrange(60))
        x = Ticket(number, opened, closed, dice.choice(AGENTS), dice.random() < 0.4, dice.choice((5, 10, 15, 45, dice.randrange(1, 200))), dice.randrange(100, 900_00))
        lines.append(x)
        text.append(f"T-{number + 100},{x.opened},{x.closed or ''},{x.agent},{'Urgent' if x.urgent else 'Normal'},{x.tenths / 10:.1f},{x.cents / 100:.2f}")
    last = first + timedelta(days=100)
    covers = first, last.replace(day=monthrange(last.year, last.month)[1])
    return lines, "\n".join(text) + "\n", f"Covers: {on(covers[0])} to {on(covers[1])}\n{DESK_WORDS}", covers


def tickets(dice: random.Random, lines: list[Ticket], covers: tuple[date, date]) -> Iterator[tuple[str, bool | None]]:
    def off(n: int, *others: int) -> int:
        return n if dice.random() < 0.55 else dice.choice([o for o in others if o >= 0] or [n + 1])

    day = covers[0] + timedelta(days=dice.randrange((covers[1] - covers[0]).days))
    begin, end, name = day.replace(day=1), day.replace(day=monthrange(day.year, day.month)[1]), f"{MONTH[day.month - 1]} {day.year}"
    opened, closed = [x for x in lines if begin <= x.opened <= end], [x for x in lines if x.closed and begin <= x.closed <= end]
    there = [x for x in lines if x.opened <= end and (x.closed is None or x.closed >= begin)]
    n = off(len(opened), len(there), len(closed))
    yield f"There were {n} tickets opened in {name}.", n == len(opened)
    yield f"{many(n, dice).capitalize()} tickets were opened in {name}.", n == len(opened)
    yield f"There were {n} tickets in {name}.", agree(n == len(opened), n == len(there))
    yield f"In {name}, there were {n} tickets.", agree(n == len(opened), n == len(there))
    yield f"There were no tickets in {name}.", agree(not opened, not there)
    c = off(len(closed), len(opened))
    yield f"{many(c, dice).capitalize()} tickets had a Closed in {name}.", c == len(closed)
    yield f"{many(c, dice).capitalize()} tickets were closed in {name}.", c == len(closed)
    still, today = [x for x in lines if x.opened <= day and (x.closed is None or x.closed > day)], [x for x in lines if x.opened == day and x.closed is None]
    k = off(len(today), len(still))
    yield f"On {on(day)}, there were {k} open tickets.", agree(k == len(today), k == len(still))
    yield f"There were no open tickets on {on(day)}.", agree(not today, not still)
    hours, urgent = sum(x.tenths for x in lines), [x for x in lines if x.urgent]
    t = off(hours, hours + 10)
    yield f"The {len(lines)} tickets totaled {t / 10:.1f} hours.", t == hours
    yield f"The {len(lines)} tickets totaled ${t / 10:,.2f}.", 10 * t == sum(x.cents for x in lines)
    long, worst = off(max(x.tenths for x in lines), min(x.tenths for x in lines)), max(x.tenths for x in urgent) if urgent else 0
    yield f"The longest ticket was {long / 10:.1f} hours.", long == max(x.tenths for x in lines)
    who = dice.choice(AGENTS)
    yield f"The longest urgent ticket was opened by {who}.", all(x.agent == who for x in urgent if x.tenths == worst) if urgent else None
    mine = sum(x.agent == who for x in lines)
    m = off(mine, sum(x.agent.startswith(who) for x in lines))
    yield f"{many(m, dice).capitalize()} tickets were opened by {who}.", m == mine
    yield f"There were {m} tickets by {who}.", m == mine
    average, rough = Fraction(hours, 10 * len(lines)), (2 * hours + 10 * len(lines)) // (20 * len(lines))
    yield f"The average ticket was {rough} hours.", True if abs(rough - average) * 20 <= average else None  # 5 for 4.5 misleads
    part, whole = sum(x.closed is None for x in lines), len(lines)
    percent = off((200 * part + whole) // (2 * whole), 0, 100)
    yield f"{percent} percent of the {whole} tickets were open tickets.", percent == (200 * part + whole) // (2 * whole) and (percent not in (0, 100) or part in (0, whole))
    yield f"There were {len({x.agent for x in lines})} different Agent values.", True


# ── An account with one column of amounts, minus for money out, sometimes with the newest row on top ─────────────

PLACES = ("Checking", "Savings", "Reserve")
LONG = ("New Mexico Supply Co", "Mexico Trading LLC", "Mexico City Bank", "West Bay Freight Ltd", "Bay Freight")
LEDGER_WORDS = "\n".join((
    "Currency: $", "Transactions: any row, amount in Amount", 'Cash deposits: Description begins with "CASH DEPOSIT", amount in Amount, "at" in Description',
    'Outgoing wires: Description begins with "OUTGOING WIRE", amount in minus Amount, "to" in Description, verb "sent"', 'Transfers: Description begins with "TRANSFER", "from" in Description, "to" in Description',
    "Money out: Amount is under 0, amount in minus Amount"))


class Entry(NamedTuple):
    number: int
    day: date
    kind: str
    name: str
    other: str
    cents: int
    balance: int
    fee: int | None


def ledger(dice: random.Random) -> tuple[list[Entry], str, str]:
    """The entries in the order in which they happened, and the file, which may list them the other way round."""
    day, clock, balance, made, clocks = date(2025, 3, 1) + timedelta(days=dice.randrange(60)), 0, dice.randrange(5_000_00, 60_000_00), [], dice.random() < 0.5
    for _ in range(dice.randint(5, 24)):
        ahead = dice.choice((0, 0, 1, 2, 4))
        day, clock = day + timedelta(days=ahead), dice.randrange(400) if ahead else min(clock + dice.randrange(1, 200), 1439)
        kind = dice.choice(("CASH DEPOSIT", "OUTGOING WIRE", "OUTGOING WIRE", "TRANSFER"))
        name, other = dice.choice({"CASH DEPOSIT": BRANCHES[:3], "OUTGOING WIRE": LONG, "TRANSFER": PLACES}[kind]), ""
        size = dice.choice((dice.randrange(100_00, 12_000_00), 9_500_00))
        if kind == "TRANSFER":
            other = dice.choice([p for p in PLACES if p != name])
        cents = size if kind == "CASH DEPOSIT" or name == "Savings" else -size
        balance += cents
        text = f"TRANSFER FROM {name} TO {other}" if kind == "TRANSFER" else f"{kind} {name}"
        made.append((day, clock, text.upper(), Entry(0, day, kind, name, other, cents, balance, dice.choice((None, 0, 15_00)))))
    rows = made[::-1] if dice.random() < 0.5 else made
    lines = [f"{d}{f' {c // 60:02d}:{c % 60:02d}' if clocks else ''},{text},{x.cents / 100:.2f},{'' if x.fee is None else f'{x.fee / 100:.2f}'},{x.balance / 100:.2f}" for d, c, text, x in rows]
    known = clocks or len({d for d, *_ in made}) > 1  # with one day and no clock, nobody can say which row is the last
    return [x for *_, x in made], "Posted,Description,Amount,Fee,Balance\n" + "\n".join(lines) + "\n", LEDGER_WORDS if known else ""


def entries(dice: random.Random, lines: list[Entry]) -> Iterator[tuple[str, bool | None]]:
    def off(n: int, *others: int) -> int:
        return n if dice.random() < 0.55 else dice.choice(others or [n + 1])

    cash, wires, out = ([x for x in lines if x.kind == kind] for kind in ("CASH DEPOSIT", "OUTGOING WIRE", "TRANSFER"))
    limit = dice.choice([abs(x.cents) for x in lines])
    signed, sizes = [x.cents for x in lines], [abs(x.cents) for x in lines]
    yield f"No transaction was over {money(limit)}.", agree(max(signed) <= limit, max(sizes) <= limit)
    yield f"Every transaction was under {money(limit)}.", agree(max(signed) < limit, max(sizes) < limit)
    most = dice.choice((max(signed), max(sizes)))
    yield f"The largest transaction was {money(most)}.", agree(most == max(signed), most == max(sizes))
    net = off(sum(signed), sum(sizes))
    yield f"There were {len(lines)} transactions totaling {money(net)}.", agree(net == sum(signed), net == sum(sizes))
    yield f"The total Amount was {money(net)}.", net == sum(signed)
    if wires:
        w = off(sum(-x.cents for x in wires), sum(-x.cents for x in wires) + 100)
        yield f"There were {len(wires)} outgoing wires totaling {money(w)}.", w == sum(-x.cents for x in wires)
        yield f"The largest outgoing wire was {money(max(-x.cents for x in wires))}.", True
        yield f"No outgoing wire was over {money(limit)}.", all(-x.cents <= limit for x in wires)
    firm = dice.choice((*LONG, "Mexico", "Mexico Trading", "Bay", "New Mexico", "Freight"))
    whole = {"Mexico Trading": "Mexico Trading LLC"}.get(firm, firm)
    paid = sum(x.name == whole for x in wires)
    inside = any(firm.lower() in x.name.lower() and x.name != whole for x in wires)  # "Bay Freight" stands in West Bay Freight Ltd as well
    n = off(paid, sum(firm.lower() in x.name.lower() for x in wires), paid + 1)
    yield f"{many(n, dice).capitalize()} outgoing wires were sent to {firm}.", (n == paid) if whole in LONG and not inside else None if whole not in LONG else (False if n != paid else True)
    source, target = dice.sample(PLACES, 2)
    moved = sum(x.name == source and x.other == target for x in out)
    k = off(moved, sum(x.name == target and x.other == source for x in out), moved + 1)
    yield f"There were {many(k, dice)} transfers from {source} to {target}.", k == moved
    yield f"There were {many(k, dice)} transfers to {target}.", k == sum(x.other == target for x in out)
    if cash:
        day, together = dice.choice(cash).day, sum(x.cents for x in cash)
        that_day = [x.cents for x in cash if x.day == day]
        yield f"The cash deposit on {on(day)} totaled {money(sum(that_day))}.", len(that_day) == 1
        yield f"There were {len(that_day)} cash deposits on {on(day)} totaling {money(sum(that_day))}.", True
        yield f"The cash deposits were under {money(limit)}.", agree(all(x.cents < limit for x in cash), together < limit)
        yield f"The cash deposits were all under {money(limit)}.", all(x.cents < limit for x in cash) if len(cash) > 1 else False
        yield f"There were no cash deposits at {BRANCHES[0]}, at {BRANCHES[1]}.", None
    begin, last = sorted((dice.choice(lines).day, lines[-1].day))
    before, during = [x.balance for x in lines if x.day < begin], [x.balance for x in lines if begin <= x.day <= last]
    level = dice.choice([x.balance for x in lines])
    frame = f"Between {on(begin)} and {on(last)}"
    carried = [*before[-1:], *during]
    yield f"{frame}, the Balance was never under {money(level)}.", agree(min(during) >= level, min(carried) >= level)
    low, high = off(min(during), min(carried)), off(max(during), max(carried))
    yield f"{frame}, the lowest Balance was {money(low)}.", agree(low == min(during), low == min(carried))
    yield f"{frame}, the highest Balance was {money(high)}.", agree(high == max(during), high == max(carried))
    day = dice.choice(lines).day
    upto = [x.balance for x in lines if x.day <= day]
    end = off(upto[-1], dice.choice(upto))
    yield f"The Balance was {money(end)} at the end of {on(day)}.", end == upto[-1]
    yield f"The total Balance was {money(sum(x.balance for x in lines))}.", None
    yield f"The average Balance was {money(sum(x.balance for x in lines) // len(lines))}.", None
    empty, free = sum(x.fee is None for x in lines), sum(not x.fee for x in lines)
    f = off(empty, free)
    yield f"{many(f, dice).capitalize()} transactions had no Fee.", agree(f == empty, f == free)


def busiest(teller: Teller, s: Named, chosen: tuple[int, int]) -> Iterator[tuple[str, bool | None]]:
    """Which month had the most: known only when no day outside the covered time could change it."""
    dice, (first, last) = teller.dice, teller.covers
    size: dict[tuple[int, int], int] = {}
    day = first
    while day <= last:
        size.setdefault((day.year, day.month), 0)
        day += timedelta(days=1)
    whole = {(y, m): first <= date(y, m, 1) and date(y, m, monthrange(y, m)[1]) <= last for y, m in size}
    for x in s.lines:
        size[x.day.year, x.day.month] += 1
    others, name = [n for month, n in size.items() if month != chosen], f"{MONTH[chosen[1] - 1]} {chosen[0]}"
    n = teller.off(size[chosen], size[chosen] + 1)
    for most in (True, False):
        sure = all(whole[month] for month in size if month != chosen) if most else whole[chosen]
        true = bool(size[chosen]) and all(size[chosen] > o if most else size[chosen] < o for o in others)
        unknown = not sure or not others or size[chosen] == 0
        yield f"The month with the {'most' if most else 'fewest'} {s.many} was {name.replace(' ', dice.choice((' ', ', ')))}.", None if unknown or any(p in s.many for p in teller.beyond) else true
        yield f"The month with the {'most' if most else 'fewest'} {s.many} was {name}, {many(n, dice)}.", None if unknown or not whole[chosen] or any(p in s.many for p in teller.beyond) else true and n == size[chosen]


def run(seed: int, wanted: int) -> tuple[Counter[tuple[str, str]], list[str], Counter[str]]:
    """Judge `wanted` sentences. Gives how many of each truth got each answer, every mistake, and why people were asked."""
    dice = random.Random(seed)
    seen: Counter[tuple[str, str]] = Counter()
    mistakes: list[str] = []
    asked: Counter[str] = Counter()
    while sum(seen.values()) < wanted:
        makers: list[Callable[[], Iterator[tuple[str, bool | None]]]]
        which = dice.random()
        if which < 0.5:
            lines, text, words, covers = account(dice)
            makers = [Teller(dice, lines, covers).sentences] * 3
        elif which < 0.7:
            sold, text = shop(dice)
            words, makers = ORDER_WORDS, [partial(orders, dice, sold)] * 6
        elif which < 0.85:
            open_ones, text, words, covers = desk(dice)
            makers = [partial(tickets, dice, open_ones, covers)] * 6
        else:
            made, text, words = ledger(dice)
            if not words:
                continue
            makers = [partial(entries, dice, made)] * 6
        table = judge.read_table(text, day_first=False)
        world = judge.World(table, judge.read_words(words.splitlines(), table))
        for make in makers:
            for sentence, truth in make():
                answer = judge.judge_sentence(world, sentence)
                label = "nobody can say" if truth is None else "true" if truth else "false"
                seen[label, answer.status] += 1
                if (answer.status == "PROVEN" and truth is not True) or (answer.status == "WRONG" and truth is True):
                    mistakes.append(f"seed {seed}: {label} but {answer.status}: {sentence}  [{'; '.join(f'{c.what}: {c.said} / {c.found}' for c in answer.checks)}]")
                if answer.status == "PERSON" and truth is not None:
                    asked[answer.why[:70]] += 1
    return seen, mistakes, asked


def main() -> int:
    total = int(sys.argv[1]) if len(sys.argv) > 1 else 20_000
    first = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    began, chunk = time.time(), 10_000
    jobs = max(1, total // chunk)
    seen: Counter[tuple[str, Any]] = Counter()
    asked: Counter[str] = Counter()
    mistakes: list[str] = []
    with ProcessPoolExecutor(max_workers=4) as pool:
        for part, wrong, why in pool.map(run, range(first, first + jobs), [min(chunk, total)] * jobs):
            seen += part
            asked += why
            mistakes += wrong
    for (truth, status), n in sorted(seen.items()):
        print(f"{truth:15} {status:8} {n:>10,}")
    print(f"{sum(seen.values()):,} sentences in {time.time() - began:.0f} s. Mistakes: {len(mistakes)}")
    for line in mistakes[:25]:
        print("  ", line)
    if asked:
        print("Left to a person although the answer is known:", *(f"  {n:>6}  {why}" for why, n in asked.most_common(12)), sep="\n")
    return 1 if mistakes else 0


if __name__ == "__main__":
    raise SystemExit(main())
