"""Random tables and random sentences about them. Whether a sentence is true is worked out here, from the rows, in cents
and days, without using any code of the judge.

A false sentence must never be PROVEN, and a true one must never be WRONG. What goes to a person is counted.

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


class Line(NamedTuple):
    number: int
    day: date
    kind: str
    name: str
    cents: int
    comes_in: bool
    balance: int


def account(dice: random.Random) -> tuple[list[Line], str, str, tuple[date, date]]:
    """An account over some weeks, sometimes across a new year: its lines, the file its bank would export, the words for it, and the time it covers."""
    day = date(2024, 10, 20) + timedelta(days=dice.randrange(400))
    balance, lines, text = dice.randrange(500_00, 90_000_00), [], ["Date,Description,Withdrawals,Deposits,Balance"]
    kinds = dice.sample(KINDS, dice.randint(3, 6))
    style = dice.choice(("{:%Y-%m-%d}", "{:%m/%d/%Y}", "{:%d-%b-%Y}"))
    for number in range(2, dice.randint(9, 34)):
        day += timedelta(days=dice.choice((0, 0, 1, 1, 2, 3, 5, 9)))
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
    return lines, "\n".join(text) + "\n", words, (first, last)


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


class Named(NamedTuple):
    """Some lines, as a sentence names them."""

    many: str
    one: str
    lines: list[Line]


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
        one = timedelta(days=1)
        return (begin is None or self.covers[0] <= begin <= self.covers[1] + one) and (end is None or self.covers[0] - one <= end <= self.covers[1])

    def limits(self, kind: str, most: int = 2) -> tuple[str, Callable[[Line], bool]]:
        """Some conditions in words, in any order, and whether a line meets them all."""
        dice, words, tests = self.dice, [], list[Callable[[Line], bool]]()
        link, names = next((k[3], k[4]) for k in KINDS if k[1] == kind)
        size = dice.choice([x.cents for x in self.all if x.kind == kind] or [5_000_00])
        ways: list[tuple[str, Callable[[Line], bool]]] = [self.when()]
        if link:
            name = dice.choice(names)
            ways.append((f"{link} {name}", lambda x: x.name == name))
        ways.append(dice.choice(((f"of {money(size)}", lambda x: x.cents == size), (f"over {money(size)}", lambda x: x.cents > size), (f"under {money(size)}", lambda x: x.cents < size),
                                 (f"of at least {money(size)}", lambda x: x.cents >= size), (f"of more than {money(size)}", lambda x: x.cents > size))))
        for text, test in dice.sample(ways, min(len(ways), dice.randint(1, most))):
            words.append(text)
            tests.append(test)
        return " ".join(words), lambda x: all(t(x) for t in tests)

    def some(self, chance: float = 0.5, kind: str | None = None) -> Named:
        kind = kind or self.kind()
        lines = [x for x in self.all if x.kind == kind]
        if self.dice.random() < chance:
            text, test = self.limits(kind)
            return Named(f"{plural(kind)} {text}", f"{kind} {text}", [x for x in lines if test(x)])
        return Named(plural(kind), kind, lines)

    def off(self, n: int, *others: int) -> int:
        """The right number, or a wrong one."""
        return n if self.dice.random() < 0.55 else self.dice.choice([o for o in others if o >= 0] or [n + 1])

    def sentences(self) -> Iterator[tuple[str, bool | None]]:
        """`(sentence, whether it is true)`. None: nobody can say, so it must not be proven."""
        for sentence, truth in self._sentences():
            low = sentence.lower()
            yield sentence, None if any(re.search(re.escape(p.lower()) + r"(?! [0-9]{4})(?!\w)", low) for p in self.beyond) else truth

    def _sentences(self) -> Iterator[tuple[str, bool | None]]:
        dice, off = self.dice, self.off
        s = self.some()
        n, total = len(s.lines), sum(x.cents for x in s.lines)
        m, t = off(n, n + 1, n - 1), off(total, total + 1, total - 100, total + 1_000_00)
        name = s.many if m != 1 else s.one
        be = "were" if m != 1 else "was"
        yield f"There {be} {many(m, dice)} {name}.", (m == n) if m else (None if n == 0 else False)
        yield f"There {be} {many(m, dice)} {name} totaling {money(t)}.", (m == n and t == total) if n else None
        yield f"There were no {s.many}.", n == 0
        yield f"There was a{'n' if s.one[0] in 'aeiouA' else ''} {s.one}.", n > 0
        yield f"{s.many[0].upper()}{s.many[1:]} totaled {money(t)}.", t == total if n else None
        yield f"The {many(m, dice)} {name} totaled {money(t)}.", (m == n and t == total) if n else None
        frame, inside = self.when()
        framed = [x for x in s.lines if inside(x)]
        f = off(len(framed), len(framed) + 1, n)
        yield f"{frame[0].upper()}{frame[1:]}, there {'was' if f == 1 else 'were'} {many(f, dice)} {s.many if f != 1 else s.one}.", (f == len(framed)) if f else (None if not framed else False)

        kind = self.kind()
        base = [x for x in self.all if x.kind == kind]
        text, test = self.limits(kind)
        fit = [x for x in base if test(x)]
        k, sum_fit = off(len(fit), len(fit) + 1, len(base)), sum(x.cents for x in fit)
        u = off(sum_fit, sum_fit + 5_00, sum(x.cents for x in base))
        verb = VERB[kind]
        yield f"{many(k, dice).capitalize()} {plural(kind) if k != 1 else kind} {'were' if k != 1 else 'was'} {verb} {text}.", (k == len(fit)) if fit else (None if k == 0 else False)
        yield f"{many(k, dice).capitalize()} {plural(kind) if k != 1 else kind} totaling {money(u)} {'were' if k != 1 else 'was'} {verb} {text}.", (k == len(fit) and u == sum_fit) if fit else (None if k == 0 else False)
        yield f"A{'n' if kind[0] in 'aeiouA' else ''} {kind} was {verb} {text}.", bool(fit)
        yield f"No {kind} was {verb} {text}.", (not fit) if base else None
        yield f"None of the {len(base)} {plural(kind)} was {verb} {text}.", (not fit) if base else None
        single, one_test = self.limits(kind, 1)
        fits_one = [x for x in base if one_test(x)]
        yield f"Every {kind} was {verb} {single}.", (len(fits_one) == len(base)) if base else None
        yield f"The {plural(kind)} were all {verb} {single}.", (len(fits_one) == len(base)) if base else None
        z = off(len(fits_one), len(fits_one) + 1, len(base))
        yield f"{many(z, dice).capitalize()} of the {many(len(base), dice)} {plural(kind)} were {verb} {single}.", (z == len(fits_one)) if base else None
        if base:
            tenths = (2 * 1000 * len(fits_one) + len(base)) // (2 * len(base))
            p = off(tenths, tenths + 1, tenths - 10, 1000 - tenths)
            yield f"{p // 10}.{p % 10} percent of the {plural(kind)} were {verb} {single}.", p == tenths

        kinds = dice.sample(self.kinds, min(len(self.kinds), dice.randint(2, 4)))
        if len(kinds) > 1:
            with_total, told, right = dice.random() < 0.5, [], True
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
        yield f"The {dice.choice(('largest', 'longest'))} {s.one} was {money(big)}.", big == sizes[-1] if lines else None
        yield f"The smallest {s.one} was {money(small)}.", small == sizes[0] if lines else None
        day = dice.choice(lines or self.all).day
        tops = [x for x in lines if x.cents == sizes[-1]]
        yield f"The largest {s.one} was {money(big)} on {on(day)}.", (big == sizes[-1] and tops[0].day == day) if len(tops) == 1 else None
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
        yield f"The {s.many} totaled about {money(near)}.", (abs(near - sum(sizes)) * 100 <= sum(sizes)) if lines else None
        yield f"The {s.many} totaled more than {money(near)}.", (sum(sizes) > near) if lines else None

    def _whole(self, s: Named) -> Iterator[tuple[str, bool | None]]:
        dice, off = self.dice, self.off
        other = self.some()
        a, b = len(s.lines), len(other.lines)
        yield f"There were more {s.many} than {other.many}.", a > b
        yield f"There were fewer {s.many} than {other.many}.", a < b
        yield f"There were as many {s.many} as {other.many}.", a == b if a + b else None
        balances = [x.balance for x in self.all]
        top = off(max(balances), max(balances) + 1, balances[-1])
        yield f"The highest Balance was {money(top)}.", top == max(balances)
        yield f"The Balance was never over {money(top)}.", max(balances) <= top
        where = dice.choice([x.day for x in self.all if x.balance == max(balances)] + [dice.choice(self.all).day])
        yield f"The highest Balance was {money(top)}{dice.choice((',', ''))} on {on(where)}.", top == max(balances) and all(x.day == where for x in self.all if x.balance == top)
        out = sum(x.cents for x in self.all if not x.comes_in)
        told = off(out, out + 100)
        yield f"The total Withdrawals was {money(told)}.", told == out if out else None
        day = dice.choice(self.all).day + timedelta(days=dice.choice((0, 0, 1)))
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
            yield f"By {'amount' if by_amount else 'number'}, {s.many} made up {p // 10}.{p % 10} percent of {word}.", (p == tenths) if all(x.comes_in == inside for x in s.lines) else (None if by_amount else False)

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
        yield f"Every {a.one} was recorded within {k} day{'s' if k != 1 else ''} after a{'n' if b.one[0] in 'aeiouA' else ''} {b.one}.", all(any(1 <= (x.day - y.day).days <= k for y in b.lines) for x in a.lines) if a.lines else None
        days = off(len({x.day for x in a.lines}), len(a.lines), len(a.lines) + 1)
        yield f"The {a.many} were recorded on {many(days, dice)} different days.", (days == len({x.day for x in a.lines})) if a.lines else None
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
    yield f"There were {many(n, dice)} orders {text}.", (n == len(fit)) if fit else (None if n == 0 else False)
    yield f"There were {many(n, dice)} orders {text} totaling {money(t)}.", (n == len(fit) and t == cents) if fit else None
    yield f"The total Revenue of orders {text} was {money(t)}.", (t == cents) if fit else None
    status, q = dice.choice(VALUES["Status"]), dice.randint(1, 9)
    had, over = [x for x in lines if x.status == status], [x for x in lines if x.quantity > q]
    top = max(lines, key=lambda x: x.cents)
    place = dice.choice((top, dice.choice(lines)))
    yield f"The highest Revenue was {money(top.cents)} with Product {place.product}.", all(x.product == place.product for x in lines if x.cents == top.cents)
    b = off(sum(x.status == "Returned" for x in lines), 0)
    yield f"{many(b, dice).capitalize()} of the {len(lines)} orders were returned orders.", b == sum(x.status == "Returned" for x in lines)
    k, m = off(len(had), len(had) + 1), off(len(over), len(over) + 1)
    yield f"{many(k, dice).capitalize()} orders had Status {status}.", (k == len(had)) if had else (None if k == 0 else False)
    yield f"{many(m, dice).capitalize()} of the {len(lines)} orders had a Quantity over {q}.", m == len(over)
    yield f"No order had a Quantity over {q}.", not over
    yield f"{many(m, dice).capitalize()} orders had over {q} quantity.", (m == len(over)) if over else (None if m == 0 else False)
    yield f"There were {len(lines)} orders totaling {money(sum(x.cents for x in lines))} quantity.", None
    yield f"There were {len(lines)} orders totaling {money(sum(x.cents for x in lines))} revenue.", True
    yield f"Every order had a Quantity of at least {q}.", all(x.quantity >= q for x in lines)
    p = off(tenths(len(had), len(lines)), tenths(len(had), len(lines)) + 1)
    yield f"{p // 10}.{p % 10} percent of the orders had Status {status}.", p == tenths(len(had), len(lines))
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
        yield f"The month with the {'most' if most else 'fewest'} {s.many} was {name}.", None if unknown or any(p in s.many for p in teller.beyond) else true
        yield f"The month with the {'most' if most else 'fewest'} {s.many} was {name}, {many(n, dice)}.", None if unknown or not whole[chosen] or any(p in s.many for p in teller.beyond) else true and n == size[chosen]


def run(seed: int, wanted: int) -> tuple[Counter[tuple[str, str]], list[str], Counter[str]]:
    """Judge `wanted` sentences. Gives how many of each truth got each answer, every mistake, and why people were asked."""
    dice = random.Random(seed)
    seen: Counter[tuple[str, str]] = Counter()
    mistakes: list[str] = []
    asked: Counter[str] = Counter()
    while sum(seen.values()) < wanted:
        makers: list[Callable[[], Iterator[tuple[str, bool | None]]]]
        if dice.random() < 0.7:
            lines, text, words, covers = account(dice)
            makers = [Teller(dice, lines, covers).sentences] * 3
        else:
            sold, text = shop(dice)
            words, makers = ORDER_WORDS, [partial(orders, dice, sold)] * 6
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
