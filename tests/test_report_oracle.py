"""Random accounts and sentences whose truth is worked out here, from the rows, without the checker.

A sentence that is false must never be green, and one that is true must never be red. How many stay open is only counted.
"""
from __future__ import annotations

import random
from collections import Counter
from collections.abc import Iterator, Sequence
from datetime import date, timedelta
from itertools import pairwise
from typing import NamedTuple

import pytest

from argus_verify.report_check import check_text
from argus_verify.report_files import read_records
from argus_verify.report_records import Records

PEOPLE = ("Maren Holt", "Idris Vane", "Petra Lindqvist", "Tobias Webb", "Ines Marchetti", "Owen Radcliffe")
FIRMS = ("Trevane Imports Ltd", "Kestrel Row LLC", "Solway Holdings Inc", "Orchid Bay Trading Co", "Brightwell Metals LLC")
BRANCHES = ("Elmhurst", "Harbor Point", "Mill Road", "Eastgate")
PLURAL = {"cash deposit": "cash deposits", "outgoing wire": "outgoing wires", "incoming wire": "incoming wires", "check": "checks", "Zelle payment": "Zelle payments", "ATM withdrawal": "ATM withdrawals"}


class Row(NamedTuple):
    day: date
    kind: str
    cents: int  # money out is negative
    who: str
    branch: str


def _account(dice: random.Random) -> list[Row]:
    day = date(2024, dice.randint(1, 6), dice.randint(1, 20))
    rows: list[Row] = []
    people, firms = dice.sample(PEOPLE, 3), dice.sample(FIRMS, 3)
    for _ in range(dice.randint(12, 26)):
        day += timedelta(days=dice.choice((0, 1, 1, 2, 3, 5)))
        kind = dice.choice(("cash deposit", "cash deposit", "cash deposit", "outgoing wire", "outgoing wire", "incoming wire", "check", "Zelle payment", "Zelle payment", "ATM withdrawal"))
        size = dice.randrange(2_000, 99_00) * 100 if kind != "ATM withdrawal" else dice.choice((200_00, 400_00, 500_00))
        size += dice.choice((0, 0, 0, 25, 50))
        alike = [abs(r.cents) for r in rows if r.kind == kind]
        if alike and dice.random() < 0.2:  # amounts do repeat, and two may tie for the largest
            size = dice.choice(alike)
        rows.append(Row(day, kind, -size if kind in ("outgoing wire", "check", "ATM withdrawal") else size, dice.choice(firms) if "wire" in kind or kind == "check" else dice.choice(people) if kind == "Zelle payment" else "",
                        dice.choice(BRANCHES[:3]) if kind in ("cash deposit", "ATM withdrawal") else ""))
    return rows


def _file(rows: Sequence[Row]) -> bytes:
    words = {"cash deposit": "CASH DEPOSIT {b} BR", "outgoing wire": "OUTGOING WIRE {w}", "incoming wire": "INCOMING WIRE {w}", "check": "CHECK {n} {w}", "Zelle payment": "ZELLE FROM {w}", "ATM withdrawal": "ATM WITHDRAWAL {b}"}
    lines = ["Date,Description,Withdrawals,Deposits,Balance"]
    left = 50_000_000
    for number, r in enumerate(rows):
        left += r.cents
        text = words[r.kind].format(b=r.branch.upper(), w=r.who.upper(), n=1041 + number)
        lines.append(f"{r.day.isoformat()},{text},{abs(r.cents) / 100:.2f},,{left / 100:.2f}" if r.cents < 0 else f"{r.day.isoformat()},{text},,{r.cents / 100:.2f},{left / 100:.2f}")
    return "\n".join(lines).encode()


def _money(cents: int) -> str:
    return f"${abs(cents) // 100:,}.{abs(cents) % 100:02d}"


def _day(day: date) -> str:
    return f"{day:%B} {day.day}, {day.year}"


def _sentences(rows: Sequence[Row], dice: random.Random) -> Iterator[tuple[str, bool]]:
    """Sentences and whether they are true. Every figure is as often right as it is wrong."""
    def off(number: int, *others: int) -> int:
        return number if dice.random() < 0.5 else dice.choice(others or (number + 1, max(1, number - 1)))

    for kind, plural in PLURAL.items():
        of_kind = [r for r in rows if r.kind == kind]
        if not of_kind:
            yield f"There were no {plural}.", True
            continue
        yield f"There were no {plural}.", False
        n, total = len(of_kind), sum(abs(r.cents) for r in of_kind)
        said, sum_said = off(n), off(total, total + 100_00, total - 100)
        named = kind if said == 1 else plural
        yield f"The account had {said} {named} totaling {_money(sum_said)}.", said == n and sum_said == total
        yield f"{plural[0].upper()}{plural[1:]} totaled {_money(sum_said)}.", sum_said == total
        biggest = max(abs(r.cents) for r in of_kind)
        smallest = min(abs(r.cents) for r in of_kind)
        said = off(biggest, smallest if smallest != biggest else biggest + 100, biggest + 100)
        yield f"The largest {kind} was {_money(said)}.", said == biggest
        yield f"No {kind} exceeded {_money(said)}.", biggest <= said
        yield f"Every {kind} was under {_money(said + 1)}.", biggest < said + 1
        if n > 1:
            yield f"{plural[0].upper()}{plural[1:]} ranged from {_money(smallest)} to {_money(said)}.", said == biggest
            yield f"The {plural} were made on {len({r.day for r in of_kind})} different days.", True
            yield f"The {plural} were made on {len({r.day for r in of_kind}) + 1} different days.", False
        one = dice.choice(of_kind)
        when = dice.choice((one.day, one.day + timedelta(days=1)))
        same = [r for r in of_kind if r.day == when]
        yield f"On {_day(when)}, there was a {kind} of {_money(one.cents)}." if kind[0] not in "AiO" else f"On {_day(when)}, there was an {kind} of {_money(one.cents)}.", any(abs(r.cents) == abs(one.cents) for r in same)
        yield f"There were no {plural} after {_day(when)}.", not any(r.day > when for r in of_kind)
        first, last = of_kind[0].day, of_kind[-1].day
        inside = [r for r in of_kind if first < r.day <= last]
        yield f"Between {_day(first)} and {_day(last)}, there were {n} {plural if n != 1 else kind}.", True
        yield f"Between {_day(first + timedelta(days=1))} and {_day(last + timedelta(days=1))}, there were {n} {plural if n != 1 else kind}.", len(inside) == n
        whos = [r.who for r in of_kind if r.who]
        if whos:
            side = "from" if of_kind[0].cents > 0 else "to"
            chosen = dice.choice((dice.choice(whos), dice.choice(PEOPLE if kind == "Zelle payment" else FIRMS)))
            theirs = [r for r in of_kind if r.who == chosen]
            verb = "were received from" if side == "from" else "were sent to" if kind != "check" else "were paid to"
            m = off(len(theirs)) if theirs else 2
            if m > 1:
                yield f"{m} {plural} {verb} {chosen}.", m == len(theirs)
            yield f"All {plural} {verb} {chosen}." if n > 1 else f"The only {kind} was {side} {chosen}.", set(whos) == {chosen}
            other = dice.choice(PEOPLE if kind == "Zelle payment" else FIRMS)
            if other != chosen:
                yield f"{plural[0].upper()}{plural[1:]} {verb} {chosen} and {other}.", {chosen, other} <= set(whos)
                yield f"No {kind} {'was received from' if side == 'from' else 'was sent to'} {other}.", other not in whos
            count = len(set(whos))
            told = off(count)
            noun = ("person" if told == 1 else "people") if kind == "Zelle payment" else ("company" if told == 1 else "companies")
            if n > 1:
                yield f"The {plural} {verb} {told} different {noun}." if told > 1 else f"The {plural} {verb} one {noun}.", told == count
            shares = Counter[str]()
            for r in of_kind:
                shares[r.who] += abs(r.cents)
            their_sum = off(shares[chosen], shares[chosen] + 100_00) if shares[chosen] else 0
            if their_sum and len(theirs) > 1:
                yield f"{plural[0].upper()}{plural[1:]} {side} {chosen} totaled {_money(their_sum)}.", their_sum == shares[chosen]
        places = [r.branch for r in of_kind if r.branch]
        if places and kind == "cash deposit":
            place = dice.choice(BRANCHES)
            m = off(places.count(place)) if place in places else 1
            yield f"{m} cash {'deposit was' if m == 1 else 'deposits were'} made at the {place} branch.", m == places.count(place)
            yield f"All cash deposits were made at the {place} branch.", set(places) == {place}
            yield f"No cash was deposited at the {place} branch.", place not in places
            told = off(len(set(places)))
            yield f"The cash deposits were made at {told} {'branch' if told == 1 else 'different branches'}.", told == len(set(places))
    yield from _more(rows, dice)
    for r in dice.sample(rows, 4):
        after = [x for x in rows if x.day == r.day + timedelta(days=1)]
        for x in after[:1]:
            for verb, out in (("sent", True), ("received", False)):
                so = any(a.kind == r.kind and a.cents == r.cents and b.day == a.day + timedelta(days=1) and abs(b.cents) == abs(x.cents) and (b.cents < 0) == out for a in rows for b in rows if a is not b)
                article = "an" if r.kind[0] in "AiO" or r.kind.startswith("outgoing") else "a"
                yield f"One day after {article} {r.kind} of {_money(r.cents)}, the customer {verb} {_money(x.cents)}.", so
                yield f"On {_day(x.day)}, one day after {article} {r.kind} of {_money(r.cents)}, the customer {verb} {_money(x.cents)}.", so
        for x in after[:1]:
            how = {"outgoing wire": "wired to", "Zelle payment": "received by Zelle from", "incoming wire": "received by wire from"}.get(x.kind)
            if how and r.kind == "cash deposit":
                yield f"One day after a cash deposit of {_money(r.cents)}, {_money(x.cents)} was {how} {x.who}.", True
                yield f"Two days after a cash deposit of {_money(r.cents)}, {_money(x.cents)} was {how} {x.who}.", any(
                    a.kind == "cash deposit" and a.cents == r.cents and b.day == a.day + timedelta(days=2) and b.kind == x.kind and b.cents == x.cents and b.who == x.who for a in rows for b in rows)
    many, few = [r for r in rows if r.cents > 0], [r for r in rows if r.cents < 0]
    said = off(len(many))
    yield f"There were {len(rows)} transactions, {said} of them incoming and {len(few)} outgoing.", said == len(many)
    deposits, wires = (sum(abs(r.cents) for r in rows if r.kind == k) for k in ("cash deposit", "outgoing wire"))
    if deposits and wires:
        gap = off(abs(deposits - wires), abs(deposits - wires) + 100_00)
        yield f"Cash deposits totaled {_money(deposits)} and outgoing wires totaled {_money(wires)}, a difference of {_money(gap)}.", gap == abs(deposits - wires)
    coming, going = sum(r.cents for r in rows if r.cents > 0), -sum(r.cents for r in rows if r.cents < 0)
    said = off(coming, coming + 100_00)
    yield f"Total credits were {_money(said)} and total debits were {_money(going)}.", said == coming
    count = off(len(rows))
    yield f"The account had {count} transactions.", count == len(rows)
    yield ("More money came in than went out." if coming > going else "More money went out than came in."), True
    yield ("More money came in than went out." if coming <= going else "More money went out than came in."), False


def _more(rows: Sequence[Row], dice: random.Random) -> Iterator[tuple[str, bool]]:
    """Order, months, averages, limits and shares."""
    for kind, plural in PLURAL.items():
        of_kind = [r for r in rows if r.kind == kind]
        n = len(of_kind)
        if n < 2:
            continue
        sizes = sorted((abs(r.cents) for r in of_kind), reverse=True)
        total = sum(sizes)
        ties = sizes.count(sizes[0])
        said = dice.choice((sizes[0], sizes[0] * ties, sizes[0] + sizes[1], sizes[1]))
        yield f"The largest {kind} was {_money(said)}.", said == sizes[0]
        yield f"The largest {kind} was in the amount of {_money(said)}.", said == sizes[0]
        said = dice.choice((sizes[-1], sizes[-1] * sizes.count(sizes[-1]), sizes[-2]))
        yield f"The smallest {kind} was {_money(said)}.", said == sizes[-1]
        said = dice.choice((sizes[0] + sizes[1], sizes[0], sizes[0] + sizes[-1], total))
        yield f"The two largest {plural} totaled {_money(said)}.", said == sizes[0] + sizes[1]
        first, last = of_kind[0].day, of_kind[-1].day
        when = dice.choice((first, last, of_kind[1].day))
        yield f"The first {kind} was made on {_day(when)}.", when == first
        yield f"The last {kind} was made on {_day(when)}.", when == last
        when = dice.choice((last, last + timedelta(days=1), of_kind[-2].day))
        yield f"The {plural} were made between {_day(first)} and {_day(when)}.", when >= last
        when = dice.choice((first, of_kind[1].day))
        yield f"All {plural} were made on or after {_day(when)}.", when <= first
        mean = (total + n // 2) // n
        said = dice.choice((mean, mean + 500, (max(sizes) + min(sizes)) // 2))
        yield f"The average {kind} was {_money(said)}.", abs(said * n - total) <= n // 2 + 1
        limit = dice.choice((sizes[0], sizes[-1], sizes[n // 2], 5_000_00))
        above, below = sum(s > limit for s in sizes), sum(s < limit for s in sizes)
        count = dice.choice((above, above + 1, sum(s >= limit for s in sizes)))
        if count > 1:
            yield f"{count} {plural} were over {_money(limit)}.", count == above
        count = dice.choice((below, below + 1, sum(s <= limit for s in sizes)))
        if count > 1:
            yield f"{count} of the {plural} were under {_money(limit)}.", count == below
        yield f"At least one {kind} was over {_money(limit)}.", above > 0
        count = dice.choice((n, n - 1, n + 1))
        yield f"There were at least {count} {plural}.", n >= count
        yield f"There were more than {count} {plural}.", n > count
        yield f"There were fewer than {count} {plural}.", n < count
        yield f"There were no more than {count} {plural}.", n <= count
        month = dice.choice(sorted({r.day.month for r in rows}))
        inside = [r for r in of_kind if r.day.month == month]
        name = f"{date(2024, month, 1):%B} 2024"
        count = dice.choice((len(inside), n, len(inside) + 1))
        if count > 1:
            yield f"In {name}, there were {count} {plural}.", count == len(inside)
            yield f"{count} {plural} were made in {name}.", count == len(inside)
        yield f"There were no {plural} in {name}.", not inside
        their = sum(abs(r.cents) for r in inside)
        if len(inside) > 1:
            said = dice.choice((their, total, their + 100))
            yield f"In {name}, {plural} totaled {_money(said)}.", said == their
        elsewhere = [r for r in of_kind if r.day.month == month + 1]
        if len(inside) > 1 and len(elsewhere) > 1:
            count = dice.choice((len(elsewhere), len(elsewhere) + 1, max(2, len(elsewhere) - 1)))
            yield f"In {name}, there were {len(inside)} {plural}, while in {date(2024, month + 1, 1):%B} 2024 there were a further {count} {plural}.", count == len(elsewhere)
        day = dice.choice(of_kind).day
        same = [r for r in of_kind if r.day == day]
        count = dice.choice((len(same), len(same) + 1))
        if count > 1:
            yield f"On {_day(day)}, there were {count} {plural} totaling {_money(sum(abs(r.cents) for r in same))}.", count == len(same)
        amount = dice.choice(sizes)
        count = dice.choice((sizes.count(amount), sizes.count(amount) + 1))
        if count > 1:
            yield f"There were {count} {plural} of {_money(amount)} each.", count == sizes.count(amount)
        yield f"All {plural} were in the same amount.", len(set(sizes)) == 1
        said = dice.choice((total, total + 100_00))
        yield f"The {n} {plural} totaled {_money(said)}.", said == total
        said = dice.choice((mean, mean + 500))
        yield f"The {n} {plural} averaged {_money(said)}.", abs(said * n - total) <= n // 2 + 1
        said = dice.choice((sizes[0], sizes[0] + 100_00, sizes[-1]))
        yield f"The {n} {plural} ranged from {_money(sizes[-1])} to {_money(said)}.", said == sizes[0]
        yield f"The {n + 1} {plural} totaled {_money(total)}.", False
        big = [r for r in of_kind if abs(r.cents) > limit]
        one = dice.choice(big) if big else of_kind[0]
        yield f"The only {kind} over {_money(limit)} was made on {_day(one.day)}.", len(big) == 1
        if one.who:
            yield f"The only {kind} of more than {_money(limit)} was {'from' if one.cents > 0 else 'paid to' if kind == 'check' else 'sent to'} {one.who}.", len(big) == 1
        yield f"The only {kind} was for {_money(one.cents)}.", False


def _spans(rows: Sequence[Row]) -> Iterator[tuple[str, list[Row], str]]:
    """Openings that are true, and the set of transactions each one speaks of."""
    for kind, plural in PLURAL.items():
        of_kind = [r for r in rows if r.kind == kind]
        for month in sorted({r.day.month for r in of_kind}):
            some = [r for r in of_kind if r.day.month == month]
            if len(some) > 1:
                yield f"In {some[0].day:%B} {some[0].day.year}, there were {len(some)} {plural}.", some, plural
        for who in sorted({r.who for r in of_kind if r.who}):
            some = [r for r in of_kind if r.who == who]
            if len(some) > 1:
                yield f"{len(some)} {plural} {'were received from' if some[0].cents > 0 else 'were paid to' if kind == 'check' else 'were sent to'} {who}.", some, plural
        for place in sorted({r.branch for r in of_kind if r.branch}):
            some = [r for r in of_kind if r.branch == place]
            if len(some) > 1 and kind == "cash deposit":
                yield f"{len(some)} cash deposits were made at the {place} branch.", some, plural
        for one, two in pairwise(of_kind):
            article = "an" if kind[0] in "AiO" or kind.startswith("outgoing") else "a"
            yield f"On {_day(one.day)}, there was {article} {kind} of {_money(one.cents)}. On {_day(two.day)}, there was {article} {kind} of {_money(two.cents)}.", [one, two], plural


def _paragraphs(rows: Sequence[Row], dice: random.Random) -> Iterator[tuple[str, bool]]:
    """An opening and a sentence that points back to it. The truth is that of the set the opening spoke of, and of no other."""
    def total(some: Sequence[Row]) -> int:
        return sum(abs(r.cents) for r in some)

    openings = list(_spans(rows))
    for opening, some, plural in dice.sample(openings, min(4, len(openings))):
        of_kind = [r for r in rows if r.kind == some[0].kind]
        true_sum, true_most, true_least = total(some), max(abs(r.cents) for r in some), min(abs(r.cents) for r in some)
        said = dice.choice((true_sum, true_sum, total(of_kind), total(rows), true_sum + 100_00))
        most = dice.choice((true_most, true_most, max(abs(r.cents) for r in of_kind), max(abs(r.cents) for r in rows), true_most + 100))
        between = dice.choice(("", "", "The customer is a student. ", "\n\n"))
        pointing = dice.choice(("These", "Those", "The", "Such"))
        yield f"{opening} {between}{pointing} {plural} totaled {_money(said)}.", said == true_sum
        yield f"{opening} These transactions totaled {_money(said)}.", said == true_sum
        yield f"{opening} The total amount was {_money(said)}.", said == true_sum
        yield f"{opening} The amounts ranged from {_money(true_least)} to {_money(most)}.", most == true_most
        yield f"{opening} The {plural} ranged from {_money(true_least)} to {_money(most)}.", most == true_most
        yield f"{opening} The largest amount was {_money(most)}.", most == true_most
        yield f"{opening} The largest of these {plural} was {_money(most)}.", most == true_most
        yield f"{opening} None of these {plural} exceeded {_money(most)}.", true_most <= most
        yield f"{opening} Each of these {plural} was under {_money(most + 1)}.", true_most < most + 1
        count = dice.choice((len(some), len(some), len(of_kind), len(rows)))
        yield f"{opening} These {count} {plural} totaled {_money(true_sum)}.", count == len(some)
        days = dice.choice((len({r.day for r in some}), len({r.day for r in of_kind})))
        if days > 1:
            yield f"{opening} These {plural} were made on {days} different days.", days == len({r.day for r in some})
        yield f"{opening} They totaled {_money(said)}.", said == true_sum
        yield f"{opening} Together they came to {_money(said)}.", said == true_sum
        yield f"{opening} The largest was {_money(most)}.", most == true_most
        yield f"{opening} None of them exceeded {_money(most)}.", true_most <= most
        yield f"{opening} Each of them was for less than {_money(most + 1)}.", true_most < most + 1
        yield f"{opening} The {len(some)} {plural} totaled {_money(said)}.", said == true_sum
        yield f"{opening} Together the {len(some)} {plural} came to {_money(said)}.", said == true_sum
        number = {2: "Both", 3: "All three", 4: "All four"}.get(len(some))
        if number:
            yield f"{opening} {number} were for {_money(true_most)}.", true_least == true_most
            yield f"{opening} {number} were under {_money(most + 1)}.", true_most < most + 1
        ordered = [r.day for r in some]
        if len(set(ordered)) == len(ordered):
            told, when = dice.choice(some), dice.choice(some).day
            yield f"{opening} The last one was for {_money(told.cents)}.", abs(told.cents) == abs(some[-1].cents)
            yield f"{opening} The first was for {_money(told.cents)}.", abs(told.cents) == abs(some[0].cents)
            yield f"{opening} The last of them, on {_day(when)}, was for {_money(some[-1].cents)}.", when == some[-1].day
            yield f"{opening} The first was for {_money(some[0].cents)} and the second for {_money(told.cents)}.", abs(told.cents) == abs(some[1].cents)
            yield f"{opening} The first {some[0].kind} was for {_money(some[0].cents)} and the second for {_money(told.cents)}.", abs(told.cents) == abs(some[1].cents)
            yield f"{opening} The second was made on {_day(when)}.", when == some[1].day
        # Said of the whole account, whatever was spoken of before.
        for kind_said, plural_said in ((some[0].kind, plural), ("outgoing wire", "outgoing wires"), ("cash deposit", "cash deposits")):
            everywhere = [r for r in rows if r.kind == kind_said]
            within = [r for r in some if r.kind == kind_said]
            if not everywhere:
                continue
            yield f"{opening} The account had only one {kind_said}.", len(everywhere) == 1
            for amount in {total(everywhere), total(within), abs(some[0].cents)} - {0}:
                yield f"{opening} The total of all {plural_said} was {_money(amount)}.", amount == total(everywhere)
                yield f"{opening} In total, {plural_said} came to {_money(amount)}.", amount == total(everywhere)
            yield f"{opening} There were no other {plural_said}.", not [r for r in everywhere if r not in some]
        incoming = [r for r in rows if r.cents > 0]
        for limit in (50, 90):
            cash = total([r for r in incoming if r.kind == "cash deposit"])
            yield f"{opening} More than {limit} percent of all incoming money was cash.", cash * 100 > limit * total(incoming)
        # Compared with the rest of the account, which "these" alone cannot tell.
        rest = [r for r in of_kind if r not in some]
        yield f"{opening} These were the only {plural}.", not rest
        yield f"{opening} These {plural} were the only {plural} on the account.", not rest
        yield f"{opening} They were the largest {plural} on the account.", all(abs(r.cents) <= true_least for r in rest)
        yield f"{opening} No other {plural} were made.", not rest
        part = round(100 * true_sum / total(of_kind))
        for share in {part, 100, 50}:
            yield f"{opening} These {plural} made up {share} percent of all {plural} by value.", share == part
        # What came some days after it.
        end = some[-1].day
        for wait, words in ((1, "One day later"), (2, "Two days later"), (1, "The next day"), (3, "Three days later")):
            later = [r for r in rows if r.day == end + timedelta(days=wait)]
            for x in [*later[:1], *[r for r in rows if r.kind == "outgoing wire"][:1]]:
                how = {"outgoing wire": "wired to", "Zelle payment": "received by Zelle from", "incoming wire": "received by wire from"}.get(x.kind)
                if how:
                    yield f"{opening} {words}, {_money(x.cents)} was {how} {x.who}.", any(r.cents == x.cents and r.who == x.who and r.kind == x.kind for r in later)
                    yield f"{opening} {words}, {_money(x.cents + 100_00)} was {how} {x.who}.", any(r.cents == x.cents + 100_00 and r.who == x.who and r.kind == x.kind for r in later)
                    yield f"{opening} It is said to be rent. {words}, {_money(x.cents)} was {how} {x.who}.", any(r.cents == x.cents and r.who == x.who and r.kind == x.kind for r in later)
        whos = [r.who for r in of_kind if r.who]
        if whos:
            who = dice.choice(whos)
            side = "were received from" if some[0].cents > 0 else "were paid to" if some[0].kind == "check" else "were sent to"
            yield f"{opening} These {plural} {side} {who}.", {r.who for r in some} == {who}
            yield f"{opening} They {side} {who}.", {r.who for r in some} == {who}
            yield f"{opening} The first {side.replace('were', 'was')} {who}.", some[0].who == who
            yield f"{opening} All of the {plural} {side} {who}.", {r.who for r in some} == {who}
        if some[0].branch:
            place = dice.choice([r.branch for r in of_kind])
            yield f"{opening} These {plural} were made at the {place} branch.", {r.branch for r in some} == {place}
            yield f"{opening} They were made at the {place} branch.", {r.branch for r in some} == {place}
            yield f"{opening} The largest was made at the {place} branch.", {r.branch for r in some if abs(r.cents) == true_most} == {place}
        other, others, other_plural = dice.choice(openings)
        if other_plural != plural:
            yield f"{opening} {other} These {other_plural} totaled {_money(total(others))}.", True
            yield f"{opening} {other} They totaled {_money(total(others))}.", True
            yield f"{opening} {other} They totaled {_money(true_sum)}.", true_sum == total(others)
            wide = total([r for r in rows if r.kind == others[0].kind])
            yield f"{opening} {other} These {other_plural} totaled {_money(wide)}.", wide == total(others)
            yield f"{opening} {other} The {plural} totaled {_money(said)}.", said == true_sum
    for month in sorted({r.day.month for r in rows}):
        inside = [r for r in rows if r.day.month == month]
        for kind, plural in PLURAL.items():
            there = [r for r in inside if r.kind == kind]
            count = dice.choice((len(there), len([r for r in rows if r.kind == kind])))
            if count > 1:
                yield f"The review covered {inside[0].day:%B} {inside[0].day.year}. There were {count} {plural}.", count == len(there)
    for r in dice.sample(rows, 3):  # a sentence about one day, and then one about the account
        article = "an" if r.kind[0] in "AiO" or r.kind.startswith("outgoing") else "a"
        opening = f"On {_day(r.day)}, there was {article} {r.kind} of {_money(r.cents)}."
        for kind, plural in PLURAL.items():
            everywhere, that_day = [x for x in rows if x.kind == kind], [x for x in rows if x.kind == kind and x.day == r.day]
            if everywhere:
                yield f"{opening} The account had only one {kind}.", len(everywhere) == 1
                yield f"{opening} There was only one {kind}.", len(everywhere) == 1
                for amount in {total(everywhere), total(that_day)} - {0}:
                    yield f"{opening} In total, {plural} came to {_money(amount)}.", amount == total(everywhere)
                    yield f"{opening} {plural[0].upper()}{plural[1:]} totaled {_money(amount)}.", amount == total(everywhere)
                    yield f"{opening} All {plural} together came to {_money(amount)}.", amount == total(everywhere)
            else:
                yield f"{opening} There were no {plural}.", True
    for r in dice.sample(rows, 5):
        when = dice.choice((r.day, dice.choice(rows).day))
        same = any(x.day == when and x.kind == "cash deposit" and x.cents == r.cents for x in rows)
        if r.kind == "cash deposit":
            yield f"On {_day(when)}, the customer came to the bank. {_money(r.cents)} was deposited in cash.", same


def _checked(seed: int) -> tuple[list[str], Counter[str]]:
    dice = random.Random(seed)
    rows = _account(dice)
    records = Records(read_records(_file(rows)).ledger)
    wrong: list[str] = []
    tally: Counter[str] = Counter()
    for sentence, true in _sentences(rows, dice):
        checked = check_text(sentence, records)
        verdict = checked.verdict
        if any(s.status == "NO_CLAIM" for s in checked.statements):
            wrong.append(f"seed {seed}, passed over in silence: {sentence}")
        tally[f"{'true' if true else 'false'} {verdict}"] += 1
        if verdict == ("CONTRADICTS" if true else "MATCHES"):
            wrong.append(f"seed {seed}, {'true and red' if true else 'false and green'}: {sentence}")
    return wrong, tally


@pytest.mark.parametrize("group", range(4))
def test_no_mark_is_wrong_on_random_accounts(group: int) -> None:
    wrong: list[str] = []
    tally: Counter[str] = Counter()
    for seed in range(group * 100, group * 100 + 3):
        found, counted = _checked(seed)
        wrong += found
        tally += counted
    assert wrong == []
    assert tally["true MATCHES"] > 0.85 * sum(v for k, v in tally.items() if k.startswith("true")), dict(tally)


def _paragraphs_checked(seed: int) -> tuple[list[str], Counter[str]]:
    dice = random.Random(seed)
    rows = _account(dice)
    records = Records(read_records(_file(rows)).ledger)
    wrong: list[str] = []
    tally: Counter[str] = Counter()
    for paragraph, true in _paragraphs(rows, dice):
        status = check_text(paragraph, records).statements[-1].status
        tally[f"{'true' if true else 'false'} {status}"] += 1
        if status in ("NO_CLAIM", "CONTRADICTS" if true else "MATCHES"):
            wrong.append(f"seed {seed}, {'true and' if true else 'false and'} {status}: {paragraph}")
    return wrong, tally


@pytest.mark.parametrize("group", range(4))
def test_a_sentence_that_points_back_is_judged_on_what_was_said_before(group: int) -> None:
    """ "In March there were ten cash deposits. These totaled $95,000." The ten decide, not all deposits on file."""
    wrong: list[str] = []
    tally: Counter[str] = Counter()
    for seed in range(group * 100, group * 100 + 2):
        found, counted = _paragraphs_checked(seed)
        wrong += found
        tally += counted
    assert wrong == []
    assert tally["true MATCHES"] > 0.6 * sum(v for k, v in tally.items() if k.startswith("true")), dict(tally)
