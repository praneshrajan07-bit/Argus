"""Help for whoever writes the report, a person or an AI. Nothing here decides anything: only `judge.py` does."""
from __future__ import annotations

from collections import Counter
from datetime import date
from fractions import Fraction

from .judge import FORMS, Result, Table, read_number, read_table, say, say_day, singular, tokens_of

_RULES = """\
HOW TO WRITE A REPORT THAT CAN BE PROVEN

Write the facts in the sentence forms below, and the program proves each one against the table. Any other sentence is
allowed too, but it is left to a person, so keep those for what no table can show: reasons, suspicions, background.

1. Look at the table first:  argus-check look table.csv
2. Every sentence stands alone. Say "the cash deposits" again, never "these", "they", "both", "also" or "however".
3. One fact or two in a sentence, in exactly these forms. The order of the words matters.
4. Define your words at the end of the report, under the heading "## Words".
5. Keep figures out of the sentences that only a person can judge. If a figure matters, give it a sentence of its own.
6. Check, repair and check again until nothing is wrong:  argus-check check report.md table.csv
7. Look at "left out". Give every kind of row its sentence, the dull ones too: that is what makes a report complete.

Write for a reader, not for the program: vary the forms, group sentences into paragraphs, and lead with what matters."""

_CONDITIONS = """\
CONDITIONS follow the word, in any order. In the forms, "cash deposits" can be any word with any conditions:

  cash deposits at Station Plaza                    a linking word that your definition names
  cash deposits in March 2025                       also: on March 4, 2025 / in 2025 / in Q1 2025 / before, after, on or after
                                                    April 9, 2025 / between March 4 and April 2, 2025 / from ... to ...
  cash deposits over $9,000                         also: under, of $9,500, of $1,480 each, of at least $5,000
  orders in the North region                        a value and the name of its column
  orders with Status Returned                       also: with Quantity over 5, with a Quantity of 5, with Ship Date in March 2025
  In March 2025, there were ...                     a period in front holds for the whole sentence. Behind it comes a comma

NUMBERS are exact: 20, nine, $152,450.00, 86.8 percent. Averages and shares are rounded as you write them. You may say
"about" (within one percent), "over", "more than", "under", "less than", "at least", "at most"."""

_WORDS = """\
WORDS, one on each line under "## Words". They are part of the report, so that its reader sees what they mean:

  ## Words
  - Covers: February 1, 2025 to April 30, 2025
  - Currency: $
  - Cash deposits: Description begins with "CASH DEPOSIT", amount in Deposits, "at" in Description
  - Outgoing wires: Description begins with "OUTGOING WIRE", amount in Withdrawals, "to" in Description, verb "sent"
  - Bank fees: Description is "WIRE FEE" or "SERVICE CHARGE", amount in Withdrawals
  - Returned orders: Status is "Returned", amount in Revenue
  - Orders: any row, amount in Revenue, verb "placed"

  Conditions: COLUMN begins with / ends with / contains / is / is not / does not contain "..." (or "..."), COLUMN is empty,
  is not empty, is over 100. They compare whole words. Several conditions must all hold.
  amount in COLUMN: the numbers that "totaling" adds up. "amount in minus COLUMN" turns negative numbers around.
  "at" in COLUMN: "at X" means that X stands in that column. "from" is COLUMN: X is the whole cell.
  verb "sent": lets you say "were sent" beside "were made" and "were recorded".
  A name is one to four plain words in the plural. An odd singular goes in brackets: People (person): ...
  Settings: Covers, Currency, Dates (which column, and "day first" or "month first"), Empty (what stands for an empty cell)."""


def guide() -> str:
    """Everything a writer needs, on one page. The forms come from the judge itself, so the two cannot differ."""
    forms = "\n".join(f"  {f.example}\n      {f.means}" for f in FORMS)
    return f"{_RULES}\n\nTHE FORMS, each with what it says:\n\n{forms}\n\n{_CONDITIONS}\n\n{_WORDS}\n"


# ── Looking at a table ───────────────────────────────────────────────────────────────────────────────────────────


def _kinds(table: Table, i: int) -> Counter[str]:
    return Counter(" ".join([t.text for t in tokens_of(r.cells[i]) if not any(c.isdigit() for c in t.text)][:2]) for r in table.rows if r.cells[i])


def look(text: str, name: str = "The table") -> str:
    """What is in the table, and words to start with."""
    table = read_table(text)
    lines = [f"{name}: {len(table.rows):,} rows", *(f"  Note: {n}" for n in table.notes)]
    width = max(map(len, table.columns))
    for i, (column, kind) in enumerate(zip(table.columns, table.kinds, strict=True)):
        values = [r.values[i] for r in table.rows if r.values[i] is not None]
        missing = len(table.rows) - len(values)
        if not values:
            said = "empty"
        elif kind == "date":
            said = f"dates, {say_day(min(values))} to {say_day(max(values))}" + (f". {table.unclear[i]}" if table.unclear[i] else "")
        elif kind == "number":
            numbers, (places, unit) = [v.value for v in values], table.looks[i]
            said = f"numbers, {say(min(numbers), places, unit)} to {say(max(numbers), places, unit)}, together {say(sum(numbers, Fraction(0)), places, unit)}"
        else:
            kinds, texts = _kinds(table, i), Counter(r.cells[i] for r in table.rows if r.cells[i])
            shown = texts if len(texts) <= 12 else kinds if len(kinds) <= 30 else Counter[str]()
            said = f"text, {len(texts):,} different" + (": " + ", ".join(f"{t} ({n})" for t, n in shown.most_common(30)) if shown else f", such as {', '.join(list(texts)[:3])}")
            odd = [r for r in table.rows if r.cells[i] and read_number(r.cells[i]) is None]
            if len(odd) < len(values) / 5:
                said += f'. It would hold numbers, but row {odd[0].number} says "{odd[0].cells[i]}". Add to the words: Empty: "{odd[0].cells[i]}"'
        lines.append(f"  {column:<{width}}  {said}" + (f" ({missing:,} rows have none)" if missing and values else ""))
    return "\n".join([*lines, "", "Words to start with. Make sure that each means what its name says:", *(f"  - {w}" for w in _first_words(table))]) + "\n"


def _first_words(table: Table) -> list[str]:
    words = []
    dates = [i for i, k in enumerate(table.kinds) if k == "date"]
    if len(dates) == 1:
        days = [r.values[dates[0]] for r in table.rows if isinstance(r.values[dates[0]], date)]
        words.append(f"Covers: {say_day(min(days))} to {say_day(max(days))}")
    elif dates:
        words.append(f"Dates: {table.columns[dates[0]]}")
    if any(places == 2 and not unit for places, unit in table.looks):
        words.append("Currency: $")
    long = [i for i, k in enumerate(table.kinds) if k == "text" and table.texts[i] and sum(map(len, table.texts[i].values())) / len(table.texts[i]) > 2 and len(_kinds(table, i)) <= 20]
    if not long:
        numbers = [c for c, k in zip(table.columns, table.kinds, strict=True) if k == "number"]
        return [*words, f"Orders: any row{f', amount in {numbers[-1]}' if numbers else ''}     (call them what they are: orders, visits, payments ...)"]
    column = max(long, key=lambda i: len(table.texts[i]))
    for kind, _ in _kinds(table, column).most_common():
        rows = [r for r in table.rows if " ".join([t.text for t in tokens_of(r.cells[column]) if not any(c.isdigit() for c in t.text)][:2]) == kind]
        amounts = [i for i, k in enumerate(table.kinds) if k == "number" and all(r.values[i] is not None for r in rows) and any(r.values[i] is None for r in table.rows)]
        name = kind.lower() if singular(kind.lower()) != kind.lower() else kind.lower() + "s"
        words.append(f'{name.capitalize()}: {table.columns[column]} begins with "{kind}"' + (f", amount in {table.columns[amounts[0]]}" if len(amounts) == 1 else ""))
    return words


# ── Telling what the judge found ─────────────────────────────────────────────────────────────────────────────────


def summary(r: Result) -> str:
    n, told = r.counts, r.rows - sum(len(g.rows) for g in r.left_out)
    rows = f"All {r.rows:,} rows are accounted for, by {r.by}." if not r.left_out else f"{told:,} of {r.rows:,} rows are accounted for{f', by {r.by}' if r.by else ''}."
    return f"{n['PROVEN']} proven, {n['WRONG']} wrong, {n['PERSON']} for a person. {rows}"


def in_words(r: Result, *, everything: bool = False) -> str:
    """The answer for a person or an AI: what is wrong first, then what nobody has shown, then what is left out."""
    lines = [summary(r)]
    for status, title in (("WRONG", "WRONG"), ("PERSON", "FOR A PERSON: the table does not show these. Rewrite those that state a fact, and leave the others to a person"), *((("PROVEN", "PROVEN"),) if everything else ())):
        found = [s for s in r.sentences if s.status == status]
        if found:
            lines += ["", title]
            for s in found:
                lines += [f"  {' '.join(s.text.split())}", f"      {s.why if status != 'PROVEN' else '; '.join(f'{c.what}: {c.found}' for c in s.checks)}"]
    if r.left_out:
        lines += ["", "LEFT OUT: no proven sentence counts, adds up or describes these rows"]
        lines += [f"  {g.label}: {len(g.rows)} row{'s' if len(g.rows) != 1 else ''} ({', '.join(map(str, g.rows[:8]))}{', ...' if len(g.rows) > 8 else ''})" for g in r.left_out[:20]]
    if r.silent:
        lines += ["", f"The report never speaks of: {', '.join(r.silent)}."]
    if r.notes:
        lines += ["", "ABOUT THE TABLE", *(f"  {n}" for n in r.notes)]
    return "\n".join(lines) + "\n"
