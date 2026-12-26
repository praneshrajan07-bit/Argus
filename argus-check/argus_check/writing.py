"""Help for whoever writes the report, a person or an AI. Nothing here decides anything: only `judge.py` does."""
from __future__ import annotations

from collections import Counter
from datetime import date
from fractions import Fraction

from .judge import _LINKS, _VERBS, FORMS, Result, Table, read_number, read_table, say, say_day, singular, tokens_of

_RULES = """\
HOW TO WRITE A REPORT THAT CAN BE PROVEN

Write the facts in the sentence forms below, and the program proves each one against the table. Any other sentence is
allowed too, but it is left to a person, so keep those for what no table can show: reasons, doubts, advice, questions.

1. Look at the table first:  argus-check look table.csv
2. Every sentence stands alone. Say "the cash deposits" again, never "these", "they", "both", "also" or "however".
3. One subject in a sentence, in exactly one of these forms. Two facts joined by "and", "but" or "which" are two sentences.
4. Define your words at the end of the report, under the heading "## Words".
5. Keep figures out of the sentences that only a person can judge. A figure that matters gets a sentence that proves it.
6. Check, repair and check again until nothing is wrong:  argus-check check report.md table.csv
7. Look at "left out". Give every kind of row its sentence, the dull ones too: that is what makes a report complete.

Write for a reader, not for the program: lead with what matters, group sentences into paragraphs, vary the forms, and use
the lists ("There were 34 test runs and 11 release runs.") so that it does not go "There were ... There were ...".

You are finished when nothing is wrong, nothing important is left out, and every sentence left to a person is a judgement,
a question or advice, and not a fact."""

_CONDITIONS = """\
CONDITIONS follow the word, in any order:

  cash deposits at Station Plaza                    a linking word that your definition names
  cash deposits in March 2025                       also: on March 4, 2025 / in 2025 / in Q1 2025 / before, after, on or after
                                                    April 9, 2025 / between March 4 and April 2, 2025 / from ... to ...
  cash deposits over $9,000                         also: under, of $9,500, of $1,480 each, of at least $5,000
  orders in the North region                        a value and the name of its column
  orders with Status Returned                       also: with Quantity over 5, with a Quantity of 5, with Ship Date in March 2025
  In March 2025, there were ...                     a period in front holds for the whole sentence. Behind it comes a comma

  "were" can also be followed by another of your words: "Of the 45 runs, 17 were failures and 28 were successes."
  "had" takes a column: "Seven commits had over 10,000 lines added." "Two orders had Status Returned."

NUMBERS are exact: 20, nine, $152,450.00, 86.8 percent. Averages and shares are rounded as you write them. You may say
"about" (within one percent), "over", "more than", "under", "less than", "at least", "at most". The name of the column can
stand behind a number as its unit: with a column Minutes, "45 runs totaling 512.6 minutes"."""

_WORDS = f"""\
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
  amount in COLUMN: the numbers that "totaling", "largest", "average" and "over $9,000" speak of. If money out is written
    as -35.00, "amount in minus COLUMN" makes it 35.00.
  "at" in COLUMN: "at X" means that X stands in that column. "from" is COLUMN: X is the whole cell.
    Linking words: {", ".join(sorted(_LINKS))}.
  verb "sent": lets you say "were sent" beside "were made", "were recorded" and "were listed".
    Verbs: {", ".join(sorted(_VERBS))}.
  A name is one to four plain words in the plural, without words that the forms use, such as "all", "other", "first" or "no".
    An odd singular goes in brackets: People (person): ...
  Settings: Covers (the time the table speaks about; a sentence about "April" needs all of April in it), Currency,
    Dates (which column, and how to read 04/05/2025, as in "Dates: Posted, day first"), Empty (what stands for an empty cell)."""


def guide() -> str:
    """Everything a writer needs, on one page. The forms come from the judge itself, so the two cannot differ."""
    forms = "\n".join(f"  {f.example}\n      {f.means}" for f in FORMS)
    return f'{_RULES}\n\nTHE FORMS, each with what it says. "Cash deposits" and the others stand for any word that you define:\n\n{forms}\n\n{_CONDITIONS}\n\n{_WORDS}\n'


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
    money = [i for i, (places, unit) in enumerate(table.looks) if places == 2 or unit in ("$", "€", "£", "¥", "₹")]
    if any(not table.looks[i][1] for i in money):
        words.append("Currency: $")
    long = [i for i, k in enumerate(table.kinds) if k == "text" and table.texts[i] and sum(map(len, table.texts[i].values())) / len(table.texts[i]) > 2 and len(_kinds(table, i)) <= 20]
    if not long:
        return [*words, f"Orders: any row{f', amount in {table.columns[money[0]]}' if len(money) == 1 else ''}     (call them what they are: orders, visits, commits ...)"]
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
    for status, title in (("WRONG", "WRONG"), ("PERSON", "FOR A PERSON: not proven. Write those that state a fact in one of the forms, and leave judgements, questions and advice"), *((("PROVEN", "PROVEN"),) if everything else ())):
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
    if not r.counts["WRONG"] and not r.left_out:
        lines += ["", "Nothing is wrong and no row is left out. " + ("If the sentences for a person are judgements and not facts, the report is finished." if r.counts["PERSON"] else "The report is finished.")]
    return "\n".join(lines) + "\n"
