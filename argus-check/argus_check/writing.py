"""Help for whoever writes the report, a person or an AI. Nothing here decides anything: only `judge.py` does."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from datetime import date
from fractions import Fraction

from .judge import _CODES, _LINKS, _PLAIN, _VERBS, FORMS, CannotRead, Kind, Result, Table, _name_words, _speaks, read_number, read_table, say, say_day, singular, words_of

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
8. Look at "the table in its own words". Call things as the table calls them. A large part of the table that stands there
   under another name, or not at all, is the first thing that the person who signs will ask about. "Not named" means that
   somebody or something with a tenth of the money, or more, has no sentence: that wires went out does not say to whom.
9. Look at "to confirm". The proofs rest on these points, no cell says them, and the table often speaks against one: "One row
   is one patient. The table: Name says Ana Ruiz (3), ..." means that you have counted visits. (For patients there is
   "Patients: each different Name", and "There were six different patients.") Change your words until every point is so, as
   far as you can know. The person who signs is asked the same, and sees what the table says.

Write for a reader, not for the program: lead with what matters, group sentences into paragraphs, vary the forms, and use
the lists ("There were 34 test runs and 11 release runs.") so that it does not go "There were ... There were ...".

You are finished when nothing is wrong, nothing important is left out, every point to confirm is so as far as you know, and
every sentence left to a person is a judgement, a question or advice, and not a fact.

A sentence is proven only when every fair way to read it is true, and when it is plain what the table means. So say which
one you mean: "were all under $10,000" for each, "totaled" for together; a time in front ("In February 2025, there were
more checks than wires.") when it holds for both; numbers that are exact, because "over $5,000" does not account for
$152,450. When the program asks "this or that?", it has found two fair ways to read you, or two columns that differ."""

_CONDITIONS = """\
CONDITIONS follow the word, in any order:

  cash deposits at Station Plaza                    a linking word that your definition names, and the name as the table has it
  cash deposits made at Station Plaza               also with one of your verbs
  cash deposits in March 2025                       also: on March 4, 2025 / in 2025 / in Q1 2025 / before, after, on or after
                                                    April 9, 2025 / between March 4 and April 2, 2025 / from ... to ...
  cash deposits over $9,000                         also: under, of $9,500, of $1,480 each, of at least $5,000
  orders in the North region                        a value and the name of its column
  orders with Status Returned                       also: with Quantity over 5, with a Quantity of 5, with Ship Date in March 2025
  In March 2025, there were ...                     a period in front holds for the whole sentence. Behind it comes a comma

  WHEN something was has to be plain. A bare "in March" is taken only where the table has one date with a plain name (Date,
  Posted, Transaction Date), or where your word has its name from the column: "orders in March" and Order Date.
    Another date              its verb or its name: "tickets opened in April" (with verb "opened" in the words), "tickets
                              with Opened in April 2025". A ticket opened in March is still there in April.
    A status                  says how things are now. Say what happened then: "returned orders placed in March" (with verb
                              "placed"), or "returned orders recorded in March".
    A part of every row       with "Visits: any row" and a column Visit Date, "walk-in visits in March" is plain too.

  "were" can also be followed by another of your words: "Of the 45 runs, 17 were failures and 28 were successes."
  "had" takes a column: "Seven commits had over 10,000 lines added." "Two orders had Status Returned."

NUMBERS are exact: 20, nine, $152,450.00, 86.8 percent. Averages and shares are rounded as you write them. You may say
"about" (within one percent), "over", "more than", "under", "less than", "at least", "at most". The name of the column can
stand behind a number as its unit, and so can a unit in it: with a column "Use kWh", "56 readings totaling 512.6 kWh".
"Largest" and "smallest" go by the amount of the word. When another column of numbers says something else, name the column:
"The highest Lines added of commits was 20,000." No sentence can work with two columns, such as revenue less costs."""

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
    as -35.00, "amount in minus COLUMN" makes it 35.00. Money in and money out need different words.
  "at" in COLUMN: "at X" means that the name X stands in that column, behind the text that the word begins with or behind
    "at" itself. "from" is COLUMN: X is the whole cell. That is the one to take for columns such as City or State.
    Linking words: {", ".join(sorted(_LINKS))}.
  verb "sent": lets you say "were sent" beside "were made", "were recorded" and "were listed".
    Verbs: {", ".join(sorted(_VERBS))}.
    "Shipped", "closed" and the like need dates or a status that speak of it, such as Ship Date.
  A name is one to four plain words in the plural, without words that the forms use, such as "all", "other", "first" or "no".
    An odd singular goes in brackets: People (person): ... A name that the table uses itself must hold every row that is
    called so, and no row that is called something else. One row is one of them: an order with three lines is no three
    orders, and a row with Quantity 5 is one sale and not one laptop.
  When a word also finds what it should not, as with "fever" in "No fever", leave that out:
    Fevers: Notes contains "fever", Notes does not contain "no fever"
  A word that finds no row proves nothing: instead of "There were no failed runs", say "Every run had Result success."
  Settings, for what the table does not say about itself:
    Patients: each different Name                  when one of them can have several rows. Then "There were 13 different patients."
    Covers: February 1, 2025 to April 30, 2025     the time it speaks about; a sentence about "April" needs all of April in it
    Currency: $                                    or € £ ¥ ₹, and for whole numbers with the column: Currency: $ in Budget
    Dates: Posted, day first                       which column says when, and how to read 04/05/2025
    Numbers: decimal comma                         when 1.234 is one thousand two hundred and thirty-four
    Empty: "N/A", "-"                              what stands for an empty cell. Only signs and words that say nothing
    Not rows: 52, 53                               lines of the file that are no records, such as a total at the end
    Rows: 14                                       lines that look like a sum or a note, and are records all the same

What the table does not say stays unknown: with an amount missing in row 7, nobody can say that "no payment was over $10,000"."""


def guide() -> str:
    """Everything a writer needs, on one page. The forms come from the judge itself, so the two cannot differ."""
    forms = "\n".join(f"  {f.example}\n      {f.means}" for f in FORMS)
    return f'{_RULES}\n\nTHE FORMS, each with what it says. "Cash deposits" and the others stand for any word that you define:\n\n{forms}\n\n{_CONDITIONS}\n\n{_WORDS}\n'


# ── Looking at a table ───────────────────────────────────────────────────────────────────────────────────────────


def _kinds(table: Table, i: int) -> Counter[str]:
    """The first two words of every text, without figures, and how often they come."""
    return Counter(kind for r in table.rows if (kind := " ".join(re.findall(r"[^\W\d_]+", r.cells[i])[:2])))


def look(text: str, name: str = "The table") -> str:
    """What is in the table, and words to start with."""
    settled: list[str] = []
    while True:  # lines that are no records are named, and the look goes on without them
        try:
            table = read_table(text, not_rows=[int(n) for n in settled])
            break
        except CannotRead as fault:
            new = [n for n in re.findall(r'"Not rows: ([0-9]+)"', str(fault)) if n not in settled]
            if not new or "cannot be left out" in str(fault) or len(settled) > 40:
                raise
            settled += new
    lines = [f"{name}: {len(table.rows):,} rows", *(f"  {n}" for n in table.notes)]
    width = max(map(len, table.columns))
    for i, (column, kind) in enumerate(zip(table.columns, table.kinds, strict=True)):
        values = [r.values[i] for r in table.rows if r.values[i] is not None]
        missing = len(table.rows) - len(values)
        if not values:
            said = "empty"
        elif kind == "date":
            said = f"dates, {say_day(min(values))} to {say_day(max(values))}"
        elif kind == "number":
            numbers, (places, unit) = [v.value for v in values], table.looks[i]
            said = f"numbers, {say(min(numbers), places, unit)} to {say(max(numbers), places, unit)}, together {say(sum(numbers, Fraction(0)), places, unit)}"
        else:
            texts, kinds = Counter(r.cells[i] for r in table.rows if r.cells[i]), _kinds(table, i)
            shown = texts if len(texts) <= 12 else kinds if 1 < len(kinds) <= 30 else Counter[str]()
            said = f"text, {len(texts):,} different" + (": " + ", ".join(f"{t} ({n})" for t, n in shown.most_common(30)) if shown else f", such as {', '.join(list(texts)[:3])}")
            odd = [r for r in table.rows if r.cells[i] and read_number(r.cells[i]) is None]
            if len(odd) < len(values) / 5:
                said += f'. It would hold numbers, but row {odd[0].number} says "{odd[0].cells[i]}". If that stands for an empty cell, add to the words: Empty: "{odd[0].cells[i]}"'
        lines.append(f"  {column:<{width}}  {said}" + (f" ({missing:,} rows have none)" if missing and values else "") + (f". {table.unclear[i]}" if table.unclear[i] else ""))
    return "\n".join([*lines, "", "Words to start with. Make sure that each means what its name says:", *(f"  - {w}" for w in _first_words(table, settled))]) + "\n"


def _first_words(table: Table, settled: list[str]) -> list[str]:
    words = [f"Not rows: {', '.join(settled)}"] if settled else []
    dates = [i for i, k in enumerate(table.kinds) if k == "date"]
    if len(dates) == 1:
        days = [r.values[dates[0]] for r in table.rows if isinstance(r.values[dates[0]], date)]
        words.append(f"Covers: {say_day(min(days))} to {say_day(max(days))}")
    elif dates:
        words.append(f"Dates: {table.columns[dates[0]]}")
    money = [i for i, (places, unit) in enumerate(table.looks) if places == 2 or unit in tuple("$€£¥₹")]
    if any(not table.looks[i][1] and not set(words_of(table.columns[i])) & _CODES.keys() for i in money) and not table.money:
        words.append("Currency: $     (or € £ ¥ ₹: the table does not say)")
    amount = f", amount in {table.columns[money[0]]}" if len(money) == 1 else ""
    verb = next((v for v in sorted(_VERBS) if not set(_name_words(table.columns[dates[0]])) <= _PLAIN and _speaks(v, table.columns[dates[0]])), "") if dates else ""
    words.append(f"Orders: any row{amount}" + (f', verb "{verb}"' if verb else "") + "     (call them what they are: orders, visits, commits ...)" + (f'     and write "orders {verb} in March"' if verb else ""))
    short = any(k == "text" and 1 < len(table.texts[i]) <= 12 for i, k in enumerate(table.kinds))
    for i, column in enumerate(table.columns):
        texts = table.texts[i]
        if table.kinds[i] != "text" or not texts:
            continue
        kinds = [k for k, n in _kinds(table, i).most_common() if len(k.split()) == 2 and k.split()[1].lower() not in ("and", "of", "the")]
        if len(texts) <= 12 and all(len(t) <= 24 for t in texts):
            value = Counter(r.cells[i] for r in table.rows if r.cells[i]).most_common()[-1][0]
            if value.replace(" ", "").replace("-", "").isalpha():
                words.append(f'{value.lower().capitalize()} orders: {column} is "{value}"{amount}     (or without a word: "orders with {column} {value}")')
        elif not short and sum(map(len, texts.values())) / len(texts) > 2 and 1 < len(kinds) <= 20 and len(_kinds(table, i)) <= 25:
            for kind in kinds:
                rows = [r for r in table.rows if words_of(r.cells[i])[:2] == words_of(kind)]
                sums = [k for k, what in enumerate(table.kinds) if what == "number" and rows and all(r.values[k] is not None for r in rows) and any(r.values[k] is None for r in table.rows)]
                name = kind.lower() if singular(kind.lower()) != kind.lower() else kind.lower() + "s"
                words.append(f'{name.capitalize()}: {column} begins with "{kind}"' + (f", amount in {table.columns[sums[0]]}" if len(sums) == 1 else amount))
    return words


# ── Telling what the judge found ─────────────────────────────────────────────────────────────────────────────────


def text_of(raw: bytes, name: str) -> str:
    """The text in a file, as spreadsheets and editors write it. A workbook or a PDF is no text."""
    if raw[:4] in (b"PK\x03\x04", b"\xd0\xcf\x11\xe0") or raw[:5] == b"%PDF-":
        raise CannotRead(f"{name} is a {'PDF' if raw[:5] == b'%PDF-' else 'workbook or a document'} and not a plain text. In Excel or another spreadsheet: File, Save As, CSV UTF-8.")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):  # what spreadsheets call Unicode text
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def summary(r: Result) -> str:
    n, told = r.counts, r.rows - sum(len(g.rows) for g in r.left_out)
    rows = f"All {r.rows:,} rows are accounted for." if not r.left_out else f"{told:,} of {r.rows:,} rows are accounted for."
    titles, over = sum(s.status == "HEADING" for s in r.sentences), [k for k in r.kinds if k.passed]
    passed = [f"{k.label} ({k.share[0] if k.name and k.share else k.column})" for k in over]
    rows = rows if not passed else f"{rows[:-1]}{';' if r.left_out else ', but'} {_and([*passed[:3], *([f'{len(passed) - 3} more'] if len(passed) > 3 else [])])} {'are' if len(passed) > 1 else 'is'} not {'named' if all(k.name for k in over) else 'told'}."
    ifs = f" The marks rest on {len(r.premises)} point{'s' * (len(r.premises) > 1)} to confirm." if r.premises else ""
    return f"{n['PROVEN']} proven, {n['WRONG']} wrong, {n['PERSON']} for a person{f', {titles} title' + 's' * (titles > 1) if titles else ''}. {rows}{ifs}"


def in_words(r: Result, *, everything: bool = False) -> str:
    """The answer for a person or an AI: what is wrong first, then what nobody has shown, then what is left out."""
    lines, by = [summary(r)], {status: [s for s in r.sentences if s.status == status] for status in ("WRONG", "PERSON", "PROVEN")}
    facts = [s for s in by["PERSON"] if re.search(r"[0-9]", s.text) or not s.why.startswith(("This is not in the language", "It stops too early"))]
    for title, found in (("WRONG", by["WRONG"]), ("NOT PROVEN, although it looks like a fact. Say it in one of the forms", facts),
                         ("FOR A PERSON TO JUDGE. Right for reasons, doubts, questions and advice. If one of them states a fact, say it in one of the forms", [s for s in by["PERSON"] if s not in facts]),
                         ("PROVEN", by["PROVEN"] if everything else [])):
        lines += ["", title] if found else []
        for s in found:
            why = "; ".join(f"{c.what}: {c.found}" for c in s.checks) if s.status == "PROVEN" else s.why if s.status == "WRONG" or s in facts else ""
            lines += [f"  {' '.join(s.text.split())}", *([f"      {why}"] if why else [])]
    if r.premises:
        lines += ["", "TO CONFIRM. The marks rest on these points. No cell of the table says them, so somebody who knows it has to", *(f"  {n}. {p.says}" + (f"\n     The table: {p.shown}" if p.shown else "") for n, p in enumerate(r.premises, 1))]
    titles = [s.text for s in r.sentences if s.status == "HEADING"]
    if titles:
        lines += ["", "TITLES. No program can check them", *(f"  {t}" for t in titles)]
    if r.left_out:
        lines += ["", "LEFT OUT: no proven sentence counts, adds up or describes these rows"]
        lines += [f"  {g.label}: {len(g.rows)} row{'s' if len(g.rows) != 1 else ''} ({', '.join(map(str, g.rows[:8]))}{', ...' if len(g.rows) > 8 else ''})" for g in r.left_out[:20]]
    lines += _own_words(r)
    if r.notes:
        lines += ["", "ABOUT THE TABLE", *(f"  {n}" for n in r.notes)]
    if r.words or r.settings:
        lines += ["", "WHAT THE WORDS MEAN. Everything above rests on this", *(f"  {x}" for x in r.settings)]
        lines += [f"  {d.line}" + f"  [{_rows(d.rows)}{f', {d.total}' if d.total else ''}{'; they say: ' + '; '.join(x[:60] for x in d.examples) if d.examples else ''}{'; not counted: ' + '; '.join(d.near) if d.near else ''}{f'; the table does not say: {_and(d.own)}' if d.own else ''}{f'; some of them say: {_and(d.undone)}' if d.undone else ''}{f'; they also have {_and(d.also)}' if d.also else ''}]" for d in r.words]
    if not r.counts["WRONG"] and not r.left_out:
        passed = "Most of a column is told and a part of it is not: give it a sentence, or say in the report why it has none. " if any(k.passed and not k.name for k in r.kinds) else ""
        passed += "Somebody or something with a quarter of the money or more has no sentence: name it, or say in the report why not. " if any(k.passed and k.name for k in r.kinds) else ""
        facts_left = "What stands under NOT PROVEN has been checked by nobody. " if facts else ""
        lines += ["", "Nothing is wrong and no row is left out. " + facts_left + passed + "That does not make the report complete.",
                  "Whether it says what matters, and calls things by fair names, no program can tell. That is for the person who signs."]
    return "\n".join(lines) + "\n"


def _rows(n: int) -> str:
    return f"{n:,} row{'s' if n != 1 else ''}"


def _and(names: Sequence[str]) -> str:
    return " and ".join([*([", ".join(names[:-1])] if len(names) > 1 else []), *names[-1:]])


def told_as(k: Kind, sentences: int) -> str:
    """What became of a large part of the table in the report, or nothing when it is told in full under its own name."""
    if not k.sentence:
        return "not told"
    said = [] if k.same and not k.added else [f'called "{k.called}"' + (f" (the table does not say {_and(k.added)})" if k.same else "")]
    said += [f"together with {_and(k.among)}"] if k.among else []
    said += ["only in parts"] if not k.whole else []
    said += ["without saying how much it comes to"] if not k.much else []
    said += [f"first told in sentence {k.sentence} of {sentences}"] if k.sentence > 9 and 3 * k.sentence > sentences and any(int(x.split("%")[0]) >= 50 for x in k.share) else []
    return ", ".join(said)


def _own_words(r: Result) -> list[str]:
    """What the table holds, in its own words, and what became of it in the report. No writer can change this list."""
    lines, n, silent = list[str](), sum(s.status != "HEADING" for s in r.sentences), {s.column: s.holds for s in r.silent if not s.part}
    for column in dict.fromkeys(k.column for k in r.kinds):
        kinds = [k for k in r.kinds if k.column == column]
        size = {k.label: f"{k.label} ({', '.join([_rows(k.rows), *k.share])})" for k in kinds}
        if column in silent:
            lines.append(f"  {column}: no proven sentence speaks of it. It holds {silent[column]}")
            continue
        odd = {k.label: told_as(k, n) for k in kinds if told_as(k, n) and (k.large or k.sentence) and (column == r.by or not k.sentence or not k.same)}
        lines += [f"  {column}: {size[label]}: {said}" for label, said in odd.items() if said != "not told"]
        fine = [size[k.label] for k in kinds if k.label not in odd and k.sentence]
        lines += [f"  {column}: told by its own name: {_and(fine)}"] if fine and column == r.by else []
        untold = [size[k.label] if k.name else f"{k.label} ({_rows(k.rows)})" for k in kinds if not k.sentence and k.label != "(empty)"] + [s.holds for s in r.silent if s.part and s.column == column]
        lines += [f"  {column}: not {'named' if all(k.sentence or k.name or k.label == '(empty)' for k in kinds) else 'told'}: {_and(untold)}"] if untold else []
    for s in r.silent:
        if s.column not in {k.column for k in r.kinds}:
            lines.append(f"  {s.column}: not told: {s.holds}" if s.part else f"  {s.column}: no proven sentence speaks of it. It holds {s.holds}")
    return ["", "THE TABLE IN ITS OWN WORDS: what it holds, and what the report calls it", *lines] if lines else []
