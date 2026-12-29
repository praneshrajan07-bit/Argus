"""Breaks the judges on purpose, one fault at a time. The tests have to notice every one: a check that cannot fail proves nothing.

    python tests/planted.py [part of the name of a fault]
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import types
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
PYTHON, JAVASCRIPT = HERE.parent / "argus_check" / "judge.py", HERE.parent / "argus_check" / "web" / "judge.js"

# (what is broken, the line as it is, the line as it is broken)
IN_PYTHON = [
    ("words left over are ignored", "if stop == len(tokens) > at:", "if stop > at:"),
    ("two readings: the first one wins", "if len(set(proven)) > 1:", "if False:"),
    ("a count need not be right", 'f"{len(rows):,}", said.fits(n))', 'f"{len(rows):,}", True)'),
    ("sums are taken without the sign", "return [sign * r.values[column].value for r in rows]", "return [abs(r.values[column].value) for r in rows]"),
    ("averages are cut, not rounded", "whole += rest >= Fraction(1, 2)", "whole += 0"),
    ("about allows ten percent", 'self.op == "about" and 100 * off <= abs(actual)', 'self.op == "about" and 10 * off <= abs(actual)'),
    ("99.6 percent is all", "fair = (value not in (0, 100) or not share) and", "fair = True and"),
    ("4.5 may be called 5", "near, whole = 20 * off <= abs(actual),", "near, whole = True,"),
    ("the last day of a period is left out", "(period[1] is None or day <= period[1])\n", "(period[1] is None or day < period[1])\n"),
    ("time that the table does not cover counts as covered", "if covers is None or ((a is None", "if True or ((a is None"),
    ("Station means Station Plaza and Station Road", "if not part or (not own and len(part) < len(hits)):", "if True:"),
    ("Mexico is found in New Mexico", "begins = link is None or not left or", "begins = True or"),
    ("Mexico is found in Mexico City Bank", "return begins and (not figures or rest[0] in _LINKS", "return begins and (True or rest[0] in _LINKS"),
    ("bank fees are 27 percent of the money out", '@form("{p:pct} of the {n:count} {s:set} {m:did}"', '@form("{p:pct} of the [{n:count}] {s:set} {m:did}"'),
    ("a condition behind the second word holds for that alone", "    if sorted(s.shape) != sorted(t.shape):", "    if False:"),
    ("a share of all, or of those in the same time", '    if not set(t.shape) <= set(s.shape) or ("time" in s.shape) != ("time" in t.shape):', "    if False:"),
    ("one deposit may be two", 'fits = s.single is None or not rows or (len(rows) == 1) == s.single', "fits = True"),
    ("at Station Plaza, at Mill Pond", "            if shape in s.shape[before:]:", "            if False:"),
    ("each or together", 'and not (every or m.each or s.single):', "and False:"),
    ("minus 45,000 is not over 10,000", "        if problem := self.below_zero(s.word):\n            raise CannotShow(problem)", "        if False:\n            raise CannotShow(\"\")"),
    ("minus 45,000 is under 10,000", "                if problem:\n                    self.reached(k, problem)", "                if False:\n                    pass"),
    ("no tickets in April because none was opened", "if (plain or order) and (len(dates) == 1 or named == [i]):", "if len(dates) == 1 or named == [i]:"),
    ("orders in March by either date", "if (plain or order) and (len(dates) == 1 or named == [i]):", "if plain or order:"),
    ("the year comes from the other date", "i = self.w.words.when if column is None else column\n", "i = self.w.words.when\n"),
    ("the balance before the period is forgotten", "        if breaks(value):", "        if False:"),
    ("balances are added up", 'if nouns & (_STATES | _RATES) or', "if False or"),
    ("the newest row stands on top, and nobody asks", "len(dated) > 1) else dated if up else dated[::-1]", "len(dated) > 1) else dated"),
    ("minutes are dollars", 'if column in self.words.money else "")', 'if True else "")'),
    ("the longest call is the dearest", 'if pick in ("longest", "shortest") and s.word.amount is not None and not', "if False and s.word.amount is not None and not"),
    ("a refund over $100 is an order over $100", "nowhere, word = frozenset[int](), s.then or s.word", "nowhere, word = frozenset[int](), s.word"),
    ("no payment, when it was 0", "            if nothing is not None:", "            if False:"),
    ("the day after the table ends counts as covered", "covers[0] <= a <= covers[1])", "covers[0] <= a <= covers[1] + timedelta(days=1))"),
    ("a definition that finds nothing proves that there is nothing", 'return "" if self.held[word.name] else f\'No row is a', 'return "" if True else f\'No row is a'),
    ("two names for the same rows are a fact", "by_name = self.held[a.name] <= self.held[b.name] and", "by_name = False and"),
    ("a name of the table may mean fewer rows", "        if cell is not None:\n            raise CannotRead(", "        if False:\n            raise CannotRead("),
    ("what happened to a ticket is a ticket", "        if i not in money and twice is not None:", "        if False:"),
    ("votes are precincts", '        if table.kinds[i] == "number" and i not in money and (thing[-1] != noun', "        if False and (thing[-1] != noun"),
    ("closed, by the day on which it was opened", "        if speak or state or verb in _ACTS:", "        if False:"),
    ("the report may print ticks", "    if mark := _ANSWERS.search(report):", "    if mark := None:"),
    ("over $5,000 accounts for $152,450", 'return all(x is None or x.op in ("=", "about") for x in said)', "return True"),
    ("any word can be declared empty", "or not {_plain(q) for q in _QUOTED.findall(rest)} <= _NOTHING:", ":"),
    ("zero of them may come to $500", "    if n.op == \"=\" and not n.num.value and x is None:\n        return _none(w, rows, s, n)", "    if n.op == \"=\" and not n.num.value:\n        return _none(w, rows, s, n)"),
    ("sentences about nothing are proven", 'some = () if rows else (Check("rows it speaks of", "some", "none", False),)', "some: tuple[Check, ...] = ()"),
    ("time behind every is read either way", 'if wanted and len(m.shape) - len(s.shape) > 1', "if False and len(m.shape) - len(s.shape) > 1"),
    ("the largest has a place although two are alike", "or (m is not None and inside and len(chosen) > 1)", ""),
    ("a list may leave rows out", "False) if missing is not None else None", "False) if False else None"),
    ("parts need not hold everything", "sorted(inside) == [r.number for r in rows])", "True)"),
    ("rose and fell are the same", 'second > first if pick == "rose" else second < first)', "True)"),
    ("a tie has a leader", "own > rival if top else own < rival)", "own >= rival if top else own <= rival)"),
    ("the same day counts as after", "for n in range(1, min(int(k.num.value), 3650) + 1)", "for n in range(0, min(int(k.num.value), 3650) + 1)"),
    ("the first row of the day gives the balance at its end", "return _reading(upto[-1:], w.compare(f\"{w.table.columns[c]} at the end of {say_day(d)}\", x, upto[-1].values[c].value, c))",
     "return _reading(upto[-1:], w.compare(f\"{w.table.columns[c]} at the end of {say_day(d)}\", x, upto[0].values[c].value, c))"),
    ("list parts may have different conditions", "if len({(part[-1].shape, part[1] is None) for part in (first, *rest)}) == 1:", "if True:"),
    ("hidden text passes", "        if hidden is not None:", "        if False:"),
    ("what a row does not say counts as no", "        known = known if found else None", "        if not found:\n            return False"),
    ("a line with one comma too many vanishes", "        elif not fits:\n            faults.append(", "        elif not fits:\n            notes.append("),
    ("a total counts as a record", "elif is_sum and n not in rows:", "elif False:"),
    ("a record can be left out by the words", "if any(read_date(c) or read_date(c, True) for c in line) if dated else fits and not is_sum:", "if False:"),
    ("A+ and A are one grade", 'return tuple("".join(w.split()) for w in _WORD.findall(', 'return tuple("".join(c for c in w if c.isalnum()) for w in _WORD.findall('),
    ("dollars and yen are added", "        if len(units) > 1:", "        if False:"),
    ("a total is a record, whatever its numbers say", "        elif sums.get(n):", "        elif False:"),
    ("Total Wine is a sum in a table of shops", "if proven or not many else {}", "if True else {}"),
    ("a remark under the table is a record", "n in sums or n in notes_below", "n in sums"),
    ("two lines of laptops are two laptops", "        if any(q in (words_of(word.name), words_of(word.one)) for _, q in word.seeks):", "        if False:"),
    ("a price is what the row comes to", 'if word.amount is not None and (table.nouns[word.amount] & {"price", "rate"} or _apiece(table.nouns[word.amount])):', "if False:"),
    ("check deposits are cash deposits", "    if mixed is not None and any(", "    if False and any("),
    ("no cough or fever is a fever", "            if begin is not None:", "            if False:"),
    ("from means to", "        if any((_plain(m[1]),) == words_of(c) for k, c in enumerate(table.columns) if k != index):", "        if False:"),
    ("a store without a region is not in the North", "return self.test(row) if row.cells[self.column] else None", "return self.test(row)"),
    ("several answers in one cell are one answer", "                        if example := self.w.table.lists[index]:", '                        if example := "":'),
    ("SQL people are those who know nothing else", "            if torn is not None:", "            if False:"),
    ("the highest of a column with a gap", "    if gap is not None:\n        raise CannotShow(f'Row {gap.number} has no {w.table.columns[c]}, and nobody", "    if False:\n        raise CannotShow(f'Row {gap.number} has no {w.table.columns[c]}, and nobody"),
    ("the largest house is the dearest", "        if not any(r.values[i].value == edge for r in chosen):", "        if False:"),
    ("the last order is the revenue at the end of March", "    if not w.runs_on(c) and not (", "    if False and not ("),
    ("a refund after any purchase is one after its own", "w.table.looks[i][0] == 0 and kept != (not late):", "w.table.looks[i][0] == 0 and False:"),
    ("cents are dollars", '{name}".\' if scaled else ""', '{name}".\' if False else ""'),
    ("nothing was over 10,000, but 45,000 went out", '(self.w.two_ways(column) if by_name and said.op != "=" else "")', '""'),
    ("the same two refunds are counted twice", "        raise CannotShow(_IN_BOTH)", "        pass"),
    ("not shipped is shipped", "(lambda r: None if r.values[when or 0] is None else True),)", "(lambda r: True),)"),
    ("Kansas City 64101 is Kansas", "and rest[0] in _REFS)", "and len(rest[0]) <= 4)"),
    ("what is closed today was closed in March", "        if now is not None and not s.verb and not order", "        if False and not s.verb and not order"),
    ("twelve rows are twelve patients, and nobody is asked", '                if own:\n                    rests(n, "one", "", word)', '                if False:\n                    rests(n, "one", "", word)'),
    ("returns have the day of the order, and nobody is asked", '                    rests(n, "day", told, *([word] if own else []))', "                    pass"),
    ("overdue invoices were paid, and nobody is asked", '                    rests(n, "did", verb, word)', "                    pass"),
    ("an empty result was negative, and nobody is asked", '                    rests(n, "blank", i, word)', "                    pass"),
    ("the table's own answer is not shown", "        if 1 < len(kinds) <= 6 and len(kinds) < len(t.rows):", "        if False:"),
    ("a party of four is one guest", '                return f"{t.columns[i]} says {r.cells[i]} in row {r.number}."', '                return ""'),
    ("a loan ends on the day it began", '[f"There is also {_and(others)}."] if others else []), *([', "[]) , *(["),
    ("0 kg is a weight", '("real", real), ', ""),
    ("a site without accidents is not there, and nobody is asked", '("least", trace.least), ', ""),
    ("version 1.10 is version 1.1, and nobody is asked", '("same", twins), ', ""),
    ("1.30 is an hour and 18 minutes, and nobody is asked", '("clock", clock), ', ""),
    ("the United Kingdom is one of its countries", "            found[n] = False\n    return found", "            pass\n    return found"),
    ("an expected delivery was delivered", 'or w == "actual" or singular(w) in own for w in names)', "or True for w in names)"),
    ("not paid is paid", "all(t.texts[i].get(r.cells[i], ())[:1] == (verb,) for r in t.rows if r.number in rows)", "all(verb in t.texts[i].get(r.cells[i], ()) for r in t.rows if r.number in rows)"),
    ("a test without a result was not positive", "return known[cell] == yes if cell or yes else None", "return known[cell] == yes"),
    ("a fiscal quarter is one of the calendar", "                if own and own != inside:", "                if False:"),
    ("two firms with one name are one", "                if len(firms) > 1:", "                if False:"),
    ("refunds are sales", "{i: called for i, called in single.items() if called}", "dict[int, set[str]]()"),
    ("a column that is never spoken of goes unnamed", "(holds := _holds(w, i) if i not in mentioned else _untold(", '(holds := "" if i not in mentioned else _untold('),
    ("the largest order of March is called wrong", "(among := _picked(w, m, pick)) and x.fits(w.amounts(m, among)[0]):", "(among := _picked(w, m, pick)) and False:"),
    ("one of three calls on the first day was not the first", "    if 0 < inside < len(chosen):", "    if False:"),
    ("thousands of dollars are dollars", 'any(n[:3] in _CODES and n[3:] in ("k", "m", "mn", "mio", "bn", "tn") for n in nouns)', "False"),
    ("two deaths among 44 are not worth a word", "    held = [kinds for kinds in held if len(kinds) < len(groups)]", "    held = [kinds for kinds in held if kinds]"),
    ("an empty cell means that there is none, and nobody is asked", '("none", trace.none), ', ""),
    ("Unknown means no, and nobody is asked", '                    rests(n, "rest", i, word)\n', "                    pass\n"),
    ("A. Ruiz is not Ana Ruiz, and nobody is asked", '("picked", trace.picked - trace.texts), ', ""),
    ("a fridge is as cold between two readings, and nobody is asked", '("between", trace.between)):', '("between", set[int]())):'),
    ("a small class counts as much as a large one, and nobody is asked", '                rests(n, "each")\n', "                pass\n"),
    ("priority 1 is low, and nobody is asked", '("rank", rank), ', ""),
    ("quarters are those of the calendar, and nobody is asked", '                rests(n, "quarter")', "                pass"),
    ("invoice 1044 is missing, and nobody is told", "            if gone and 3 * len(gone) <= len(numbers):", "            if False:"),
    ("the balance jumps, and nobody is told", '            if odd is not None:\n                return f"In row', '            if False:\n                return f"In row'),
    ("five days are missing, and nobody is told", "    if len(gaps) < 7 or gaps[-1][0] < 4 or", "    if True or gaps[-1][0] < 4 or"),
    ("a bill entered twice is two bills", "        if first.setdefault(rest, r.number) != r.number:", "        if False:"),
    ("two nurses in one cell are a third", ', r"\\s*[&+/]\\s*|\\s+and\\s+") if re.search(s, text)), None)', ") if re.search(s, text)), None)"),
    ("Europe is a country", "    for at, (n, line) in enumerate(lines[:2_000] if not counted else []):", "    for at, (n, line) in enumerate(lines[:0]):"),
    ("the refund of another customer will do", "            raise CannotShow(f'After any {t.word.one}", "            str(f'After any {t.word.one}"),
    ("12.500 is always twelve and a half", "None) if comma is not None or odd else None", "None) if comma is not None else None"),
    ("a sheet without names loses its first record", "    if record is not None:", "    if False:"),
    ("any currency will do", "if not sign or sign == unit or (", "if True or ("),
    ("a name may hold any word", "taken = [w for w in text.split() if w in RESERVED]", "taken = list[str]()"),
    ("any verb will do", "if not verbs <= _VERBS:", "if False:"),
    ("one sentence about everything accounts for all rows", "<= min(3, many[i] - 1) if kinds[i]", "<= 1000 if kinds[i]"),
    ("a month that is covered in part has the most", 'unsure = [a for a in others if not whole[a]] if pick == "most"', 'unsure = [] if pick == "most"'),
    ("CASH is found in CASHIERS", "return [i for i in range(len(words) - len(run) + 1) if words[i : i + len(run)] == run]",
     "return [i for i in range(len(words) - len(run) + 1) if all(w.startswith(r) for w, r in zip(words[i:], run))]"),
    ("the table's own words follow the report", '        if not large and label in (spoken - elsewhere) | {"(empty)"}:', '        if label in (spoken - elsewhere) | {"(empty)"}:'),
    ("customer receipts are cash deposits", 'best[1].name if best else "", best is not None and stems <=', 'best[1].name if best else "", best is not None or stems <='),
    ("who got the money is not named, and nobody is told", "if much[name] >= (Fraction(1, 10) if parts[name] else Fraction(1, 4))]", "if False]"),
    ("customer 1044 is no name", 'if t.kinds[column] == "number" and column in t.tells_apart and not', "if False and not"),
    ("whoever has most of the money stands below, and not in the first line", "else [k for k in large if k.passed and k.share]", "else []"),
    ("the names of wires that are not told are missed too", "and not untold >= set(rows) and not any(", "and not any("),
    ("50 points are a pass, and nobody is asked", '                    rests(n, "limit", word.name, word)', "                    pass"),
    ("the day comes first, and nobody is asked", "                if t.settled[i]:", "                if False:"),
    ("a parcel that went back was delivered, and nobody is asked", "            if things:\n                spelled", "            if unsure:\n                spelled"),
    ("patients who came back are new", "or added.get(x.name) else x.one.split()[-1]", "else x.one.split()[-1]"),
    ("what somebody wrote by hand about a row is not shown", ", _remarks(t, free))", ")"),
    ("a day turned round is not asked about", "    if len(of_day) > 1 and not w.follows(c):", "    if False:"),
    ("a deposit is explained by a balance that stood still", "and (any(moved(r, i) for i in parts) or not any(moved(r, i) for i in flows)) for r in rows)", "for r in rows)"),
    ("a balance follows when most of its steps do", "        return any(all(steps[r.number] == sum(", "        return self.runs_on(column) or any(all(steps[r.number] == sum("),
    ("a balance may go the wrong way by the right size", "lambda r, step, i, k: step == moved(r, i) - moved(r, k)", "lambda r, step, i, k: abs(step) == abs(moved(r, i) - moved(r, k))"),
    ("the average invoice is the average of the invoice numbers", "if index in self.w.table.tells_apart and any(", "if False and any("),
    ("what was told under another name is not told", "        for i in (i for i, n_ in enumerate(many) if n_ > 1 and", "        for i in (i for i, n_ in enumerate(many) if False and"),
    ("four amounts that differ are the numbers of four donations", 'numbered = _marks(t, i) if t.kinds[i] == "number" else any(', 'numbered = all(re.search(r"[0-9]", r.cells[i]) for r in t.rows) if t.kinds[i] == "number" else any('),
]
IN_JAVASCRIPT = [
    ("words left over are ignored", "if (stop !== tokens.length || stop <= at) continue;", "if (stop <= at) continue;"),
    ("the last day of a period is left out", "(last === null || day <= last)", "(last === null || day < last)"),
    ("averages are cut, not rounded", "(2n * a.n * scale + a.d) / (2n * a.d)", "(2n * a.n * scale) / (2n * a.d)"),
    ("time that the table does not cover counts as covered", "if (!c || ((a === null", "if (true || ((a === null"),
    ("a tie has a leader", "ok = top ? own.cmp(rival) > 0 : own.cmp(rival) < 0", "ok = top ? own.cmp(rival) >= 0 : own.cmp(rival) <= 0"),
    ("Station means Station Plaza and Station Road", "if (!part.length || (!own.length && part.length < hits.length)) yield [run, j];", "if (true) yield [run, j];"),
    ("no tickets in April because none was opened", "if ((plainly || order) && (dates.length === 1", "if ((true || order) && (dates.length === 1"),
    ("minus 45,000 is not over 10,000", "    const problem = this.belowZero(s.word);\n    if (problem)", "    const problem = this.belowZero(s.word);\n    if (false)"),
    ("over $5,000 accounts for $152,450", 'said.every((x) => !x || x.op === "=" || x.op === "about")', "true"),
    ("customer receipts are cash deposits", "return [...mine].every((x) => its.has(x)); };", "return true; };"),
    ("one sentence about everything accounts for all rows", "<= Math.min(3, many[i] - 1)", "<= 1000"),
    ("the highest of a column with a gap", "    if (gap) throw new CannotShow(`Row ${gap.number} has no ${this.table.columns[column]}, and nobody", "    if (false) throw new CannotShow(`Row ${gap.number} has no ${this.table.columns[column]}, and nobody"),
    ("the largest house is the dearest", "if (!chosen.some((r) => r.values[i].value.cmp(edge) === 0)) throw", "if (false) throw"),
    ("dollars and yen are added", "    if (units.length > 1) throw", "    if (false) throw"),
    ("what is closed today was closed in March", "    if (now !== undefined && !s.verb && !order", "    if (false && !s.verb && !order"),
    ("twelve rows are twelve patients, and nobody is asked", '        if (own) rests(n, "one", "", word);', '        if (false) rests(n, "one", "", word);'),
    ("the table's own answer is not shown", "    if (kinds.size > 1 && kinds.size <= 6 && kinds.size < t.rows.length) said.push(", "    if (false) said.push("),
    ("a test without a result was not positive", "return cell || yes ? known.get(cell) === yes : null;", "return known.get(cell) === yes;"),
    ("the smaller names are not counted", "    if (rest && told_) silent.push(", "    if (false) silent.push("),
    ("the words in OrderID are one word", "const used = stems(w.table.nouns.flatMap((x) => [...x]))", "const used = stems(w.table.columns.flatMap(wordsOf))"),
]


def notice_in_python(fault: tuple[str, str, str]) -> tuple[str, str]:
    """What noticed the fault, or nothing."""
    from argus_check import writing
    from tests import fifth_attack, fourth_attack, oracle, test_corpora, test_dishonest, test_judge, test_review, third_attack
    from tests.attacks import ATTACKS
    from tests.second_attack import CASES
    name, right, wrong = fault
    source = PYTHON.read_text(encoding="utf-8")
    if source.count(right) != 1:
        return name, "" if source.count(right) else "NOT FOUND"
    broken = types.ModuleType("argus_check.judge")
    sys.modules["argus_check.judge"] = broken
    exec(compile(source.replace(right, wrong), "judge.py", "exec"), broken.__dict__)
    oracle.judge = test_judge.judge = broken  # type: ignore[attr-defined]
    def says(report: str, table: str, words: str) -> str:
        try:
            return " ".join(s.status for s in broken.check(report, table, words).sentences)
        except broken.CannotRead:
            return "REFUSED"
        except Exception as problem:
            return type(problem).__name__

    if any("PROVEN" in says(text, test_judge.TABLE, test_judge.WORDS) for text in test_judge.FALSE_OR_UNPROVABLE):
        return name, "sentences written to deceive"
    for what, report, table, words, wanted in ATTACKS:
        if says(report, table, words) != wanted:
            return name, f"an old attack: {what}"
    for number, title, table, words, said in CASES:
        found = says("\n\n".join(x for x, _ in said), table, words).split()
        if any(status == ("WRONG" if true else "PROVEN") for status, (_, true) in zip(found, said)):  # noqa: B905
            return name, f"the second attack: {number} {title}"
    for title, table, words, said, wanted in [*third_attack.CASES, *fourth_attack.CASES, *fifth_attack.CASES, *((a, b, c, d, None) for a, b, c, d in (*third_attack.TRUE, *fourth_attack.TRUE))]:
        for sentence in said:
            try:
                r = broken.check(sentence, table, words)
            except broken.CannotRead:
                continue
            marks = {s.status for s in r.sentences}
            if "WRONG" in marks if wanted is None else marks & {"PROVEN", "WRONG"} and not (wanted and wanted in writing.in_words(r)):
                return name, f"an attack on the points: {title}"
    for line in test_judge.REFUSED:
        try:
            broken.check("There were 20 cash deposits.", test_judge.TABLE, line)
            return name, "definitions written to deceive"
        except broken.CannotRead:
            pass
    for test in (test_judge.test_two_readings_that_disagree_go_to_a_person, test_judge.test_time_behind_every_can_mean_two_things, test_judge.test_a_name_with_two_owners_is_not_read, test_judge.test_one_sentence_about_everything_accounts_for_nothing, test_judge.test_whole_words, test_judge.test_negative_numbers_are_turned_around,
                 test_judge.test_what_a_mark_rests_on_is_said, test_judge.test_two_deaths_among_many_are_named, test_judge.test_a_shop_may_be_called_total, test_judge.test_a_group_that_hides_in_a_wider_one_is_named):
        try:
            test()
        except Exception:
            return name, test.__name__
    test_dishonest.judge = broken  # type: ignore[attr-defined]
    for report, wanted in test_dishonest.SHOWN.items():
        try:
            if test_dishonest.signs(report) != wanted:
                return name, f"a dishonest report: {report}"
        except Exception as problem:
            return name, f"a dishonest report: {report} ({type(problem).__name__})"
    test_corpora.judge = broken  # type: ignore[attr-defined]
    for case in fifth_attack.REPORTS:
        try:
            test_corpora.test_something_large_is_missing(case)
        except Exception:
            return name, f"a report without its largest part: {case[0]}"
    test_review.judge = broken  # type: ignore[attr-defined]
    for each in test_review.CASES:
        try:
            test_review.test_the_order_of_the_rows_is_known_or_asked(each)
        except Exception:
            return name, f"the review: {each[0]}"
    for test in (test_review.test_a_balance_that_goes_the_wrong_way_is_pointed_at, test_review.test_rows_are_told_by_whatever_name_the_report_has_for_them, test_review.test_what_somebody_wrote_by_hand_stands_beside_the_count, test_review.test_who_got_most_of_the_money_is_named_or_missed, test_review.test_that_wires_went_out_does_not_say_to_whom,
                 test_review.test_faults_that_a_reviewer_planted_and_no_test_noticed, test_review.test_four_more_faults_at_random_places):
        try:
            test()
        except Exception:
            return name, test.__name__
    for report in ("2_clinic", "5_payments", "runs"):
        try:
            test_corpora.test_no_group_can_be_taken_out_unnoticed(report)
        except Exception:
            return name, f"a group taken out of {report}"
    for seed in range(3):
        try:
            if oracle.run(seed, 4_000)[1]:
                return name, "random sentences"
        except Exception as problem:
            return name, f"random sentences ({type(problem).__name__})"
    return name, ""


def notice_in_javascript(fault: tuple[str, str, str]) -> tuple[str, str]:
    from tests import test_twins
    name, right, wrong = fault
    source = JAVASCRIPT.read_text(encoding="utf-8")
    if source.count(right) != 1:
        return name, "" if source.count(right) else "NOT FOUND"
    with tempfile.TemporaryDirectory() as folder:
        for part in ("argus_check/web", "tests"):
            (Path(folder) / part).mkdir(parents=True)
        (Path(folder) / "argus_check" / "web" / "judge.js").write_text(source.replace(right, wrong), encoding="utf-8")
        shutil.copy(HERE / "twin.mjs", Path(folder) / "tests" / "twin.mjs")
        test_twins.HERE = Path(folder) / "tests"
        given = test_twins.fixed()
        if any(test_twins.in_python(case) != there for case, there in zip(given, test_twins.in_javascript(given), strict=True)):
            return name, "the other judge"
        return name, "the other judge" if any(test_twins.differences(seed, 5_000)[2] for seed in range(2)) else ""


def main() -> int:
    only = " ".join(sys.argv[1:])
    with ProcessPoolExecutor(max_workers=min(10, max(2, (os.cpu_count() or 4) - 2)), max_tasks_per_child=1) as pool:
        found = [("Python", *x) for x in pool.map(notice_in_python, [f for f in IN_PYTHON if only in f[0]])] + [("JavaScript", *x) for x in pool.map(notice_in_javascript, [f for f in IN_JAVASCRIPT if only in f[0]])]
    for where, name, by in found:
        print(f"{'noticed' if by and by != 'NOT FOUND' else 'MISSED ':8} {where:11} {name}{f'  <- {by}' if by else ''}")
    missed = [f for f in found if not f[2] or f[2] == "NOT FOUND"]
    print(f"{len(found) - len(missed)} of {len(found)} planted faults were noticed.")
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
