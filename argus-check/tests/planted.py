"""Breaks the judges on purpose, one fault at a time. The tests have to notice every one: a check that cannot fail proves nothing.

    python tests/planted.py
"""
from __future__ import annotations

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
    ("a count need not be right", 'f"{len(rows):,}", said.fits(Fraction(len(rows))))', 'f"{len(rows):,}", True)'),
    ("sums are taken without the sign", "return [sign * r.values[column].value for r in rows]", "return [abs(r.values[column].value) for r in rows]"),
    ("averages are cut, not rounded", "whole += rest >= Fraction(1, 2)", "whole += 0"),
    ("about allows ten percent", "<= abs(actual) / 100", "<= abs(actual) / 10"),
    ("the last day of a period is left out", "(period[1] is None or day <= period[1])\n", "(period[1] is None or day < period[1])\n"),
    ("time that the table does not cover counts as covered", "if covers is None or ((a is None", "if True or ((a is None"),
    ("Station means Station Plaza and Station Road", "if len(nexts) == 1:", "if True:"),
    ("sentences about nothing are proven", 'some = () if rows else (Check("rows it speaks of", "some", "none", False),)', "some: tuple[Check, ...] = ()"),
    ("time behind every is read either way", 'if wanted and len(m.shape) - len(s.shape) > 1', "if False and len(m.shape) - len(s.shape) > 1"),
    ("the largest has a place although two are alike", "or (m is not None and len(chosen) > 1)", ""),
    ("a list may leave rows out", "len(l) == len(rows) and frozenset[int]().union(*fits) == {r.number for r in rows}", "True"),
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
    ("a value can be declared empty", """if not re.fullmatch(r'\\s*"[^"0-9]{1,12}\"""", """if not re.search(r'\\s*"[^"]{1,12}\""""),
    ("dollars and yen are added", "        if len(codes) > 1:\n            raise CannotShow(", "        if False:\n            raise CannotShow("),
    ("12.500 is always twelve and a half", 'if comma is None and semicolons else ""', 'if False else ""'),
    ("a sheet without names loses its first record", "    if record is not None:", "    if False:"),
    ("any currency will do", "if not sign or sign == unit or (", "if True or ("),
    ("a name may hold any word", "taken = [w for w in text.split() if w in RESERVED]", "taken = list[str]()"),
    ("any verb will do", "if not verbs <= _VERBS:", "if False:"),
    ("one sentence about everything accounts for all rows", "<= min(3, many[i] - 1) if kinds[i]", "<= 1000 if kinds[i]"),
    ("a month that is covered in part has the most", 'unsure = [a for a in others if not whole[a]] if pick == "most"', 'unsure = [] if pick == "most"'),
    ("CASH is found in CASHIERS", "return next((i for i in range(len(words) - len(run) + 1) if words[i : i + len(run)] == run), None)",
     "return next((i for i in range(len(words) - len(run) + 1) if all(w.startswith(r) for w, r in zip(words[i:], run))), None)"),
]
IN_JAVASCRIPT = [
    ("words left over are ignored", "if (stop !== tokens.length || stop <= at) continue;", "if (stop <= at) continue;"),
    ("the last day of a period is left out", "(last === null || day <= last)", "(last === null || day < last)"),
    ("averages are cut, not rounded", "(2n * a.n * scale + a.d) / (2n * a.d)", "(2n * a.n * scale) / (2n * a.d)"),
    ("time that the table does not cover counts as covered", "if (!c || ((a === null", "if (true || ((a === null"),
    ("a tie has a leader", "ok = top ? own.cmp(rival) > 0 : own.cmp(rival) < 0", "ok = top ? own.cmp(rival) >= 0 : own.cmp(rival) <= 0"),
    ("Station means Station Plaza and Station Road", ".length === 1) yield [run, j];", ".length >= 1) yield [run, j];"),
    ("one sentence about everything accounts for all rows", "<= Math.min(3, many[i] - 1)", "<= 1000"),
]


def notice_in_python(fault: tuple[str, str, str]) -> tuple[str, str]:
    """What noticed the fault, or nothing."""
    from tests import oracle, test_judge
    from tests.attacks import ATTACKS
    name, right, wrong = fault
    source = PYTHON.read_text(encoding="utf-8")
    if source.count(right) != 1:
        return name, "" if source.count(right) else "NOT FOUND"
    broken = types.ModuleType("argus_check.judge")
    sys.modules["argus_check.judge"] = broken
    exec(compile(source.replace(right, wrong), "judge.py", "exec"), broken.__dict__)
    oracle.judge = test_judge.judge = broken  # type: ignore[attr-defined]
    for seed in range(3):
        try:
            if oracle.run(seed, 4_000)[1]:
                return name, "random sentences"
        except Exception as problem:
            return name, f"random sentences ({type(problem).__name__})"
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
    for line in test_judge.REFUSED:
        try:
            broken.check("There were 20 cash deposits.", test_judge.TABLE, line)
            return name, "definitions written to deceive"
        except broken.CannotRead:
            pass
    for test in (test_judge.test_two_readings_that_disagree_go_to_a_person, test_judge.test_time_behind_every_can_mean_two_things, test_judge.test_a_name_with_two_owners_is_not_read, test_judge.test_one_sentence_about_everything_accounts_for_nothing, test_judge.test_whole_words, test_judge.test_negative_numbers_are_turned_around):
        try:
            test()
        except AssertionError:
            return name, test.__name__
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
    with ProcessPoolExecutor(max_workers=4, max_tasks_per_child=1) as pool:
        found = [("Python", *x) for x in pool.map(notice_in_python, IN_PYTHON)] + [("JavaScript", *x) for x in pool.map(notice_in_javascript, IN_JAVASCRIPT)]
    for where, name, by in found:
        print(f"{'noticed' if by and by != 'NOT FOUND' else 'MISSED ':8} {where:11} {name}{f'  <- {by}' if by else ''}")
    missed = [f for f in found if not f[2] or f[2] == "NOT FOUND"]
    print(f"{len(found) - len(missed)} of {len(found)} planted faults were noticed.")
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
