"""Two collections that pull in opposite directions. The second attack: sentences that must not get through. The exam: six
reports that AI writers made about tables they had never seen, which must stay provable. A rule that is too loose fails the
first, one that is too strict the second.

And the other way round: every group that these reports tell is taken out of them, one at a time, and the gap has to show."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from argus_check import judge, writing
from tests import fifth_attack, fourth_attack, third_attack
from tests.second_attack import CASES, Case

EXAM, EXAMPLES = Path(__file__).resolve().parent / "exam", Path(__file__).resolve().parents[1] / "examples"
# In 2_clinic the writer called the visits "bookings", and in 6_orders some orders "changed minds". The judge asks for better
# names since then, and for "placed" in two sentences of 6_orders. Nothing else in the six reports was changed.
PROVEN = {"1_club": 36, "2_clinic": 24, "3_support": 22, "4_energy": 29, "5_payments": 36, "6_orders": 35}


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c[0]} {c[1]}")
def test_nothing_false_is_proven_and_nothing_true_is_called_wrong(case: Case) -> None:
    _, _, table, words, said = case
    try:
        found = judge.check("\n\n".join(sentence for sentence, _ in said), table, words).sentences
    except judge.CannotRead:
        return
    assert len(found) == len(said)
    assert not [(s.text, s.status) for s, (_, true) in zip(found, said, strict=True) if s.status == ("WRONG" if true else "PROVEN")]


@pytest.mark.parametrize("case", [*third_attack.CASES, *fourth_attack.CASES, *fifth_attack.CASES], ids=lambda c: c[0])
def test_a_reader_is_told_what_a_mark_rests_on(case: tuple[str, str, str, tuple[str, ...], str]) -> None:
    _, table, words, said, shown = case
    for sentence in said:
        try:
            r = judge.check(sentence, table, words)
        except judge.CannotRead:
            continue
        marked = any(s.status in ("PROVEN", "WRONG") for s in r.sentences)
        assert not marked or (shown and shown in writing.in_words(r)), sentence


@pytest.mark.parametrize("case", [*third_attack.TRUE, *fourth_attack.TRUE], ids=lambda c: c[0])
def test_what_is_true_in_one_fair_way_is_not_called_wrong(case: tuple[str, str, str, tuple[str, ...]]) -> None:
    _, table, words, said = case
    assert not [s.text for sentence in said for s in judge.check(sentence, table, words).sentences if s.status == "WRONG"]


@pytest.mark.parametrize("case", fourth_attack.FALSE, ids=lambda c: c[0])
def test_what_is_false_by_its_own_words_is_not_proven(case: tuple[str, str, str, tuple[str, ...]]) -> None:
    _, table, words, said = case
    assert not [s.text for sentence in said for s in judge.check(sentence, table, words).sentences if s.status == "PROVEN"]


@pytest.mark.parametrize("case", fifth_attack.REPORTS, ids=lambda c: c[0])
def test_something_large_is_missing(case: tuple[str, str, str, str, str, str]) -> None:
    _, report, table, words, first, below = case
    r = judge.check(report, table, words)
    assert (first in writing.summary(r)) if first else (below in "\n".join(writing._own_words(r)))


@pytest.mark.parametrize("name", PROVEN)
def test_what_ai_writers_made_stays_proven(name: str) -> None:
    r = judge.check((EXAM / f"{name}.md").read_text(encoding="utf-8"), (EXAM / f"{name}.csv").read_text(encoding="utf-8"))
    assert r.counts["PROVEN"] == PROVEN[name] and r.counts["WRONG"] == 0 and not r.left_out
    figures = [s.text for s in r.sentences if s.status == "PERSON" and any(c.isdigit() for c in s.text)]
    assert len(figures) <= 1, figures  # a title with a date in it


def gaps(report: str, table: str) -> list[tuple[str, str, str]]:
    """Every group of rows that the report tells, taken out of it with all its sentences: its column, its name in the table,
    and where the reader sees that it is missing."""
    read, whole, found = judge.read_table(table), judge.check(report, table), []
    for i, column in enumerate(read.columns):
        groups: dict[str, set[int]] = {}
        for row, group in judge._kinds_of(read, i).items():
            groups.setdefault(group, set()).add(row)
        for name, rows in groups.items() if len(groups) > 1 else ():
            tells = [s for s in whole.sentences if any(t.rows and i in t.by and {r.number for r in t.rows} <= rows for t in s.told)]
            if name == "(empty)" or not tells:
                continue
            words, less = judge.words_of(name), report
            for s in reversed([s for s in whole.sentences if s in tells or (s.status != "HEADING" and judge._places(words, judge.words_of(s.text)))]):
                less = less[: s.start] + less[s.end :].lstrip(" ")
            r = judge.check(less, table)
            before = writing._own_words(whole)  # a line that stood there before is no sign
            here = [line for line in writing._own_words(r) if line.startswith(f"  {column}: ") and "told by its own name" not in line and line not in before]
            first = rows <= {n for g in r.left_out for n in g.rows} or any(k.passed and (k.column, k.label) == (column, name) for k in r.kinds)
            found.append((column, name, "in the first line" if first else "by its name" if any(f"{name} (" in line for line in here) else "by its column" if here else ""))
    return found


@pytest.mark.parametrize("name", [*PROVEN, "marlow", "runs"])
def test_no_group_can_be_taken_out_unnoticed(name: str) -> None:
    home = EXAM if name in PROVEN else EXAMPLES
    found = gaps(judge.clean((home / f"{name}.md").read_text(encoding="utf-8")), (home / f"{name}.csv").read_text(encoding="utf-8"))
    assert found and all(where for _, _, where in found), found


if __name__ == "__main__":
    print(Counter(where for name in [*PROVEN, "marlow", "runs"] for home in [EXAM if name in PROVEN else EXAMPLES]
                  for _, _, where in gaps(judge.clean((home / f"{name}.md").read_text(encoding="utf-8")), (home / f"{name}.csv").read_text(encoding="utf-8"))))
