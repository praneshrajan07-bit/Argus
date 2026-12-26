"""Two collections that pull in opposite directions. The second attack: sentences that must not get through. The exam: six
reports that AI writers made about tables they had never seen, which must stay provable. A rule that is too loose fails the
first, one that is too strict the second."""
from __future__ import annotations

from pathlib import Path

import pytest

from argus_check import judge
from tests.second_attack import CASES, Case

EXAM = Path(__file__).resolve().parent / "exam"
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


@pytest.mark.parametrize("name", PROVEN)
def test_what_ai_writers_made_stays_proven(name: str) -> None:
    r = judge.check((EXAM / f"{name}.md").read_text(encoding="utf-8"), (EXAM / f"{name}.csv").read_text(encoding="utf-8"))
    assert r.counts["PROVEN"] == PROVEN[name] and r.counts["WRONG"] == 0 and not r.left_out
    figures = [s.text for s in r.sentences if s.status == "PERSON" and any(c.isdigit() for c in s.text)]
    assert len(figures) <= 1, figures  # a title with a date in it
