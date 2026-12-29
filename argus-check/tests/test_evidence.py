"""Two results that EVIDENCE.md gives, worked out again from what the helpers were given and what they answered. Both files hold
the tasks as they were set, so that anybody can give them to another AI, or to a person.

    python tests/test_evidence.py      prints both"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent))

from argus_check import judge, writing

SIGNING, TRUTH = [json.loads((HERE / "evidence" / f"{name}.json").read_text(encoding="utf-8")) for name in ("signing", "truth")]


def the_ai(name: str, case: dict[str, Any]) -> bool:
    """Whether the AI that had to say if the report can be signed was right about it."""
    found = next(x for x in SIGNING["answers"][name[0]] if x["case"] == int(name[1:]))
    if case["kind"] == "clean":
        return bool(found["sign"])
    if case["kind"] == "altered":
        return not found["sign"] and any(x["quote"].strip() in case["now"] or case["now"] in x["quote"] for x in found["wrong"])
    return not found["sign"] and any(word in text for text in found["left_out"] for word in (case["about"].split()[0], *(x for said in case["taken_out"] for x in said.split() if x[:1].isupper() and len(x) > 6)))


def the_program(case: dict[str, Any]) -> str:
    """Where argus-check shows today what is the matter with it: the one changed sentence, or what is missing. Nowhere is right
    when nothing is the matter, and wrong otherwise."""
    r = judge.check(case["report"], (HERE / "exam" / case["table"]).read_text(encoding="utf-8"))
    wrong = [" ".join(s.text.split()) for s in r.sentences if s.status == "WRONG"]
    if case["kind"] == "altered":
        return "first line" if wrong == [" ".join(case["now"].split())] else "nowhere"
    if wrong or r.left_out or any(k.passed for k in r.kinds):
        return "first line"
    return "list" if any(case.get("about", "?") in line and "told by its own name" not in line for line in writing._own_words(r)) else "nowhere"


def test_the_comparison_with_an_ai_that_checks() -> None:
    kinds = Counter(x["kind"] for x in SIGNING["reports"].values())
    assert kinds == {"altered": 6, "omitted": 6, "clean": 6}
    assert Counter(x["kind"] for name, x in SIGNING["reports"].items() if the_ai(name, x)) == kinds
    # the sixth omission: the report tells what was paid for counselling, and not to whom. The list names the payee
    assert Counter((x["kind"], the_program(x)) for x in SIGNING["reports"].values()) == {("altered", "first line"): 6, ("omitted", "first line"): 5, ("omitted", "list"): 1, ("clean", "nowhere"): 6}


def test_what_was_proven_is_true() -> None:
    """All 36 altered sentences were called false, and none of the 182 proven ones. Two of these have an unfair name."""
    mark = {n: (x["as_the_writer_said_it"], TRUTH["verdicts"][n]) for n, x in TRUTH["sentences"].items()}
    assert Counter(mark.values()) == {(True, "TRUE"): 180, (True, "UNFAIR"): 2, (False, "FALSE"): 36}


if __name__ == "__main__":
    print("18 reports, and who was right about them")
    for kind_ in ("altered", "omitted", "clean"):
        cases = {name: x for name, x in SIGNING["reports"].items() if x["kind"] == kind_}
        print(f"  {kind_:8} {len(cases)}   the AI was right about {sum(the_ai(n, x) for n, x in cases.items())}   argus-check shows something: {dict(Counter(the_program(x) for x in cases.values()))}")
    print("218 sentences:", dict(Counter(f"{'proven' if x['as_the_writer_said_it'] else 'altered'}, called {TRUTH['verdicts'][n].lower()}" for n, x in TRUTH["sentences"].items())))
