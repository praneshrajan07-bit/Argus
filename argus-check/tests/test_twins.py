"""The two judges, one in Python and one in JavaScript, must give the same answer to everything: the status, the reason,
every comparison, the rows, and what is left out. Two people rarely make the same mistake twice.

    python tests/test_twins.py 200000        so many sentences, with a few processes at once
"""
from __future__ import annotations

import json
import random
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent))

from argus_check import judge

from tests import oracle

NODE = shutil.which("node")


def in_python(case: dict[str, str]) -> dict[str, Any]:
    try:
        found = judge.check(case["report"], case["table"], case["words"]).to_dict()
    except judge.CannotRead as problem:
        return {"refused": str(problem)}
    for name in ("version", "report_sha256", "table_sha256"):
        del found[name]
    return found


def in_javascript(cases: list[dict[str, str]]) -> list[dict[str, Any]]:
    assert NODE is not None
    lines = "".join(json.dumps(c) + "\n" for c in cases)
    done = subprocess.run([NODE, str(HERE / "twin.mjs")], input=lines, capture_output=True, text=True, encoding="utf-8", check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return [json.loads(line) for line in done.stdout.splitlines()]


def bent(sentence: str, dice: random.Random) -> str:
    """The sentence with one thing changed: a word gone, doubled, swapped or strange. Most of these are nonsense."""
    words = sentence.split(" ")
    i = dice.randrange(len(words))
    way = dice.randrange(8)
    if way == 0:
        del words[i]
    elif way == 1:
        words.insert(i, words[i])
    elif way == 2:
        j = dice.randrange(len(words))
        words[i], words[j] = words[j], words[i]
    elif way == 3:
        words.insert(i, dice.choice("not only about over under no every the all more other money never and , 2025 March 7 $5 % é – \u200b".split(" ")))
    elif way == 4:
        words[i] = words[i].upper()
    elif way == 5:
        words[i] = re.sub(r"[0-9]", lambda m: str((int(m[0]) + 1) % 10), words[i], count=1)
    elif way == 6:
        words[i] = dice.choice(("cash", "wires", "deposits", "in", "on", "at", "to", "from", "was", "were", "of", "between", "with", "had", "(", '"', "*", "."))
    else:
        words[i] = words[i][: max(1, len(words[i]) // 2)]
    return " ".join(words)


def cases(seed: int, wanted: int) -> list[dict[str, str]]:
    dice, made, count = random.Random(seed), list[dict[str, str]](), 0
    while count < wanted:
        if dice.random() < 0.7:
            lines, table, words, covers = oracle.account(dice)
            make = oracle.Teller(dice, lines, covers).sentences
        else:
            sold, table = oracle.shop(dice)
            words, make = oracle.ORDER_WORDS, partial(oracle.orders, dice, sold)
        said = [s for s, _ in make()]
        said += [bent(s, dice) for s in said]
        dice.shuffle(said)
        report = "# A title\n\n" + "\n\n".join(" ".join(said[i : i + 4]) for i in range(0, len(said), 4)) + "\n"
        made.append({"report": report, "table": table, "words": words})
        count += len(said)
    return made


def differences(seed: int, wanted: int) -> tuple[int, Counter[str], list[str]]:
    given = cases(seed, wanted)
    seen: Counter[str] = Counter()
    odd: list[str] = []
    for case, there in zip(given, in_javascript(given), strict=True):
        here = in_python(case)
        for a, b in zip(here.get("sentences", []), there.get("sentences", []), strict=False):
            seen[a["status"]] += 1
            if a != b:
                odd.append(f"{a['text']}\n    Python:     {a['status']} {a['why']} {a['checks']}\n    JavaScript: {b['status']} {b['why']} {b['checks']}")
        if {k: v for k, v in here.items() if k != "sentences"} != {k: v for k, v in there.items() if k != "sentences"} or len(here.get("sentences", [])) != len(there.get("sentences", [])):
            odd.append("different besides the sentences: " + "; ".join(f"{k}: {here.get(k)!r} / {there.get(k)!r}"[:300] for k in {*here, *there} - {"sentences"} if here.get(k) != there.get(k)) + f" ({len(here.get('sentences', []))} and {len(there.get('sentences', []))} sentences)")
    return sum(seen.values()), seen, odd


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_both_judges_agree() -> None:
    total, seen, odd = differences(1, 6_000)
    assert not odd, f"{len(odd)} differences\n" + "\n".join(odd[:3])
    assert total > 5_000 and min(seen["PROVEN"], seen["WRONG"], seen["PERSON"]) > 500


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_both_judges_agree_on_the_example_and_on_what_they_refuse() -> None:
    folder = HERE.parent / "examples"
    table, report = (folder / "marlow.csv").read_text(encoding="utf-8"), (folder / "marlow.md").read_text(encoding="utf-8")
    from tests.test_judge import FALSE_OR_UNPROVABLE, REFUSED
    given = [{"report": report, "table": table, "words": ""}, {"report": "\n\n".join(FALSE_OR_UNPROVABLE), "table": table, "words": report.split("## Words")[1]},
             *({"report": "There were 20 cash deposits.", "table": table, "words": line} for line in REFUSED)]
    for case, there in zip(given, in_javascript(given), strict=True):
        assert in_python(case) == there


def main() -> int:
    total, first = int(sys.argv[1]) if len(sys.argv) > 1 else 20_000, int(sys.argv[2]) if len(sys.argv) > 2 else 100
    began, seen, odd, n, chunk = time.time(), Counter[str](), list[str](), 0, 10_000
    with ProcessPoolExecutor(max_workers=3) as pool:
        for count, part, wrong in pool.map(differences, range(first, first + max(1, total // chunk)), [min(chunk, total)] * max(1, total // chunk)):
            n, seen, odd = n + count, seen + part, odd + wrong
    print(f"{n:,} sentences judged twice in {time.time() - began:.0f} s: {dict(seen)}. Differences: {len(odd)}")
    for line in odd[:12]:
        print("  ", line)
    return 1 if odd else 0


if __name__ == "__main__":
    raise SystemExit(main())
