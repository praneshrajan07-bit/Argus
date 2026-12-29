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


EVIDENCE = HERE / "evidence"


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
    done = subprocess.run([NODE, str(HERE / "twin.mjs")], input=lines.encode("utf-8"), capture_output=True, check=False)  # as bytes: Windows would turn every line end into two characters
    assert done.returncode == 0, done.stderr.decode("utf-8", errors="replace")[-2000:]
    return [json.loads(line) for line in done.stdout.decode("utf-8").split("\n") if line]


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


def damaged(table: str, dice: random.Random) -> str:
    """The table with a few faults: signs lost or added, cells emptied, lines cut, doubled or joined."""
    for _ in range(dice.randint(1, 3)):
        i = dice.randrange(len(table))
        way = dice.randrange(6)
        if way == 0:
            table = table[:i] + table[i + 1 :]
        elif way == 1:
            table = table[:i] + dice.choice(('"', ",", ";", "\n", "\r\n", "\t", " ", "0", ".", "-", "€", "\u200b", "\x1f", "Total", "N/A")) + table[i:]
        elif way == 2:
            lines = table.split("\n")
            lines.insert(dice.randrange(len(lines)), dice.choice(lines))
            table = "\n".join(lines)
        elif way == 3:
            lines = table.split("\n")
            k = dice.randrange(1, max(2, len(lines) - 1))
            cells = lines[k].split(",")
            cells[dice.randrange(len(cells))] = dice.choice(("", "N/A", "Total", "1.234,50", "1.234", "12,5", "03/04/05", "2025-13-01"))
            lines[k] = ",".join(cells)
            table = "\n".join(lines)
        elif way == 4:
            table = table.replace(",", dice.choice((";", "\t", "|")))
        else:
            table = table[: max(40, len(table) - dice.randrange(60))]
    return table


def cases(seed: int, wanted: int) -> list[dict[str, str]]:
    dice, made, count = random.Random(seed), list[dict[str, str]](), 0
    while count < wanted:
        which = dice.random()
        if which < 0.5:
            lines, table, words, covers = oracle.account(dice)
            make = oracle.Teller(dice, lines, covers).sentences
        elif which < 0.7:
            sold, table = oracle.shop(dice)
            words, make = oracle.ORDER_WORDS, partial(oracle.orders, dice, sold)
        elif which < 0.85:
            open_ones, table, words, covers = oracle.desk(dice)
            make = partial(oracle.tickets, dice, open_ones, covers)
        else:
            made_up, table, words = oracle.ledger(dice)
            make, words = partial(oracle.entries, dice, made_up), words or oracle.LEDGER_WORDS
        said = [s for s, _ in make()]
        said += [bent(s, dice) for s in said]
        dice.shuffle(said)
        report = "# A title\n\n" + "\n\n".join(" ".join(said[i : i + 4]) for i in range(0, len(said), 4)) + "\n"
        made.append({"report": report, "table": table, "words": words})
        made += [{"report": " ".join(said[:6]), "table": damaged(table, dice), "words": dice.choice((words, words + '\nEmpty: "N/A"', words + "\nNumbers: decimal comma"))} for _ in range(4)]
        count += len(said) + 24
    return made


def differences(seed: int, wanted: int) -> tuple[int, Counter[str], list[str]]:
    given = cases(seed, wanted)
    seen: Counter[str] = Counter()
    odd: list[str] = []
    for case, there in zip(given, in_javascript(given), strict=True):
        here = in_python(case)
        if "refused" in here:
            seen["REFUSED"] += 1
        for a, b in zip(here.get("sentences", []), there.get("sentences", []), strict=False):
            seen[a["status"]] += 1
            if a != b:
                odd.append(f"{a['text']}\n    Python:     {a['status']} {a['why']} {a['checks']}\n    JavaScript: {b['status']} {b['why']} {b['checks']}")
        if {k: v for k, v in here.items() if k != "sentences"} != {k: v for k, v in there.items() if k != "sentences"} or len(here.get("sentences", [])) != len(there.get("sentences", [])):
            odd.append("different besides the sentences: " + "; ".join(f"{k}: {here.get(k)!r} / {there.get(k)!r}"[:300] for k in {*here, *there} - {"sentences"} if here.get(k) != there.get(k)) + f" ({len(here.get('sentences', []))} and {len(there.get('sentences', []))} sentences)")
    return sum(n for status, n in seen.items() if status != "REFUSED"), seen, odd


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_both_judges_agree() -> None:
    total, seen, odd = differences(1, 6_000)
    assert not odd, f"{len(odd)} differences\n" + "\n".join(odd[:3])
    assert total > 4_000 and min(seen["PROVEN"], seen["WRONG"], seen["PERSON"]) > 500


def fixed() -> list[dict[str, str]]:
    """The examples, everything attackers tried, and what the words may not say."""
    from tests import fifth_attack, fourth_attack, test_dishonest, test_review, third_attack
    from tests.attacks import ATTACKS
    from tests.second_attack import CASES
    from tests.test_judge import FALSE_OR_UNPROVABLE, REFUSED
    folder = HERE.parent / "examples" if (HERE.parent / "examples").is_dir() else Path(judge.__file__).resolve().parent.parent / "examples"
    table, report = (folder / "marlow.csv").read_text(encoding="utf-8"), (folder / "marlow.md").read_text(encoding="utf-8")
    words, exam = report.split("## Words")[1], EVIDENCE.parent / "exam"
    whole = [*((test_dishonest.HERE / "dishonest" / f"{name}.md", test_dishonest.table_of(name)) for name in test_dishonest.SHOWN), *((x, x.with_suffix(".csv").read_text(encoding="utf-8")) for x in sorted(exam.glob("*.md")))]
    signing = json.loads((EVIDENCE / "signing.json").read_text(encoding="utf-8"))["reports"].values()
    return [*({"report": x.read_text(encoding="utf-8"), "table": y, "words": ""} for x, y in whole), *({"report": x["report"], "table": (exam / x["table"]).read_text(encoding="utf-8"), "words": ""} for x in signing),
            {"report": report, "table": table, "words": ""}, {"report": (folder / "runs.md").read_text(encoding="utf-8"), "table": (folder / "runs.csv").read_text(encoding="utf-8"), "words": ""},
            {"report": "There were 47 movements. There were 46 movements after February 3, 2025.", "table": table, "words": words + "\n- Movements: Description is not empty"},
            *({"report": x, "table": table, "words": words} for x in FALSE_OR_UNPROVABLE), *({"report": r, "table": t, "words": w} for _, r, t, w, _ in ATTACKS),
            *({"report": "There were 20 cash deposits.", "table": table, "words": line} for line in REFUSED),
            *({"report": "\n\n".join(x for x, _ in said), "table": t, "words": w} for _, _, t, w, said in CASES),
            *({"report": "\n\n".join(x for x, _ in said), "table": t, "words": w} for _, t, w, said in test_review.CASES), {"report": test_review.payments()[0], "table": test_review.payments()[1], "words": 'Currency: £\nPayments: any row, amount in Amount, "to" is Payee'},
            *({"report": x[1], "table": x[2], "words": x[3]} for x in fifth_attack.REPORTS), *({"report": s["text"], "table": t["table"], "words": t["words"]} for t in json.loads((EVIDENCE / "ordinary.json").read_text(encoding="utf-8"))["tables"] for s in t["sentences"]),
            {"report": "There were four receipts totaling £1,932. There were nine payments totaling £1,875.65.", "table": test_review.CLUB, "words": test_review.CLUB_WORDS},
            *({"report": "\n\n".join(c[3]), "table": c[1], "words": c[2]} for c in (*fifth_attack.CASES, *third_attack.CASES, *third_attack.TRUE, *fourth_attack.CASES, *fourth_attack.TRUE, *fourth_attack.FALSE))]


@pytest.mark.skipif(NODE is None, reason="Node is not installed")
def test_both_judges_agree_on_the_examples_and_on_every_attack() -> None:
    given = fixed()
    for case, there in zip(given, in_javascript(given), strict=True):
        assert in_python(case) == there, case["report"][:200]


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
