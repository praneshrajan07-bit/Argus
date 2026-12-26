"""Change one fact in every confirmed sentence, and list the changed ones that are still confirmed.

    python scripts/change_one_fact.py [exam_o1 exam_u4 ...] [--workers 2]

Most of them are true for another reason: a deposit of $9,800 is still below $10,001. One that is not is a false green.
Somebody has to read the list; this script cannot tell them apart.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from argus_verify.report_check import check_text  # noqa: E402
from argus_verify.report_files import read_records  # noqa: E402
from argus_verify.report_records import Records  # noqa: E402

SENTENCES = ROOT / "tests" / "fixtures" / "report_sentences"
_PAIRS = (
    ("received", "sent"), ("deposits", "withdrawals"), ("deposit", "withdrawal"), ("largest", "smallest"), ("first", "last"), ("before", "after"), ("highest", "lowest"), ("outgoing", "incoming"),
    ("below", "above"), ("credited", "debited"), ("next", "same"), ("from", "to"),
)
_WORDS = {
    **dict(_PAIRS), **{b: a for a, b in _PAIRS}, "under": "over", "exceeded": "fell below", "cash": "check", "wire": "check", "wires": "checks", "one": "two", "two": "three", "three": "four", "four": "five",
    "five": "six", "six": "seven", "seven": "eight", "all": "none", "every": "no", "no": "every", "each": "no", "following": "previous", "total": "average", "totaling": "averaging", "averaged": "totaled",
    "only": "", "Monday": "Tuesday",
}
_MONEY = re.compile(r"\$[\d,]+(?:\.\d\d)?")
_MONTH_DAY = re.compile(r"\b(?:January|February|March|April|May|June|July|August|September|October|November|December) (\d{1,2})\b")
_NUMERIC = re.compile(r"\b\d{1,2}/(\d{1,2})/\d{2,4}\b")


def variants(text: str) -> Iterator[tuple[str, str]]:
    for m in _MONEY.finditer(text):
        value = Decimal(m.group(0).strip("$").replace(",", ""))
        for new in (value + 100, value * Decimal("1.1") if value < 1000 else value - 1000, value + 1):
            if new > 0:
                yield "amount", f"{text[: m.start()]}${new:,.2f}{text[m.end() :]}"
    for pattern, steps in ((_MONTH_DAY, (1, -1, 7)), (_NUMERIC, (1,))):
        for m in pattern.finditer(text):
            for step in steps:
                if 1 <= int(m.group(1)) + step <= 28:
                    yield "day", f"{text[: m.start(1)]}{int(m.group(1)) + step}{text[m.end(1) :]}"
    for m in re.finditer(r"\b[A-Za-z]+\b", text):
        if m.group(0) in _WORDS:
            yield "word", re.sub(r"  +", " ", f"{text[: m.start()]}{_WORDS[m.group(0)]}{text[m.end() :]}")
    amounts = _MONEY.findall(text)
    if len(amounts) > 1 and amounts[0] != amounts[1]:
        yield "swap", text.replace(amounts[0], "\0", 1).replace(amounts[1], amounts[0], 1).replace("\0", amounts[1], 1)


def try_one(name: str) -> tuple[list[str], Counter[tuple[str, str]]]:
    records = Records(read_records((SENTENCES / f"{name}.csv").read_bytes()).ledger)
    still_green, tally = [], Counter[tuple[str, str]]()
    for line in (SENTENCES / f"{name}.txt").read_text(encoding="utf-8").splitlines():
        text = line[2:].strip()
        if line[:2] != "T|" or check_text(text, records).verdict != "MATCHES":
            continue
        for kind, changed in variants(text):
            verdict = check_text(changed, records).verdict
            tally[kind, verdict] += 1
            if verdict == "MATCHES":
                still_green.append(f"{name} {kind}: {changed}\n        was: {text}")
    return still_green, tally


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sets", nargs="*", help="Names in tests/fixtures/report_sentences, without the ending. All of them when none is given.")
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    total = Counter[tuple[str, str]]()
    with ProcessPoolExecutor(args.workers) as pool:
        for still_green, tally in pool.map(try_one, args.sets or sorted(p.stem for p in SENTENCES.glob("*.csv"))):
            total += tally
            print(*still_green, sep="\n", end="\n" if still_green else "")
    print(f"{total.total()} changed sentences:", ", ".join(f"{kind} {verdict} {count}" for (kind, verdict), count in sorted(total.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
