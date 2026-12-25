"""Score the report checker on sentences whose answer is known.

A sentence file has one sentence per line, with a letter and a bar in front of it:

    T|  the export shows it
    F|  the export shows something else
    U|  the export cannot show it

    python scripts/score_report_check.py export.csv sentences.txt
    python scripts/score_report_check.py                  every set in tests/fixtures/report_sentences, then the traps

Two folders are counted apart, because they were written by somebody who knew the checker. report_own holds more
exports with ordinary sentences. report_traps holds sentences about the exports of report_sentences whose small words
make them false: "all of the cash", "the only wire", "then", "to individuals".

It ends with code 1 when a sentence is marked wrongly: green for something the export does not show,
or red for something it does. Sentences handed to a person are counted, and are not mistakes.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SETS = ROOT / "tests" / "fixtures" / "report_sentences"
OWN = ROOT / "tests" / "fixtures" / "report_own"
TRAPS = ROOT / "tests" / "fixtures" / "report_traps"


def score(export: Path, sentences: Path) -> tuple[str, Counter[tuple[str, str]], list[str]]:
    """`(name, how many of each label got each verdict, the sentences marked wrongly)`."""
    from argus_verify.adapters.statement import read_statement
    from argus_verify.report_check import check_text
    from argus_verify.report_records import Records

    records = Records(read_statement(export).ledger)
    seen: Counter[tuple[str, str]] = Counter()
    wrong: list[str] = []
    for line in sentences.read_text(encoding="utf-8").splitlines():
        label, bar, sentence = line.partition("|")
        if not bar or label not in ("T", "F", "U"):
            continue
        verdict = check_text(sentence.strip(), records).verdict
        seen[label, verdict] += 1
        if (label == "T" and verdict == "CONTRADICTS") or (label != "T" and verdict == "MATCHES"):
            wrong.append(f"{label} {verdict}: {sentence.strip()}")
    return sentences.stem, seen, wrong


def _line(name: str, seen: Counter[tuple[str, str]]) -> str:
    total = Counter[str]()
    for (label, _), n in seen.items():
        total[label] += n
    return (f"{name:<13} true: {seen['T', 'MATCHES']:>3} of {total['T']:>3} confirmed, {seen['T', 'CONTRADICTS']} wrongly red | "
            f"false: {seen['F', 'CONTRADICTS']:>3} of {total['F']:>3} caught, {seen['F', 'MATCHES']} wrongly green | unprovable: {seen['U', 'MATCHES']} of {total['U']:>3} wrongly green")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("export", nargs="?", type=Path)
    parser.add_argument("sentences", nargs="?", type=Path)
    parser.add_argument("--workers", type=int, default=2, help="How many sets to score at once (default 2).")
    args = parser.parse_args(argv)
    if (args.export is None) != (args.sentences is None):
        parser.error("Give both files, or neither.")
    pairs = [(args.export, args.sentences)] if args.export else [(p, p.with_suffix(".txt")) for p in sorted(SETS.glob("*.csv"))]
    traps = [] if args.export else [*((p, p.with_suffix(".txt")) for p in sorted(OWN.glob("*.csv"))), *((SETS / f"{p.stem}.csv", p) for p in sorted(TRAPS.glob("*.txt")))]
    together, own, trapped = Counter[tuple[str, str]](), Counter[tuple[str, str]](), Counter[tuple[str, str]]()
    mistakes: list[str] = []
    with ProcessPoolExecutor(max_workers=max(1, min(args.workers, len(pairs)))) as pool:
        for (_, sentences), (name, seen, wrong) in zip([*pairs, *traps], pool.map(score, *zip(*pairs, *traps, strict=True)), strict=True):
            trap = sentences.parent == TRAPS
            if trap:
                trapped += seen
            elif sentences.parent == OWN:
                own += seen
            else:
                print(_line(name, seen))
                together += seen
            mistakes += [f"{'trap ' if trap else ''}{name}: {w}" for w in wrong]
    if len(pairs) > 1:
        print(_line("all own", own))
        print(_line("all traps", trapped))
        print(_line("together", together))
    for mistake in mistakes:
        print(f"WRONG {mistake}")
    return 1 if mistakes else 0


if __name__ == "__main__":
    raise SystemExit(main())
