"""Run the proof of every promise in the README. A promise without a proof fails, and so does a proof without a promise.

    python scripts/verify_promises.py                 all of them
    python scripts/verify_promises.py --only P1,P4    some of them
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_ROW = re.compile(r'^\| <a id="(p\d+)"></a>(P\d+) \| (.+?) \| `(.+?)` \|$', re.MULTILINE)
_PROMISE = re.compile(r"^\d+\. .+\[(P\d+)\]\(PROMISES\.md#(p\d+)\)$", re.MULTILINE)


def missing(readme: str, promises: str) -> list[str]:
    """What does not fit together between the promises and their proofs."""
    section = readme.partition("## What it promises")[2].partition("\n## ")[0]
    lines = [line for line in section.splitlines() if re.match(r"\d+\. ", line)]
    made = {m.group(1) for m in _PROMISE.finditer(section)}
    proven = {m.group(2) for m in _ROW.finditer(promises) if m.group(1) == m.group(2).lower()}
    found = [f"This promise names no proof: {line}" for line in lines if not _PROMISE.match(line)]
    found += [f"{name} is promised in README.md and has no proof in PROMISES.md." for name in sorted(made - proven)]
    found += [f"{name} has a proof in PROMISES.md and is promised nowhere in README.md." for name in sorted(proven - made)]
    return found or ([] if lines else ["README.md makes no promises that this script can find."])


def latest_round() -> str:
    """The README states the result of the latest blind round. Returns what is wrong with it, or nothing."""
    table = [[c.strip() for c in line.strip("|\n ").split("|")] for line in (ROOT / "tests" / "fixtures" / "README.md").read_text(encoding="utf-8").splitlines() if re.match(r"\| \d+ \| `exam_", line)]
    if not table:
        return "tests/fixtures/README.md lists no blind round."
    number, _, _, confirmed, wrongly, _, untrue = table[-1]
    said = re.search(r"<!-- latest-round -->(.+?)<!-- /latest-round -->", (ROOT / "README.md").read_text(encoding="utf-8"))
    figures = [cell.strip("*").split(" of ")[0] for cell in (confirmed, wrongly, untrue)]
    wanted = f"**{figures[0]} true ones confirmed, {figures[1]} wrongly marked wrong, {'none' if figures[2] == '0' else figures[2]} of the others confirmed**"
    return "" if said is not None and said.group(1) == wanted else f"Round {number} came to: {wanted}. The README says: {said.group(1) if said else 'nothing'}"


_ONE_RUN = """
import json, socket, sys
def refuse(*a, **k): raise OSError("the check may not use the network")
socket.socket.connect = refuse; socket.create_connection = refuse; socket.getaddrinfo = refuse
from argus_verify.report_files import check_report
from pathlib import Path
print(json.dumps([check_report(Path(r), Path(s)).to_dict()["digest"] for r, s in zip(sys.argv[1::2], sys.argv[2::2])]))
print(sorted(m for m in sys.modules if m.split(".")[0] in ("openai", "anthropic", "torch", "transformers", "httpx") or m.endswith("llm_adapter")))
"""


def same_result() -> str:
    """Check two reports in three fresh processes that order their sets differently, without a network."""
    files = ["tests/fixtures/newcomer/report.txt", "tests/fixtures/newcomer/statement.csv", "web/example/report.txt", "web/example/statement.csv"]
    said = {subprocess.run([sys.executable, "-c", _ONE_RUN, *files], cwd=ROOT, env={**os.environ, "PYTHONHASHSEED": seed}, capture_output=True, text=True, check=True, timeout=120).stdout for seed in ("0", "1", "4242")}
    if len(said) != 1:
        return f"The same files gave {len(said)} different results."
    return "" if next(iter(said)).splitlines()[1] == "[]" else f"The check loaded: {next(iter(said)).splitlines()[1]}"


def _run(command: str) -> tuple[bool, str]:
    words = shlex.split(command)
    words[0] = sys.executable if words[0] == "python" else shutil.which(words[0]) or words[0]
    try:
        done = subprocess.run(words, cwd=ROOT, env={**os.environ, "PYTHON": sys.executable}, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as problem:
        return False, str(problem)
    said = (done.stdout + done.stderr).strip()
    nothing_ran = "pytest" in command and re.search(r"\b[1-9]\d* passed", said) is None  # a proof whose test was renamed away proves nothing
    return done.returncode == 0 and not nothing_ran, said


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", default="", help="Some promises, such as P1,P4.")
    parser.add_argument("--latest-round", action="store_true", help="Compare the README's figures with the latest blind round.")
    parser.add_argument("--same-result", action="store_true", help="Check the same files several times.")
    args = parser.parse_args()
    if args.latest_round or args.same_result:
        problem = latest_round() if args.latest_round else same_result()
        print(problem or "As promised.")
        return 1 if problem else 0
    promises = (ROOT / "PROMISES.md").read_text(encoding="utf-8")
    failed = missing((ROOT / "README.md").read_text(encoding="utf-8"), promises)
    for gap in failed:
        print(f"FAIL  {gap}")
    wanted = {name.strip().upper() for name in args.only.split(",") if name.strip()}
    for _, name, what, command in _ROW.findall(promises):
        if wanted and name not in wanted:
            continue
        start = time.perf_counter()
        held, said = _run(command)
        print(f"{'HOLDS' if held else 'FAIL '} {name} ({time.perf_counter() - start:.0f} s) {what}", flush=True)
        if not held:
            failed.append(name)
            lines = said.splitlines()
            told = [f"{line}\n{lines[i + 1]}" if i + 1 < len(lines) else line for i, line in enumerate(lines) if line.startswith(("FAIL", "WRONG", "E  "))]
            print("      " + "\n".join([*told[:12], *lines[-12:]]).replace("\n", "\n      "))
    print("Every promise holds." if not failed else f"{len(failed)} not proven.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
