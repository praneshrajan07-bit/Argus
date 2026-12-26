"""Check the example of the public page beforehand, so that it shows a finished result before the engine has arrived.

    python scripts/build_page_example.py            writes web/src/check/example.json
    python scripts/build_page_example.py --check    fails when that file is not what the engine says today
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from argus_verify.report_session import ReportSession  # noqa: E402

EXAMPLE = ROOT / "web" / "example"
OUT = ROOT / "web" / "src" / "check" / "example.json"


def made() -> str:
    session = ReportSession()
    statement = (EXAMPLE / "statement.csv").read_bytes()
    text = (EXAMPLE / "report.txt").read_text(encoding="utf-8").strip()
    opened = json.loads(session.handle(json.dumps({"do": "open_records", "file": base64.b64encode(statement).decode()})))
    checked = json.loads(session.handle(json.dumps({"do": "check", "text": text})))
    if not (opened["ok"] and checked["ok"]):
        raise SystemExit(f"The example cannot be checked: {opened if not opened['ok'] else checked}")
    return json.dumps({"text": text, "statement": statement.decode("utf-8"), "records": opened["records"], "check": checked["check"]}, ensure_ascii=False, indent=1) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="Only compare, and write nothing.")
    if parser.parse_args().check:
        same = OUT.is_file() and OUT.read_text(encoding="utf-8") == made()
        print("The example is what the engine says today." if same else "web/src/check/example.json is out of date. Run scripts/build_page_example.py.")
        return 0 if same else 1
    OUT.write_bytes(made().encode("utf-8"))
    print(f"Wrote {OUT.relative_to(ROOT).as_posix()}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
