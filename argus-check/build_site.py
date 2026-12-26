"""Builds the public page, site/index.html: one file with the judge, two examples, a dare, and a place for your own files.

    python build_site.py            write it
    python build_site.py --check    end with 1 when the file on disk is not what would be written
"""
from __future__ import annotations

import sys
from pathlib import Path

from argus_check.page import make_site

HERE = Path(__file__).resolve().parent
EXAMPLES = (("marlow", "A bank account (invented)"), ("runs", "A project's test runs (real)"))


def main() -> int:
    items = [{"label": label, "name": f"{name}.csv", "report": (HERE / "examples" / f"{name}.md").read_text(encoding="utf-8"), "table": (HERE / "examples" / f"{name}.csv").read_text(encoding="utf-8")} for name, label in EXAMPLES]
    out, text = HERE / "site" / "index.html", make_site(items)
    if "--check" in sys.argv:
        same = out.is_file() and out.read_text(encoding="utf-8") == text
        print("site/index.html is up to date." if same else "site/index.html is out of date: run python build_site.py")
        return 0 if same else 1
    out.parent.mkdir(exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"{out}: {len(text.encode()) / 1024:.0f} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
