"""Builds the public page, site/index.html: one file with the judge, four examples, a dare, and a place for your own files.

    python build_site.py            write it
    python build_site.py --check    end with 1 when the file on disk is not what would be written
"""
from __future__ import annotations

import sys
from pathlib import Path

from argus_check.page import make_site

HERE = Path(__file__).resolve().parent
EXAMPLES = (  # report, table, what the button says, what stands under it
    ("examples/marlow.md", "examples/marlow.csv", "A bank account", "An invented account of a small import business. The report says what the rows show, and leaves three sentences to you."),
    ("examples/invoices.md", "examples/invoices.csv", "Eight invoices, one mistake", "An invented month. One figure is wrong, one invoice was cancelled, and the report does not say who got three quarters of the money."),
    ("tests/dishonest/02_broad.md", "examples/marlow.csv", "The same account, told to mislead", "Every sentence here is proven, and every row is accounted for. It still hides what you would want to know. The list of what the table holds, in its own words, shows it."),
    ("examples/runs.md", "examples/runs.csv", "Test runs of a project", "Real: 45 automatic runs of the software project that this program belongs to, some of which failed."),
)


def main() -> int:
    items = [{"label": label, "note": note, "name": Path(table).name, "report": (HERE / report).read_text(encoding="utf-8"), "table": (HERE / table).read_text(encoding="utf-8")} for report, table, label, note in EXAMPLES]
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
