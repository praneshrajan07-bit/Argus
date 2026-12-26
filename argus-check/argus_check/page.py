"""Makes the proof page: one HTML file with the report, the table and the judge in it, which checks itself when it is opened."""
from __future__ import annotations

import html
import json
from importlib.resources import files
from typing import Any

from .writing import guide

HOME = "https://github.com/praneshrajan07-bit/Argus/tree/main/argus-check"
ISSUES = "https://github.com/praneshrajan07-bit/Argus/issues/new"
PROMPT = "It must be true in every sentence and leave nothing out. Give me the whole report as Markdown, with its words at the end."


def _part(name: str) -> str:
    return files("argus_check").joinpath("web", name).read_text(encoding="utf-8")


def _fill(title: str, data: dict[str, Any]) -> str:
    judge = _part("judge.js").replace("export async ", "async ").replace("export const ", "const ").replace("export function ", "function ").replace("export class ", "class ")
    assert "\nexport " not in judge
    # "<" is written so that nothing in a report or a table can end the script it stands in
    parts = {"title": html.escape(title), "style": _part("style.css"), "data": json.dumps(data, ensure_ascii=False).replace("<", "\\u003c"), "judge": judge, "app": _part("app.js")}
    page = _part("page.html")
    for name, text in parts.items():
        page = page.replace("{{" + name + "}}", text, 1) if name != "data" else page.replace("{{data}}", text, 1)
    return page


def make_page(report: str, table: str, words: str = "", name: str = "table.csv") -> str:
    """One file that anybody can open, without a network, to check the report again."""
    title = next((line.lstrip("# ").strip() for line in report.splitlines() if line.startswith("#") and "words" not in line.lower()), "A report")
    return _fill(f"Check of: {title}", {"items": [{"report": report, "table": table, "words": words, "name": name}], "home": HOME})


def make_site(items: list[dict[str, str]]) -> str:
    """The public page: the same, with examples, a dare, and a place for your own files."""
    return _fill("argus-check: put your name only under what is proven", {"site": True, "items": items, "home": HOME, "issues": ISSUES, "guide": guide(), "prompt": PROMPT})
