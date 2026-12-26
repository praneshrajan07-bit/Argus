"""Serves AI agents over the Model Context Protocol, on standard input and output. No library, no network.

An agent asks for the guide, looks at a table, writes, checks, repairs, and hands over a proof page.
"""
from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .judge import MAX_TABLE, VERSION, CannotRead, check
from .page import make_page
from .writing import guide, in_words, look

_TEXT = {"type": "string"}
_REPORT = {"report": {**_TEXT, "description": "The report as Markdown, with its '## Words' at the end."}, "report_file": {**_TEXT, "description": "Instead: the full path of the file that holds it."}}
_TABLE = {"table": {**_TEXT, "description": "The table as CSV."}, "table_file": {**_TEXT, "description": "Instead, and better for all but the smallest tables: the full path of the CSV file."}}
_READS = {"readOnlyHint": True, "openWorldHint": False}
TOOLS: list[dict[str, Any]] = [
    {"name": "argus_guide", "description": "How to write a report whose sentences can be proven against a table. Read this before you write one.", "inputSchema": {"type": "object", "properties": {}}, "annotations": _READS},
    {"name": "argus_look", "description": "What is in a table: its columns, kinds of rows, totals and dates, and definitions to start with.", "inputSchema": {"type": "object", "properties": _TABLE}, "annotations": _READS},
    {"name": "argus_check", "description": "Proves every sentence of a report against its table, without any AI, and says which rows the report leaves out. "
     "Repair what is wrong or left out and call it again. Never tell anybody that a sentence was verified when it is listed as NOT PROVEN or FOR A PERSON TO JUDGE.",
     "inputSchema": {"type": "object", "properties": {**_REPORT, **_TABLE}}, "annotations": _READS},
    {"name": "argus_page", "description": "Writes the proof page: one HTML file with the report, the table and the judge in it, which anybody can open to check the report again. Give it to the person who has to sign.",
     "inputSchema": {"type": "object", "properties": {**_REPORT, **_TABLE, "out_file": {**_TEXT, "description": "Where to write it, a full path that ends in .html"}}, "required": ["out_file"]},
     "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}},
]


def _given(arguments: dict[str, Any], what: str) -> str:
    """A text as it was sent, or from the file that was named."""
    text, name = arguments.get(what), arguments.get(f"{what}_file")
    if (text is None) == (name is None):
        raise CannotRead(f"Give either {what} or {what}_file.")
    if text is not None:
        return str(text)
    path = Path(str(name))
    if not path.is_file():
        raise CannotRead(f"There is no file {path}.")
    if path.stat().st_size > 4 * MAX_TABLE:
        raise CannotRead(f"{path.name} is too large.")
    return path.read_bytes().decode("utf-8-sig", errors="replace")


def _page(arguments: dict[str, Any]) -> str:
    out = Path(str(arguments.get("out_file", "")))
    if out.suffix.lower() != ".html" or not out.parent.is_dir():
        raise CannotRead("out_file must be a full path in a folder that exists, and end in .html.")
    if out.exists() and "argus-check" not in out.read_text(encoding="utf-8", errors="replace"):
        raise CannotRead(f"{out.name} exists and is not a proof page. Choose another name.")
    report, table = _given(arguments, "report"), _given(arguments, "table")
    said = in_words(check(report, table)).split("\n", 1)[0]
    out.write_text(make_page(report, table, "", Path(str(arguments.get("table_file") or "table.csv")).name), encoding="utf-8", newline="\n")
    return f"Written to {out}. {said}"


_DO: dict[str, Callable[[dict[str, Any]], str]] = {
    "argus_guide": lambda a: guide(),
    "argus_look": lambda a: look(_given(a, "table"), Path(str(a.get("table_file") or "The table")).name),
    "argus_check": lambda a: in_words(check(_given(a, "report"), _given(a, "table"))),
    "argus_page": _page,
}


def answer(message: Any) -> dict[str, Any] | None:
    """The answer to one message, or None when none is expected."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "This is not a request."}}
    if "id" not in message:
        return None
    method, params = message["method"], message.get("params") or {}

    def result(value: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": message["id"], "result": value}

    if method == "initialize":
        asked = params.get("protocolVersion") if isinstance(params, dict) else None
        known = asked if asked in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25") else "2025-06-18"
        return result({"protocolVersion": known, "capabilities": {"tools": {}}, "serverInfo": {"name": "argus-check", "version": VERSION},
                       "instructions": "Use this whenever you write a report, summary or finding about a table that somebody will rely on. Read argus_guide, look at the table, write, then call argus_check until nothing is wrong or left out."})
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": TOOLS})
    if method == "tools/call" and isinstance(params, dict) and params.get("name") in _DO:
        try:
            return result({"content": [{"type": "text", "text": _DO[params["name"]](params.get("arguments") or {})}], "isError": False})
        except (CannotRead, OSError) as problem:
            return result({"content": [{"type": "text", "text": str(problem)}], "isError": True})
    return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601 if method != "tools/call" else -32602, "message": f"I do not know {params.get('name') if method == 'tools/call' and isinstance(params, dict) else method}."}}


def serve() -> int:
    for line in sys.stdin.buffer:
        if line.strip():
            try:
                reply = answer(json.loads(line))
            except ValueError:
                reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "This is not JSON."}}
            if reply is not None:
                sys.stdout.buffer.write(json.dumps(reply, ensure_ascii=False).encode("utf-8") + b"\n")
                sys.stdout.buffer.flush()
    return 0
