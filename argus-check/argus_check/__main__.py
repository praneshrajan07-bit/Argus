"""The command `argus-check`. It reads files, asks the judge, and prints the answer."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .judge import VERSION, CannotRead, check
from .writing import guide, in_words, look

OK, WRONG, CANNOT, PERSON = 0, 1, 2, 3


def read(name: str) -> str:
    raw = sys.stdin.buffer.read() if name == "-" else Path(name).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):  # what spreadsheets call Unicode text
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="argus-check", description="Proves the sentences of a report against its table, and says what the report leaves out.")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    p = commands.add_parser("check", help="judge a report", description="Ends with 0 when everything is proven, 1 when something is wrong, 3 when something is left to a person, 2 when a file cannot be read.")
    p.add_argument("report", help="the report, as text or Markdown (- for standard input)")
    p.add_argument("table", help="the table, as CSV")
    p.add_argument("--words", help="a file with definitions, for a report that does not carry its own")
    p.add_argument("--all", action="store_true", help="show the proven sentences too, with what was compared")
    p.add_argument("--json", action="store_true", help="the whole answer as JSON")
    p = commands.add_parser("look", help="see what is in a table, and words to start with")
    p.add_argument("table")
    commands.add_parser("guide", help="how to write a report that can be proven")
    p = commands.add_parser("page", help="make one file that anybody can open to check the report again, without a network")
    p.add_argument("report")
    p.add_argument("table")
    p.add_argument("-o", "--out", default="proof.html")
    p.add_argument("--words")
    commands.add_parser("mcp", help="serve AI agents over the Model Context Protocol (standard input and output)")
    args = parser.parse_args(argv)
    try:
        if args.command == "guide":
            print(guide(), end="")
        elif args.command == "look":
            print(look(read(args.table), Path(args.table).name), end="")
        elif args.command == "mcp":
            from .mcp import serve
            return serve()
        elif args.command == "page":
            from .page import make_page
            report, table = read(args.report), read(args.table)
            found = check(report, table, read(args.words) if args.words else "")
            Path(args.out).write_text(make_page(report, table, read(args.words) if args.words else "", Path(args.table).name), encoding="utf-8", newline="\n")
            print(f"{args.out}: open it in any browser. " + in_words(found).split("\n", 1)[0])
        else:
            found = check(read(args.report), read(args.table), read(args.words) if args.words else "")
            print(json.dumps(found.to_dict(), ensure_ascii=False, indent=1) if args.json else in_words(found, everything=args.all), end="\n" if args.json else "")
            return WRONG if found.counts["WRONG"] else PERSON if found.counts["PERSON"] else OK
    except (CannotRead, OSError) as problem:
        print(problem, file=sys.stderr)
        return CANNOT
    except Exception as fault:  # a fault of the program must never look like the answer "wrong", which is 1
        print(f"The program failed, and has judged nothing: {type(fault).__name__}: {fault}", file=sys.stderr)
        return CANNOT
    return OK


if __name__ == "__main__":
    raise SystemExit(main())
