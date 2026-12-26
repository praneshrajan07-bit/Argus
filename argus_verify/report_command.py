"""`argus verify report.txt --ledger statement.csv`: check a written report and say what was found, in plain words."""
from __future__ import annotations

import json
import os
import shutil
import sys
import textwrap
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, TextIO

from .report_files import ReportFileError, StatementQuestion, check_report

if TYPE_CHECKING:
    import argparse

    from .report_check import ReportCheck, Statement

ALL_AGREE, WRONG, CANNOT_CHECK, NEEDS_A_PERSON = 0, 1, 2, 3  # what the command returns

_NOTES = 6
_COLOURS = {"red": "31", "yellow": "33", "green": "32", "bold": "1"}
_MEANINGS = {"date", "time", "description", "out", "in", "amount", "kind", "balance", "currency", "from", "to", "id", "account", "check", "status", "branch", "type", "sign", "ignore"}


# ── What the reader sees ─────────────────────────────────────────────────────────────────────────


def _count(number: int, thing: str, things: str | None = None) -> str:
    return f"{number:,} {thing if number == 1 else things or thing + 's'}"


def _day(iso: str) -> str:
    from datetime import date

    day = date.fromisoformat(iso)
    return f"{day:%B} {day.day}, {day.year}"


class _Page:
    """Lines of text, wrapped to the window and coloured where the window shows colours."""

    def __init__(self, width: int, colour: bool) -> None:
        self.width = max(50, min(width, 100))
        self.colour = colour
        self.lines: list[str] = []

    def write(self, text: str = "", *, indent: int = 0, first: str = "", style: str = "") -> None:
        for paragraph in text.split("\n"):
            wrapped = textwrap.wrap(paragraph, self.width, initial_indent=first or " " * indent, subsequent_indent=" " * indent, break_on_hyphens=False) or [first.rstrip()]
            self.lines += [f"\033[{_COLOURS[style]}m{line}\033[0m" if style and self.colour else line for line in wrapped]
            first = ""


def _checked_against(check: ReportCheck, report_name: str, records_name: str | None) -> str:
    if not check.compared_with_records or records_name is None:
        return f"{report_name}, checked on its own: only for contradictions inside the report. To compare it with the records, add --ledger statement.csv"
    period = f", {_day(check.records_from)} to {_day(check.records_to)}" if check.records_from and check.records_to else ""
    return f"{report_name}, checked against {records_name}: {_count(check.record_count, 'transaction')}{period}"


def _wrong(page: _Page, statement: Statement) -> None:
    page.write(" ".join(statement.text.split()), indent=6, first=f"{statement.number:>4}  ")
    for problem in statement.problems:
        page.write(f'"{" ".join(problem.said.split())}": {problem.found}' if problem.said else problem.found, indent=6, style="red")
    rest = [f'"{" ".join(statement.text[a - statement.start : b - statement.start].split())}"' for a, b in statement.unconfirmed if b - a < statement.end - statement.start]
    if rest:
        page.write(f"Your records also say nothing about {', '.join(rest[:8])}.", indent=6, style="yellow")


def _open(page: _Page, statement: Statement) -> None:
    page.write(" ".join(statement.text.split()), indent=6, first=f"{statement.number:>4}  ")
    page.write(statement.reason, indent=6, style="yellow")
    for figure in statement.figures:
        page.write(f'"{figure.said}": {figure.found}', indent=6)


def as_text(check: ReportCheck, report_name: str = "The report", records_name: str | None = "the records", *, width: int = 88, colour: bool = False, holder_known: bool = False) -> str:
    """The whole result for a person: what is wrong first, then what nobody has shown, then what agrees."""
    page = _Page(width, colour)
    page.write(_checked_against(check, report_name, records_name), style="bold")
    for note in check.notes[:_NOTES]:
        page.write(note, indent=2, first="  ")
    if len(check.notes) > _NOTES:
        page.write(f"and {len(check.notes) - _NOTES} more such rows. --format json lists them all.", indent=2, first="  ")
    of = {status: [s for s in check.statements if s.status == status] for status in ("CONTRADICTS", "NEEDS_A_PERSON", "MATCHES")}
    for status, heading, style, show in (("CONTRADICTS", "WRONG", "red", _wrong), ("NEEDS_A_PERSON", "NEEDS A PERSON", "yellow", _open)):
        if of[status] and (check.compared_with_records or status == "CONTRADICTS"):
            page.write()
            page.write(f"{heading} ({len(of[status])})", style=style)
            for statement in of[status]:
                show(page, statement)
    if of["MATCHES"]:
        page.write()
        page.write(f"AGREES WITH THE RECORDS ({len(of['MATCHES'])})", style="green")
        for statement in of["MATCHES"]:
            page.write(" ".join(statement.text.split()), indent=6, first=f"{statement.number:>4}  ")
    if check.compared_with_records and check.unmentioned_record_ids:
        page.write()
        one = len(check.unmentioned_record_ids) == 1
        page.write(f"Not in the report: {_count(len(check.unmentioned_record_ids), 'transaction')} ({_some(check.unmentioned_record_ids)}). Nothing in the report gives {'its amount or counts it in' if one else 'their amounts or counts them in'}.")
    page.write()
    page.write(_what_now(check), style="bold")
    name = check.unknown_names[0] if check.unknown_names and check.compared_with_records and not holder_known else None
    if name is not None:
        page.write()
        page.write(f'If "{name}" is the customer whose records these are, add --holder "{name}" and more can be checked.')
    return "\n".join(line.rstrip() for line in page.lines)


def _some(ids: Sequence[str]) -> str:
    rows = [i.removeprefix("ROW-") for i in ids]
    word = "" if any(r == i for r, i in zip(rows, ids, strict=True)) else "row " if len(rows) == 1 else "rows "
    return word + ", ".join(rows[:8]) + (", ..." if len(rows) > 8 else "")


def _what_now(check: ReportCheck) -> str:
    counts = check.counts
    wrong, open_ones, agree = counts["CONTRADICTS"], counts["NEEDS_A_PERSON"], counts["MATCHES"]
    if not check.compared_with_records:
        if wrong:
            return f"Do not sign yet. The report contradicts itself in {_count(wrong, 'place')}."
        return f"The report does not contradict itself. None of its {_count(open_ones, 'statement')} was compared with any records."
    if wrong:
        also = f", and {_count(open_ones, 'more needs', 'more need')} someone who knows" if open_ones else ""
        return f"Do not sign yet. {_count(wrong, 'statement does', 'statements do')} not agree with the records{also}."
    if open_ones:
        return f"Nothing contradicts the records. {_count(open_ones, 'statement needs', 'statements need')} someone who knows: the records can neither show {'it' if open_ones == 1 else 'them'} nor rule {'it' if open_ones == 1 else 'them'} out."
    if agree:
        return "Every statement agrees with the records."
    return "The report says nothing that can be compared with the records."


# ── Questions ────────────────────────────────────────────────────────────────────────────────────


def _as_option(question: StatementQuestion, value: str) -> str:
    """The words to add to the command for this answer."""
    if question.option == "day_first":
        return f"--dates {'day-first' if value == 'true' else 'month-first'}"
    if question.option == "positive_is":
        return f"--amounts {value}"
    return f'--column "{value}"'


def _take(question: StatementQuestion, value: str, answers: dict[str, Any]) -> None:
    if question.option == "day_first":
        answers["day_first"] = value == "true"
    elif question.option == "positive_is":
        answers["positive_is"] = value
    else:
        name, _, meaning = value.rpartition("=")
        answers["roles"] = {**answers.get("roles", {}), name: meaning}


def _ask(question: StatementQuestion, ask: Callable[[str], str], out: TextIO) -> str | None:
    choices = list(question.choices.items())
    print(f"One question first. {question.question}", file=out)
    for number, (answer, _) in enumerate(choices, 1):
        print(f"  {number}. {answer}", file=out)
    if question.otherwise:
        print(question.otherwise, file=out)
    for _ in range(3):
        try:
            said = ask(f"Type a number from 1 to {len(choices)}: ").strip()
        except EOFError:
            return None
        if said.isdigit() and 1 <= int(said) <= len(choices):
            return choices[int(said) - 1][1]
    return None


def _how_to_answer(question: StatementQuestion) -> str:
    options = {_as_option(question, value): answer for answer, value in question.choices.items()}
    width = max(map(len, options))
    lines = [f"One question first. {question.question}", "Add one of these to the command:"]
    return "\n".join([*lines, *(f"  {option:<{width}}   {answer}" for option, answer in options.items()), *filter(None, [question.otherwise])])


# ── The command ──────────────────────────────────────────────────────────────────────────────────


def _roles(given: Sequence[str] | None) -> dict[str, str]:
    roles = {}
    for item in given or ():
        name, equals, meaning = item.rpartition("=")
        if not equals or not name.strip() or meaning.strip().lower() not in _MEANINGS:
            raise ReportFileError(f'--column takes a heading and what it holds, such as "Received=in". It got {item!r}. What it holds can be: {", ".join(sorted(_MEANINGS))}.')
        roles[name.strip()] = meaning.strip().lower()
    return roles


def _source(given: str) -> Path | bytes:
    return sys.stdin.buffer.read() if given == "-" else Path(given)


def run(args: argparse.Namespace, fmt: Literal["json", "text"], *, ask: Callable[[str], str] | None = None) -> int:
    """Check one report. Returns 0 when everything agrees, 1 when something is wrong, 3 when something needs a person."""
    if ask is None and fmt == "text" and sys.stdin.isatty() and sys.stdout.isatty() and args.report != "-":
        ask = input
    answers: dict[str, Any] = {
        "holder": args.holder, "account_number": args.account_number, "subject_id": args.subject_id, "currency": args.currency.upper(),
        "day_first": None if args.dates is None else args.dates == "day-first", "positive_is": args.amounts,
    }
    try:
        answers["roles"] = _roles(args.column)
        report, records = _source(args.report), Path(args.ledger) if args.ledger else None
        while True:
            try:
                check = check_report(report, records, **answers)
                break
            except StatementQuestion as question:
                value = _ask(question, ask, sys.stdout) if ask is not None else None
                if value is None:
                    return _not_checked(_how_to_answer(question), fmt, {"question": question.question, "choices": {a: _as_option(question, v) for a, v in question.choices.items()}})
                _take(question, value, answers)
                print()
    except ReportFileError as problem:
        return _not_checked(str(problem), fmt, {})
    if fmt == "json":
        print(json.dumps(check.to_dict(), indent=2, ensure_ascii=False))
    else:
        window = shutil.get_terminal_size((88, 24)).columns
        colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        name = "The report" if args.report == "-" else Path(args.report).name
        print(as_text(check, name, Path(args.ledger).name if args.ledger else None, width=window, colour=colour, holder_known=bool(args.holder)))
    return {"MATCHES": ALL_AGREE, "CONTRADICTS": WRONG}.get(check.verdict, NEEDS_A_PERSON)


def _not_checked(message: str, fmt: str, more: Mapping[str, Any]) -> int:
    if fmt == "json":
        print(json.dumps({"error": message, "checked": False, **more}, indent=2, ensure_ascii=False), file=sys.stderr)
    else:
        print(message, file=sys.stderr)
    return CANNOT_CHECK


def run_sealed(path: str, form: str) -> int:
    """Say whether a sealed review is as it was sealed, and by whom."""
    from .signed_review import ReviewError, open_review, seal_code

    file = Path(path)
    try:
        raw = file.read_bytes()
        review = open_review(raw)
    except OSError:
        print(f"I cannot open {path}.", file=sys.stderr)
        return CANNOT_CHECK
    except ReviewError as problem:
        print(json.dumps({"unchanged": False, "problem": str(problem)}) if form == "json" else f"{file.name}: {problem}")
        return WRONG
    signed, counts, code = review["signed_by"], review["check"]["counts"], seal_code(raw)
    if form == "json":
        print(json.dumps({"unchanged": True, "seal_code": code, "sealed_at": review["sealed_at"], "signed_by": signed, "counts": counts, "settled": review["settled"]}, indent=2, ensure_ascii=False))
        return ALL_AGREE
    against = sum(a["against_the_records"] for a in review["settled"])
    page = _Page(min(shutil.get_terminal_size((88, 24)).columns, 88), False)
    page.write(f"{file.name} is as it was sealed on {_day(review['sealed_at'][:10])} by {signed['name']}{', ' + signed['role'] if signed['role'] else ''}.")
    page.write(f"Seal code {code}. Compare it with the one on the signed review sheet.")
    page.write(f"{_count(counts['MATCHES'], 'statement')} agreed with the records. {_count(len(review['settled']), 'was', 'were')} settled by a person" + (f", {against} of them against the records." if against else "."))
    print("\n".join(page.lines))
    return ALL_AGREE
