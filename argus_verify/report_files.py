"""The one door to the report check: the command line, Python, AI agents, the server and the page all come in here.

It takes files as people have them. The report may be text or a Word file. The records may be a bank statement or a table as
CSV or Excel, an export of a monitoring system, or ARGUS's own ledger. When a file can be read in two ways it asks one plain
question (`StatementQuestion`) and does not guess.
"""
from __future__ import annotations

import base64
import binascii
import csv
import io
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from .adapters.statement import StatementError, StatementQuestion, looks_like_statement, read_statement
from .adapters.tms_intake import TMSIntakeError, detect_tms_preset, ingest_external_tms_export
from .canonical import CanonicalError, loads_strict_json, sha256_hex
from .ledger import CanonicalLedger, LedgerError
from .office_files import OfficeFileError, Sheet, read_excel, read_word
from .report_check import MAX_REPORT_CHARACTERS, ReportCheck
from .report_check import check_report as _check

__all__ = ["REQUEST_SCHEMA", "ReportFileError", "StatementQuestion", "check_report", "check_request", "read_records", "read_report"]

_OLD_OFFICE = b"\xd0\xcf\x11\xe0"
_MAX_REPORT_BYTES = 40 * 1024 * 1024


class ReportFileError(ValueError):
    """A file cannot be used. The message says why and what to do, in plain words."""


@dataclass(frozen=True)
class RecordsRead:
    """The records, and what was understood while reading them."""

    ledger: CanonicalLedger
    notes: tuple[str, ...] = ()


def _bytes_of(source: Path | bytes, what: str) -> bytes:
    if isinstance(source, bytes):
        return source
    try:
        if source.stat().st_size > _MAX_REPORT_BYTES:
            raise ReportFileError(f"{source.name} is too large to read.")
        return source.read_bytes()
    except FileNotFoundError:
        raise ReportFileError(f"There is no file {source}.") from None
    except IsADirectoryError:
        raise ReportFileError(f"{source} is a folder. Give me the {what} itself.") from None
    except PermissionError:
        raise ReportFileError(f"{source} is a folder. Give me the {what} itself." if source.is_dir() else f"I may not open {source}. Close it elsewhere and try again.") from None


def _as_path(source: Path | bytes | str) -> Path | bytes | None:
    """A file, its content, or None for text that was handed over as it is."""
    if not isinstance(source, str):
        return source
    if "\n" in source or len(source) > 1_000 or not source.strip():
        return None
    try:
        return Path(source) if Path(source).is_file() else None
    except (OSError, ValueError):
        return None


# ── The report ───────────────────────────────────────────────────────────────────────────────────


def read_report(source: Path | bytes | str) -> tuple[str, tuple[str, ...]]:
    """The text of a report and plain notes about it. A string is taken as a file's name when there is one, else as the text."""
    given = _as_path(source)
    if given is None:
        assert isinstance(source, str)
        text, notes = source, tuple[str, ...]()
    else:
        text, notes = _report_text(_bytes_of(given, "report"))
    if not text.strip():
        raise ReportFileError("The report is empty.")
    if len(text) > MAX_REPORT_CHARACTERS:
        raise ReportFileError(f"The report is longer than {MAX_REPORT_CHARACTERS:,} characters.")
    return text, notes


def _report_text(raw: bytes) -> tuple[str, tuple[str, ...]]:
    if raw.startswith(b"PK\x03\x04"):
        if b"xl/workbook.xml" in raw:
            raise ReportFileError("This is an Excel file. The report comes first and the records after --ledger.")
        try:
            word = read_word(raw)
        except OfficeFileError as problem:
            raise ReportFileError(str(problem)) from None
        return word.text, word.notes
    if raw.startswith(b"%PDF-"):
        raise ReportFileError("This is a PDF. Copy the report's text into a text file or a Word file, then try again.")
    if raw.startswith(_OLD_OFFICE):
        raise ReportFileError("This is an old Word file (.doc) or one with a password. Save it as .docx without a password, then try again.")
    if raw.startswith(b"{\\rtf"):
        raise ReportFileError("This is an RTF file. Save it as .docx or as plain text, then try again.")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace"), ()
    if b"\x00" in raw:
        raise ReportFileError("This is not a text file. The report has to be plain text or a Word file (.docx).")
    try:
        return raw.decode("utf-8-sig"), ()
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace"), ()


# ── The records ──────────────────────────────────────────────────────────────────────────────────


def read_records(
    source: Path | bytes | str,
    *,
    day_first: bool | None = None,
    positive_is: Literal["in", "out"] | None = None,
    currency: str = "USD",
    roles: Mapping[str, str] | None = None,
) -> RecordsRead:
    """Records from a statement, a table, an export or a ledger. Raises `StatementQuestion` when one can be read two ways."""
    given = _as_path(source)
    if given is None:
        assert isinstance(source, str)
        raw, name = source.encode("utf-8"), "statement.csv"
        if "\n" not in source.strip():
            raise ReportFileError(f"There is no file {source}.")
    else:
        raw, name = _bytes_of(given, "statement"), given.name if isinstance(given, Path) else "statement.csv"
    notes: tuple[str, ...] = ()
    try:
        if raw.startswith(b"PK\x03\x04"):
            raw, notes = _excel_as_csv(raw, roles or {})
        elif raw.startswith(_OLD_OFFICE):
            raise ReportFileError("This is an old Excel file (.xls) or one with a password. Save it as .xlsx or CSV without a password, then try again.")
        elif raw.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] in (b"{", b"["):
            return RecordsRead(_ledger_of(raw))
        elif preset := _known_export(raw):
            return RecordsRead(ingest_external_tms_export(raw, spec_or_preset=preset, source_filename=name).ledger)
        read = read_statement(raw, filename=name, day_first=day_first, positive_is=positive_is, currency=currency, roles=roles)
    except (StatementQuestion, ReportFileError):
        raise
    except (StatementError, TMSIntakeError, OfficeFileError, LedgerError) as problem:
        raise ReportFileError(str(problem)) from None
    except ValueError:  # a name or a number that no record may hold
        raise ReportFileError("A name or an identifier in this file holds a character that cannot be used. Export it again, or remove the odd character.") from None
    return RecordsRead(read.ledger, (*notes, *read.rows_skipped))


def _ledger_of(raw: bytes) -> CanonicalLedger:
    try:
        data = loads_strict_json(raw.decode("utf-8-sig"))
        if not isinstance(data, dict):
            raise ReportFileError("This JSON file is not an ARGUS ledger. Give me the statement as CSV or Excel instead.")
        return CanonicalLedger.from_dict(data)
    except (CanonicalError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as problem:
        raise ReportFileError(f"This JSON file is not an ARGUS ledger: {problem}") from None


def _known_export(raw: bytes) -> str | None:
    """The monitoring system an export comes from, when its columns say so without doubt."""
    try:
        header = next(csv.reader(io.StringIO(raw[:65_536].decode("utf-8-sig"))), [])
        return detect_tms_preset(header)[0]
    except (TMSIntakeError, UnicodeDecodeError, csv.Error):
        return None


def _excel_as_csv(raw: bytes, roles: Mapping[str, str]) -> tuple[bytes, tuple[str, ...]]:
    """The sheet that holds the transactions, with every row where it stood."""
    sheets = read_excel(raw)
    fitting = [s for s in sheets if any(looks_like_statement(row, roles) for row in s.rows[:25])]
    chosen = max(fitting or sheets, key=lambda s: len(s.rows))
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(chosen.rows)
    return out.getvalue().encode("utf-8"), (*_which_sheet(chosen, fitting, sheets), *chosen.notes)


def _which_sheet(chosen: Sheet, fitting: Sequence[Sheet], sheets: Sequence[Sheet]) -> tuple[str, ...]:
    if len(sheets) == 1:
        return ()
    others = [f'"{s.name}"' for s in fitting if s is not chosen]
    also = f" {', '.join(others)} also hold{'s' if len(others) == 1 else ''} transactions, which were not read." if others else ""
    return (f'The transactions were read from the sheet "{chosen.name}".{also}',)


# ── The check ────────────────────────────────────────────────────────────────────────────────────


def check_report(
    report: Path | bytes | str,
    records: Path | bytes | str | CanonicalLedger | None = None,
    *,
    holder: str | None = None,
    account_number: str | None = None,
    subject_id: str | None = None,
    day_first: bool | None = None,
    positive_is: Literal["in", "out"] | None = None,
    currency: str = "USD",
    roles: Mapping[str, str] | None = None,
) -> ReportCheck:
    """Check every sentence of a report against the bank's records.

    `report` and `records` are paths, the content of a file, or text. Without records only contradictions inside the report
    are found. `holder` is the customer's name as the report writes it, when the statement does not print it.
    """
    text, notes = read_report(report)
    if records is None or isinstance(records, CanonicalLedger):
        read = RecordsRead(records) if records is not None else None
    else:
        read = read_records(records, day_first=day_first, positive_is=positive_is, currency=currency, roles=roles)
    checked = _check(text, read.ledger if read is not None else None, subject_id=subject_id, holder=holder, account_number=account_number)
    return replace(checked, report_sha256=sha256_hex(text.encode("utf-8")), notes=(*notes, *(read.notes if read is not None else ())))


# ── The same check for programs ──────────────────────────────────────────────────────────────────

# What an AI agent or another system sends. Text and files only: a name of a file on this machine is never opened.
REQUEST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "report": {"type": "string", "description": "The report's text."},
        "report_base64": {"type": "string", "description": "Instead of `report`: a .docx or text file, as base64."},
        "records": {"type": "string", "description": "The bank's records as CSV text: a statement, a table of transactions or an export of a monitoring system. Leave out to look only for contradictions inside the report."},
        "records_base64": {"type": "string", "description": "Instead of `records`: an .xlsx or CSV file, as base64."},
        "ledger": {"type": "object", "description": "Instead of `records`: an ARGUS ledger."},
        "holder": {"type": "string", "description": "The customer's name as the report writes it, when the records do not name them."},
        "account_number": {"type": "string", "description": "The number of the account the records belong to."},
        "subject_id": {"type": "string", "description": "The customer's id, when the records are a ledger or an export."},
        "dates": {"type": "string", "enum": ["month-first", "day-first"], "description": "How to read 04/05/2026 in the records."},
        "amounts": {"type": "string", "enum": ["in", "out"], "description": "Which way the money went when every amount is positive."},
        "columns": {"type": "object", "additionalProperties": {"type": "string"}, "description": "What a column holds when its heading does not say, such as {\"Received\": \"in\"}."},
        "currency": {"type": "string", "description": "The currency when the records do not say. USD unless given."},
    },
}


def _file_in(given: Mapping[str, Any], name: str) -> bytes | None:
    """A text or a base64 file from a request, as bytes, so that no text can ever be taken for a file's name."""
    text, encoded = given.get(name), given.get(f"{name}_base64")
    if text is not None and encoded is not None:
        raise ReportFileError(f"Send either {name} or {name}_base64, not both.")
    if encoded is None:
        return None if text is None else str(text).encode("utf-8")
    try:
        return base64.b64decode(str(encoded), validate=True)
    except (binascii.Error, ValueError):
        raise ReportFileError(f"{name}_base64 is not valid base64.") from None


def check_request(given: Mapping[str, Any]) -> dict[str, Any]:
    """Check a report that arrived as data. An unclear statement comes back as a question with its possible answers."""
    unknown = sorted(set(given) - set(REQUEST_SCHEMA["properties"]))
    if unknown:
        raise ReportFileError(f"I do not know {', '.join(unknown)}.")
    report = _file_in(given, "report")
    if report is None:
        raise ReportFileError("There is no report. Send its text as `report`.")
    records: bytes | CanonicalLedger | None = _file_in(given, "records")
    if given.get("ledger") is not None:
        if records is not None:
            raise ReportFileError("Send either records or a ledger, not both.")
        records = _ledger_of(json.dumps(given["ledger"]).encode("utf-8"))
    dates, amounts, columns = given.get("dates"), given.get("amounts"), given.get("columns") or {}
    if dates not in (None, "month-first", "day-first") or amounts not in (None, "in", "out") or not isinstance(columns, Mapping):
        raise ReportFileError('`dates` is "month-first" or "day-first", `amounts` is "in" or "out", and `columns` maps headings to what they hold.')
    try:
        check = check_report(
            report, records, holder=given.get("holder"), account_number=given.get("account_number"), subject_id=given.get("subject_id"),
            day_first=None if dates is None else dates == "day-first", positive_is=amounts, currency=str(given.get("currency") or "USD").upper(),
            roles={str(k): str(v) for k, v in columns.items()},
        )
    except StatementQuestion as question:
        answers = [{"means": means, "send": _as_argument(question.option, value, columns)} for means, value in question.choices.items()]
        return {"checked": False, "question": question.question, "answers": answers, **({"otherwise": question.otherwise} if question.otherwise else {})}
    return {"checked": True, **check.to_dict()}


def _as_argument(option: str, value: str, columns: Mapping[str, Any]) -> dict[str, Any]:
    if option == "day_first":
        return {"dates": "day-first" if value == "true" else "month-first"}
    if option == "positive_is":
        return {"amounts": value}
    heading, _, meaning = value.rpartition("=")
    return {"columns": {**columns, heading: meaning}}
