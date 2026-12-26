"""One report and one set of records, kept open while somebody works on the report.

The public page runs this inside the browser tab: the same engine as everywhere else, with nothing uploaded. Records are read
once and the text is checked again after every change. Messages go in and out as JSON text, because the tab knows no Python.
"""
from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from difflib import SequenceMatcher
from typing import TYPE_CHECKING, Any

from .adapters.statement import StatementQuestion
from .canonical import sha256_hex
from .report_check import check_text
from .report_files import ReportFileError, read_records, read_report
from .report_files import _as_argument as _answer_of
from .report_records import HOME, Records

if TYPE_CHECKING:
    from .ledger import CanonicalLedger

__all__ = ["ReportSession", "what_was_changed"]

_MAX_ROWS_SHOWN = 5_000


_MAX_CHANGES = 60


def what_was_changed(before: str, after: str) -> list[dict[str, str]]:
    """Every place where the words of a report differ from those it was opened with, so that nobody has to remember them."""
    old, new = before.split(), after.split()
    first = next((i for i, (a, b) in enumerate(zip(old, new, strict=False)) if a != b), min(len(old), len(new)))
    last = next((i for i, (a, b) in enumerate(zip(reversed(old[first:]), reversed(new[first:]), strict=False)) if a != b), min(len(old), len(new)) - first)
    was, now = old[first : len(old) - last], new[first : len(new) - last]
    if not was and not now:
        return []
    if len(was) * len(now) > 4_000_000:  # two different reports
        return [{"was": _short(was), "now": _short(now)}]
    steps = [s for s in SequenceMatcher(None, was, now, autojunk=False).get_opcodes() if s[0] != "equal"]
    return [{"was": _short(was[a:b]), "now": _short(now[c:d])} for _, a, b, c, d in steps[:_MAX_CHANGES]]


def _short(words: list[str]) -> str:
    text = " ".join(words)
    return text if len(text) <= 240 else f"{text[:200]}... ({len(words)} words)"


class ReportSession:
    """What one tab has open."""

    def __init__(self) -> None:
        self._records: Records | None = None
        self._ledger: CanonicalLedger | None = None
        self._sha256 = ""  # of the file with the records
        self._notes: tuple[str, ...] = ()

    def handle(self, message: str) -> str:
        """Answer one message. A file that cannot be used comes back as a sentence a person can act on, never as an exception."""
        try:
            given = json.loads(message)
            answer = {"open_report": self._open_report, "open_records": self._open_records, "forget_records": self._forget_records, "check": self._check, "seal": self._seal,
                      "open_sealed": self._open_sealed, "file": self._file}[given["do"]](given)
            return json.dumps({"ok": True, **answer})
        except (ReportFileError, _review_error()) as problem:
            return json.dumps({"ok": False, "problem": str(problem)})

    @staticmethod
    def _bytes(given: Mapping[str, Any]) -> bytes:
        try:
            return base64.b64decode(str(given["file"]), validate=True)
        except (binascii.Error, ValueError):
            raise ReportFileError("The file did not arrive whole. Please open it again.") from None

    def _open_report(self, given: Mapping[str, Any]) -> dict[str, Any]:
        text, notes = read_report(self._bytes(given))
        return {"text": text, "notes": list(notes)}

    def _open_records(self, given: Mapping[str, Any]) -> dict[str, Any]:
        """Read the records. One that can be read in two ways comes back as a question, with what to send for each answer."""
        told: Mapping[str, Any] = given.get("told") or {}
        raw = self._bytes(given)
        dates, columns = told.get("dates"), told.get("columns") or {}
        try:
            read = read_records(
                raw, day_first=None if dates is None else dates == "day-first", positive_is=told.get("amounts"),
                currency=str(told.get("currency") or "USD").upper(), roles={str(k): str(v) for k, v in columns.items()},
            )
        except StatementQuestion as question:
            return {"question": question.question, "otherwise": question.otherwise, "answers": [{"means": means, "told": {**told, **_answer_of(question.option, value, columns)}} for means, value in question.choices.items()]}
        self._records, self._ledger, self._sha256 = Records(read.ledger, holder=told.get("holder") or None), read.ledger, sha256_hex(raw)
        self._notes = read.notes
        return {"records": self._shown(self._records), "notes": list(read.notes)}

    def _forget_records(self, given: Mapping[str, Any]) -> dict[str, Any]:
        self._records, self._ledger, self._notes, self._sha256 = None, None, (), ""
        return {}

    @staticmethod
    def _shown(records: Records) -> dict[str, Any]:
        """The records as a table for a person: the row in their own file, the words the bank printed, money in and money out."""
        shown = records.own or records
        rows = [
            {
                "id": r.record_id, "row": r.row_number, "date": r.day.isoformat(), "text": r.memo or " to ".join(filter(None, (_name(records, r.source), _name(records, r.target)))),
                "in": str(r.amount) if r.inflow is True else None, "out": str(r.amount) if r.inflow is False else None, "between": str(r.amount) if r.inflow is None else None,
                "place": records.branches.get(r.record_id), "currency": r.currency, "balance": None if r.balance is None else str(r.balance),
            }
            for r in shown.rows[:_MAX_ROWS_SHOWN]
        ]
        holder = records.display.get(HOME, "")
        return {"rows": rows, "count": len(shown.rows), "holder": "" if holder == "the account" else holder, "whose_is_known": records.home_known}

    def _check(self, given: Mapping[str, Any]) -> dict[str, Any]:
        text = str(given.get("text") or "")
        if not text.strip():
            return {"check": None}
        try:
            check = check_text(text, self._records)
        except ValueError as problem:
            raise ReportFileError(f"{problem}.") from None
        answer: dict[str, Any] = {"check": {**check.to_dict(), "report_sha256": sha256_hex(text.encode("utf-8")), "notes": list(self._notes)}}
        if isinstance(opened := given.get("opened"), str):
            answer["changes"] = what_was_changed(opened, text)
        return answer


    # ── signing: loaded only when somebody signs ──

    def _seal(self, given: Mapping[str, Any]) -> dict[str, Any]:
        """Check the text once more, and seal exactly that with the answers a person gave."""
        from .signed_review import Settled, review_sheet, seal_code, seal_review

        text = str(given.get("text") or "")
        holder = self._records.display.get(HOME, "") if self._records is not None else ""
        settled = {int(n): Settled(str(a.get("by") or ""), str(a.get("evidence") or "")) for n, a in dict(given.get("settled") or {}).items()}
        if not text.strip():
            raise ReportFileError("There is no report to sign.")
        sealed = seal_review(
            text=text, check=check_text(text, self._records), settled=settled, signed_by=str(given.get("signed_by") or ""), role=str(given.get("role") or ""), sealed_at=datetime.now(UTC),
            report_name=str(given.get("report_name") or ""), records_name=str(given.get("records_name") or ""), records_sha256=self._sha256, holder="" if holder == "the account" else holder,
            changes=what_was_changed(opened, text) if isinstance(opened := given.get("opened"), str) else (),
        )
        return {"sealed": sealed.decode("utf-8"), "sheet": review_sheet(sealed), "code": seal_code(sealed)}

    def _open_sealed(self, given: Mapping[str, Any]) -> dict[str, Any]:
        from .signed_review import open_review, review_sheet, seal_code

        raw = self._bytes(given)
        return {"review": open_review(raw), "code": seal_code(raw), "sheet": review_sheet(raw)}

    def _file(self, given: Mapping[str, Any]) -> dict[str, Any]:
        """The filing file. It is ready when FinCEN's published rules find nothing missing; otherwise what is missing is listed."""
        from .signed_review import file_with_fincen

        if self._ledger is None:
            raise ReportFileError("There are no records to file from.")
        try:
            made = file_with_fincen(
                str(given["sealed"]).encode("utf-8"), self._ledger, bank=given.get("bank") or {}, subject=given.get("subject") or {}, subject_name=str(given.get("subject_name") or ""),
                account_number=str(given.get("account_number") or ""), kinds=[str(k) for k in given.get("kinds") or ()], amount=str(given.get("amount") or ""), first=str(given.get("first") or ""),
                last=str(given.get("last") or ""),
            )
        except ValueError as problem:
            raise ReportFileError(str(problem)) from None
        return {"xml": made.xml_bytes.decode("utf-8"), "ready": made.filing_readiness == "EFILING_SUBMISSION_READY", "missing": list(made.placeholder_warnings), "rounded": made.fincen_whole_dollar_usd}


def _review_error() -> type[ValueError]:
    from .signed_review import ReviewError

    return ReviewError


def _name(records: Records, keys: frozenset[str]) -> str:
    return next((records.display[k] for k in sorted(keys, key=lambda k: not k.startswith("party:")) if k in records.display and k != HOME), records.display.get(HOME, "") if HOME in keys else "")
