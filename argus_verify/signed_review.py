"""Sign for what records cannot prove: every open statement gets a name and the place of its evidence, then all is sealed.

Three files come out of it. The sealed file holds the report, what the check found, and who answered for the rest. The review
sheet is the same on paper, with a line for a signature. The filing file is a FinCEN SAR in XML, and it is called ready only
when FinCEN's published rules find nothing missing.

The seal is a fingerprint of everything in the file. Anybody can check that a file still fits its seal; the seal code printed
on the signed sheet shows that it is that file and not another one sealed later. It does not prove who typed a name.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from html import escape
from typing import Any

from .canonical import CanonicalError, canonical_digest, canonical_json, loads_strict_json
from .fincen_xml import FilingInstitutionConfig, FinCENCompilationResult, compile_fincen_sar_xml
from .ledger import AccountRecord, CanonicalLedger, EntityRecord, RelationshipRecord, TransactionRecord
from .proposer import NarrativeSections, ProposedInvestigation
from .report_check import ReportCheck

__all__ = ["FORMAT", "ReviewError", "Settled", "file_with_fincen", "open_review", "review_sheet", "seal_code", "seal_review", "what_is_open"]

FORMAT = "argus-signed-review-v1"
SIGNED_REVIEW_DOMAIN = b"argus.signed.review.v1"
_LEAST = {"by": 3, "evidence": 5}
_NO_ANSWER = frozenset({
    "nothing", "none", "no evidence", "unknown", "not known", "not applicable", "not available", "no idea", "don't know", "dont know", "do not know", "i don't know", "nowhere", "no where", "later", "to do", "to follow", "pending", "missing",
})


class ReviewError(ValueError):
    """A review cannot be sealed or opened. The message says why, for a person."""


@dataclass(frozen=True)
class Settled:
    """Who answers for a statement, and where the evidence is."""

    by: str
    evidence: str


def _said(text: str) -> str:
    return " ".join(str(text or "").split())


def _is_a_place(evidence: str) -> bool:
    """Whether it can be the place of evidence. "nothing" and "?????" are not."""
    said = _said(evidence).lower().strip(" .!?-")
    return len(said) >= _LEAST["evidence"] and said not in _NO_ANSWER and len(set(said)) > 2


def what_is_open(check: ReportCheck, settled: Mapping[int, Settled], signed_by: str = "x" * 8) -> list[str]:
    """Everything that stands between this report and a signature, one sentence each."""
    found = []
    if not check.compared_with_records:
        found.append("The report was not compared with any records.")
    for s in check.statements:
        if s.status not in ("NEEDS_A_PERSON", "CONTRADICTS"):
            continue
        answer = settled.get(s.number)
        if answer is None or len(_said(answer.by)) < _LEAST["by"] or not _is_a_place(answer.evidence):
            what = "does not match the records. Correct it, or say who stands by it and where the evidence is" if s.status == "CONTRADICTS" else "needs a name and where the evidence is"
            found.append(f"Statement {s.number} {what}.")
    if len(_said(signed_by)) < _LEAST["by"]:
        found.append("Nobody has signed yet.")
    return found


def seal_review(
    *, text: str, check: ReportCheck, settled: Mapping[int, Settled], signed_by: str, role: str, sealed_at: datetime,
    report_name: str = "", records_name: str = "", records_sha256: str = "", holder: str = "", changes: Sequence[Mapping[str, str]] = (),
) -> bytes:
    """The sealed file. Raises `ReviewError` while anything is open. `changes`: what was corrected since the report was opened."""
    if still := what_is_open(check, settled, signed_by):
        raise ReviewError(" ".join(still[:3]) + (f" And {len(still) - 3} more." if len(still) > 3 else ""))
    numbers = {s.number: s.status for s in check.statements}
    review = {
        "format": FORMAT, "sealed_at": sealed_at.replace(microsecond=0).isoformat(), "signed_by": {"name": _said(signed_by), "role": _said(role)},
        "report": {"name": report_name, "text": text, "changes": [{"was": str(c["was"]), "now": str(c["now"])} for c in changes]},
        "records": {"name": records_name, "sha256": records_sha256, "holder": holder, "count": check.record_count, "from": check.records_from, "to": check.records_to, "not_in_the_report": len(check.unmentioned_record_ids)},
        "check": {
            "version": check.version, "counts": check.counts, "digest": check.to_dict()["digest"],
            "statements": [{"number": s.number, "status": s.status, "text": s.text, "found": [p.found for p in s.problems] or [s.reason], "records": list(s.record_ids)} for s in check.statements],
        },
        "settled": [
            {"statement": n, "by": _said(a.by), "evidence": _said(a.evidence), "against_the_records": numbers[n] == "CONTRADICTS"}
            for n, a in sorted(settled.items()) if numbers.get(n) in ("NEEDS_A_PERSON", "CONTRADICTS")
        ],
    }
    return _written(review)


def _written(review: Mapping[str, Any]) -> bytes:
    """One way of writing it only, so that a change of a single byte, even of a space, no longer fits."""
    return canonical_json({"review": review, "seal": canonical_digest(review, domain=SIGNED_REVIEW_DOMAIN)}) + b"\n"


def open_review(raw: bytes) -> dict[str, Any]:
    """The review in a sealed file. Raises `ReviewError` when the file is not as it was sealed."""
    changed = "This file was changed after it was sealed. Do not rely on it."
    try:
        held = loads_strict_json(raw.decode("utf-8"))
    except (UnicodeDecodeError, CanonicalError, json.JSONDecodeError):
        raise ReviewError(changed if FORMAT.encode() in raw else "This is not a sealed review.") from None
    review = held.get("review") if isinstance(held, dict) else None
    if not isinstance(review, dict) or review.get("format") != FORMAT:
        raise ReviewError(changed if FORMAT.encode() in raw else "This is not a sealed review.")
    if _written(review) != raw:
        raise ReviewError(changed)
    return review


def seal_code(raw: bytes) -> str:
    """The seal as a person can compare it: "7F3A-09C1-..."."""
    digest = str(loads_strict_json(raw.decode("utf-8"))["seal"])
    return "-".join(re.findall("....", digest.upper()[:32]))


# ── On paper ─────────────────────────────────────────────────────────────────────────────────────

_STYLE = (
    "body{font:10.5pt/1.4 Georgia,serif;color:#111;max-width:46rem;margin:2rem auto;padding:0 1rem}h1{font-size:15pt;margin:0 0 .2rem}h2{font-size:11pt;margin:1rem 0 .3rem}"
    "p{margin:.2rem 0}table{border-collapse:collapse;width:100%}td,th{text-align:left;vertical-align:top;border-top:1px solid #999;padding:.25rem .5rem .25rem 0;font-size:9.5pt}"
    ".code{font-family:Consolas,monospace;font-size:11pt}.line{display:inline-block;width:18rem;border-bottom:1px solid #111;height:2rem}.small{font-size:9pt;color:#444}"
    "@page{margin:14mm}@media print{body{margin:0;max-width:none;padding:0}}"
)


def _day(iso: str | None) -> str:
    return f"{date.fromisoformat(iso):%B} {date.fromisoformat(iso).day}, {iso[:4]}" if iso else ""


def review_sheet(raw: bytes) -> str:
    """The review on one page, to print and sign. Made from the sealed file alone, so the two cannot differ."""
    review = open_review(raw)
    counts, records, signed = review["check"]["counts"], review["records"], review["signed_by"]
    texts = {s["number"]: s for s in review["check"]["statements"]}
    rows = "".join(
        f"<tr><td>{a['statement']}</td><td>{escape(texts[a['statement']]['text'][:220])}{'...' if len(texts[a['statement']]['text']) > 220 else ''}"
        + (f"<br><b>Does not match the records:</b> {escape(' '.join(texts[a['statement']]['found'])[:260])}" if a["against_the_records"] else "")
        + f"</td><td>{escape(a['by'])}</td><td>{escape(a['evidence'])}</td></tr>"
        for a in review["settled"]
    )
    against = sum(a["against_the_records"] for a in review["settled"])
    about = f"{records['name']}, {records['count']} transactions, {_day(records['from'])} to {_day(records['to'])}" + (f", account of {records['holder']}" if records["holder"] else "")
    left = f"<p>{records['not_in_the_report']} of these transactions are not mentioned in the report.</p>" if records["not_in_the_report"] else ""
    settled = f"<h2>Settled by a person</h2><table><tr><th>No.</th><th>Statement</th><th>Who answers for it</th><th>Where the evidence is</th></tr>{rows}</table>" if rows else "<p>No statement was left for a person to settle.</p>"
    corrected = "".join(f"<tr><td>{escape(c['was']) or '(nothing)'}</td><td>{escape(c['now']) or '(taken out)'}</td></tr>" for c in review["report"].get("changes", ()))
    corrected = f"<h2>Changed since the report was opened</h2><table><tr><th>It said</th><th>It says now</th></tr>{corrected}</table>" if corrected else ""
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Review sheet</title><style>{_STYLE}</style></head><body>'
        f"<h1>Review of a suspicious activity report</h1><p>{escape(review['report']['name'] or 'Report')}</p>"
        f"<p>Compared with: {escape(about)}</p>{left}"
        f"<h2>What the check found</h2><p>{counts['MATCHES']} statements agree with the records. {counts['NEEDS_A_PERSON']} cannot be shown by the records and were settled by a person."
        f"{f' <b>{against} do not match the records and were signed for all the same.</b>' if against else ' None contradicts them.'}</p>{corrected}{settled}"
        f"<h2>Signed</h2><p>{escape(signed['name'])}{', ' + escape(signed['role']) if signed['role'] else ''}, {_day(review['sealed_at'][:10])}</p>"
        f'<p>Signature <span class="line"></span></p><p>Seal code <span class="code">{seal_code(raw)}</span></p>'
        '<p class="small">The sealed file belongs to this sheet when ARGUS shows the same code for it. The seal proves that nothing in the file was changed. It does not prove who typed a name. '
        "Whether to file, and what the report leaves out, was not checked. Confidential: a report and the fact that it exists may not be disclosed (31 U.S.C. 5318(g)(2)).</p></body></html>\n"
    )


# ── For FinCEN ───────────────────────────────────────────────────────────────────────────────────

_SUBJECT = "SUBJECT"


def file_with_fincen(
    raw: bytes, ledger: CanonicalLedger, *, bank: Mapping[str, Any], subject: Mapping[str, Any], subject_name: str, account_number: str,
    kinds: Sequence[str], amount: str, first: str, last: str,
) -> FinCENCompilationResult:
    """The signed report as a FinCEN SAR. `bank` and `subject` are what the records do not hold; what is missing keeps it a draft."""
    review = open_review(raw)
    name, number = _said(subject_name), re.sub(r"[^0-9A-Za-z]", "", account_number)
    if not name:
        raise ReviewError("Say whom the report is about.")
    if not number:
        raise ReviewError("Give the number of the account.")
    try:
        opened, closed, total = date.fromisoformat(first), date.fromisoformat(last), Decimal(amount.replace(",", "").replace("$", "").strip())
    except (ValueError, InvalidOperation):
        raise ReviewError("Give the amount as a number and both dates.") from None
    if opened > closed or total <= 0:
        raise ReviewError("The first day must not be after the last, and the amount must be more than zero.")
    within = [t for t in ledger.transactions.values() if opened.isoformat() <= t.event_at[:10] <= closed.isoformat()]
    if not within:
        raise ReviewError("The records hold no transaction between these two days.")
    kept = [_moved(t, number) for t in within]
    accounts = {a: ledger.accounts[a] for t in kept for a in (t.source_account_id, t.target_account_id) if a and a != number and a in ledger.accounts}
    is_firm = bool(subject.get("is_organization"))
    own = CanonicalLedger.build(
        namespace="signed_review", entities=[EntityRecord(id=_SUBJECT, entity_type="BUSINESS" if is_firm else "PERSON", name=name)],
        accounts=[AccountRecord(id=number, account_type="CHECKING", currency="USD"), *accounts.values()],
        relationships=[RelationshipRecord(id="OWNS", entity_id=_SUBJECT, account_id=number, role="OWNER", valid_from="1900-01-01T00:00:00Z")], transactions=kept,
    )
    text = str(review["report"]["text"])
    proposal = ProposedInvestigation(
        case_id="SIGNED-REVIEW", subject_id=_SUBJECT, disposition="SAR_ESCALATION_DRAFT", classification="PRE_SAR_INVESTIGATION", cited_event_ids=sorted(t.id for t in kept),
        cited_entity_ids=[_SUBJECT], cited_account_ids=[number], factual_claims=[], typologies=list(kinds) or ["OTHER_SUSPICIOUS"],
        sections=NarrativeSections(who=name, what="See the report.", where="See the report.", when=f"{first} to {last}", why="See the report.", how="See the report."),
    )
    institution = FilingInstitutionConfig.from_dict({**bank, "subjects": {_SUBJECT: dict(subject)}})
    return compile_fincen_sar_xml(proposal, own, text, {"USD": str(total)}, institution=institution)


def _moved(transaction: TransactionRecord, number: str) -> TransactionRecord:
    """The same transaction, with the account's own number where a statement only says "this account"."""
    def own(account: str | None) -> str | None:
        return number if account == "STATEMENT-ACCOUNT" else account

    return transaction.model_copy(update={"source_account_id": own(transaction.source_account_id), "target_account_id": own(transaction.target_account_id)})
