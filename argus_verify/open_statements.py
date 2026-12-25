"""Find the sentences of a draft that the records do not prove, so that a person answers for each.

A draft carries free text in many places: the six narrative sections, analyst interpretations, reasons
for leaving a transaction out, notes on method. Anything written there reaches the reader under the
same verdict as the proven figures. This module goes through all of it, sentence by sentence.

What the records prove needs nobody. What they contradict is a violation. Everything else becomes an
open item: the draft cannot be approved, and no filing leaves it, until a named person has said where
the evidence is.
"""
from __future__ import annotations

import re
import threading
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, NamedTuple

from .ir_types import NarrativeSectionName, TypedHole
from .ledger import CanonicalLedger
from .proposer import ProposedInvestigation
from .report_check import check_text, is_method_note
from .report_records import Records
from .report_text import Problem, hidden_characters

UNPROVEN_STATEMENT = "UNPROVEN_STATEMENT"
_MAX_QUOTE = 1_700


@dataclass(frozen=True)
class OpenStatement:
    """A sentence the records can neither show nor rule out. It needs a named person."""

    hole_id: str
    field: str
    section: NarrativeSectionName
    text: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"hole_id": self.hole_id, "field": self.field, "section": self.section, "text": self.text, "reason": self.reason}

    def as_hole(self) -> TypedHole:
        """The same sentence as an open item of the draft. Hidden characters are shown, not carried along."""
        shown = "".join("\N{REPLACEMENT CHARACTER}" if i in set(hidden_characters(self.text)) else ch for i, ch in enumerate(self.text))
        quoted = re.sub(r"\s+", " ", shown).strip()
        cut = quoted[:_MAX_QUOTE] + (" ..." if len(quoted) > _MAX_QUOTE else "")
        return TypedHole(hole_id=self.hole_id, hole_kind="UNPROVEN_STATEMENT", section=self.section, summary=f"The records do not show this statement: {cut}")


def still_open(found: Iterable[OpenStatement], holes: Iterable[TypedHole], *, answered_by: str | None) -> list[OpenStatement]:
    """The sentences nobody has answered for.

    An answer counts only for the exact sentence, and only from the reviewer whose signature or login
    was checked. A draft that arrives with its own answers filled in gets no credit for them.
    """
    if answered_by is None or not answered_by.strip():
        return list(found)
    answered = {h.hole_id: h.summary for h in holes if h.hole_kind == UNPROVEN_STATEMENT and h.resolved_by is not None and h.resolved_by.strip() == answered_by.strip()}
    return [s for s in found if answered.get(s.hole_id) != s.as_hole().summary]


@dataclass(frozen=True)
class RefutedStatement:
    """A sentence the records, or the draft itself, contradict."""

    field: str
    text: str
    problem: Problem


def _free_text(proposal: ProposedInvestigation) -> Iterator[tuple[str, NarrativeSectionName, str]]:
    """Every place where a person or a model can write what they like: `(field, section, text)`."""
    if proposal.claim_ir is None:
        texts: tuple[tuple[NarrativeSectionName, str], ...] = (
            ("WHO", proposal.sections.who), ("WHAT", proposal.sections.what), ("WHERE", proposal.sections.where),
            ("WHEN", proposal.sections.when), ("WHY", proposal.sections.why), ("HOW", proposal.sections.how),
        )
        for section, text in texts:
            yield f"sections.{section.lower()}", section, text
        for index, claim in enumerate(proposal.factual_claims):
            yield f"factual_claims[{index}].statement", "WHAT", claim.statement
    else:
        # The sections were compiled from typed bindings and recompiled during verification. Two free fields remain.
        yield "claim_ir.methodology_note", "HOW", proposal.claim_ir.methodology_note
        for leg in proposal.claim_ir.event_legs:
            if leg.label:
                yield f"claim_ir.event_legs[{leg.binding_id}].label", leg.section, leg.label
    for item in proposal.interpretations:
        yield f"interpretations[{item.interpretation_id}].text", "WHY", item.text
    for exclusion in proposal.structured_exclusions:
        yield f"structured_exclusions[{exclusion.event_id}].rationale", "WHY", f"Reason given for leaving out {exclusion.event_id}: {exclusion.rationale}"
    for event_id, reason in sorted(proposal.excluded_event_explanations.items()):
        yield f"excluded_event_explanations[{event_id}]", "WHY", f"Reason given for leaving out {event_id}: {reason}"


class Review(NamedTuple):
    """What became of the free text of a draft."""

    opened: tuple[OpenStatement, ...]
    refuted: tuple[RefutedStatement, ...]
    confirmed: tuple[tuple[str, int, int], ...]  # (field, start, end) of each sentence that the cited transactions prove


_REMEMBERED = 128
_memory: OrderedDict[tuple[object, ...], Review] = OrderedDict()
_memory_lock = threading.Lock()


def review_free_text(
    proposal: ProposedInvestigation, ledger: CanonicalLedger, *, read_it: bool = True, ledger_digest: str | None = None
) -> Review:
    """Check all free text of a draft. `read_it=False` leaves it unread, and then all of it is open.

    The same text against the same records always gives the same result, so recent results are kept:
    a draft is verified again at sealing, at approval and in every audit.
    """
    texts = tuple(_free_text(proposal))
    cited = frozenset(proposal.cited_event_ids)
    key = (ledger_digest or ledger.ledger_digest(), proposal.subject_id, read_it, cited, texts)
    if {"statement_rows", "table_rows"} & set(ledger.reconciliation):  # descriptions that the ledger digest does not cover
        return _review(texts, proposal.subject_id, ledger, cited, read_it)
    with _memory_lock:
        known = _memory.get(key)
        if known is not None:
            _memory.move_to_end(key)
    if known is None:
        known = _review(texts, proposal.subject_id, ledger, cited, read_it)
        with _memory_lock:
            _memory[key] = known
            while len(_memory) > _REMEMBERED:
                _memory.popitem(last=False)
    return known


def _review(texts: Iterable[tuple[str, NarrativeSectionName, str]], subject_id: str, ledger: CanonicalLedger, cited: frozenset[str], read_it: bool) -> Review:
    opened: dict[str, OpenStatement] = {}
    refuted: list[RefutedStatement] = []
    confirmed: list[tuple[str, int, int]] = []
    records: Records | None = None
    of_the_draft: Records | None = None  # the cited transactions alone: "6 transfers totaling ..." speaks of those
    for field, section, text in texts:
        if not text.strip() or is_method_note(text):
            continue
        if read_it and records is None:
            records = Records(ledger, subject_id=subject_id)
            of_the_draft = Records(ledger, subject_id=subject_id, only=cited) if cited and (len(cited) < len(records.rows) or records.own is not None) else None
        nothing_hidden = not hidden_characters(text)  # they would shift the places that other checks report
        for statement in check_text(text, records if read_it else None).statements:
            if statement.status in ("MATCHES", "NO_CLAIM"):
                if statement.status == "MATCHES" and nothing_hidden and cited.issuperset(statement.record_ids):
                    confirmed.append((field, statement.start, statement.end))
                continue
            # Leaving transactions out is judged elsewhere; here a figure that fits the cited ones exactly is enough.
            if of_the_draft is not None and of_the_draft.rows and check_text(statement.text, of_the_draft, by_figures_only=True).verdict == "MATCHES":
                if nothing_hidden:
                    confirmed.append((field, statement.start, statement.end))
                continue
            refuted += [RefutedStatement(field, statement.text, p) for p in statement.problems]
            if statement.status == "NEEDS_A_PERSON":
                hole_id = f"STMT-{statement.digest()[:12]}"
                reason = statement.reason if read_it else "The text of this draft was not checked."
                opened.setdefault(hole_id, OpenStatement(hole_id, field, section, statement.text, reason))
    return Review(tuple(opened.values()), tuple(refuted), tuple(confirmed))
