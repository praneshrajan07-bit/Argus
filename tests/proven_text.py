"""Drafts for tests that are about something other than their wording.

A draft is only sealed clean, and only approved without answers, when the records prove every sentence
in it. Tests of signatures, transport or time stamps need such a draft. `with_proven_text` keeps every
sentence the ledger shows and replaces the rest by a note on method, which makes no claim.
"""
from __future__ import annotations

from argus_verify.ledger import CanonicalLedger
from argus_verify.open_statements import review_free_text
from argus_verify.proposer import ProposedInvestigation

NO_CLAIM = "Checked against the pinned canonical ledger."


def with_proven_text(proposal: ProposedInvestigation, ledger: CanonicalLedger) -> ProposedInvestigation:
    opened, refuted, _ = review_free_text(proposal, ledger)
    fields = {s.field for s in opened} | {r.field for r in refuted}
    if not any(f.startswith(("sections.", "factual_claims[", "interpretations[")) for f in fields):
        return proposal
    sections = proposal.sections.model_copy(update={name.split(".")[1]: NO_CLAIM for name in fields if name.startswith("sections.")})
    claims = [c.model_copy(update={"statement": NO_CLAIM}) if f"factual_claims[{i}].statement" in fields else c for i, c in enumerate(proposal.factual_claims)]
    interpretations = [i for i in proposal.interpretations if f"interpretations[{i.interpretation_id}].text" not in fields]
    # A sentence that stands in two places is reported once, so look again.
    return with_proven_text(proposal.model_copy(update={"sections": sections, "factual_claims": claims, "interpretations": interpretations}), ledger)
