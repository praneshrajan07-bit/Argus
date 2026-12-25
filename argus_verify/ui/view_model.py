"""Single-Source Immutable `InspectorViewModel`, 4-State Verdict Lattice & Zero-Salt Bundle Store.

Authoritative trust boundary:
  1. Never trusts unverified `manifest.json` self-descriptions (`verification.status`, `disposition`, etc.):
     every `InspectorViewModel` runs deterministic `verify_bundle_files` / `verify_bundle_zip` to produce
     an `OfflineAuditReport` before deriving the top-level 4-state verdict lattice.
  2. Structural `31 U.S.C. § 5318(g)(2)` zero-salt guarantee: `SealedInspectorArtifact` and
     `InspectorViewModel` cannot hold `salts_bytes` or `SaltedClaimTree` secrets by construction.
  3. Bounded thread-safe `InspectorBundleStore` indexes compiled bundles by both immutable `bundle_id`
     (`UUID v7`) and latest-revision `case_id`, pins built-in showcase cases outside eviction, and guards
     optional `ARGUS_BUNDLE_STORE_DIR` `.zip` reads with regex + `os.lstat` (`S_ISREG`/no-symlink) +
     `Path.is_relative_to`.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import threading
import time
import weakref
import zipfile
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from ..bundle import (
    BundleError,
    BundleSecurityError,
    CompiledBundle,
    OfflineAuditReport,
    _write_deterministic_zip_member,
    compute_bundle_payload_digest,
    read_hardened_bundle_zip,
    verify_bundle_files,
)
from ..canonical import atomic_write_bytes, canonical_digest, decimal_string, parse_utc_timestamp, sha256_hex
from ..confidentiality import assert_zero_privileged_material
from ..federation import WitnessQuorumPolicy
from ..ledger import CanonicalLedger, SourceFileMeta
from ..policy import BankPolicyPack, evaluate_policy_pack_exact, extract_subject_policy_metrics
from ..proposer import ProposedInvestigation
from ..smt_policy import is_smt_available
from ..trust_root import InstitutionalTrustRoot
from ..verifier import VERIFIER_VERSION
from .demo_seeds import build_raw_showcase_seeds
from .security import make_safe_dom_id, validate_inspector_id
from .spans import ResolvedProofSpan, SectionSegment, resolve_section_proof_spans

InspectorVerdict = Literal[
    "TAMPERED_OR_FAILED",
    "MLRO_HOLE_OPEN",
    "VERIFIED_PENDING_REVIEW",
    "VERIFIED_MLRO_APPROVED",
]

_UNRESOLVED_HOLE_APPROVAL_GATE_PREFIX: str = (
    "Independent MLRO/BSA reviewer approval envelope is mandatory: bundle carries "
)
_SAFE_CLI_IDENTIFIER_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")

VERDICT_METADATA: dict[InspectorVerdict, dict[str, str]] = {
    "TAMPERED_OR_FAILED": {
        "token": "[CRITICAL BREAK // TAMPERED_OR_FAILED]",
        "short_label": "TAMPERED OR FAILED",
        "border_geometry": "double",
        "css_class": "verdict-tampered",
        "guidance": (
            "Cryptographic, SQL completeness, policy, claim, or archive verification failed. "
            "Do NOT rely on narrative claims or file this package."
        ),
    },
    "MLRO_HOLE_OPEN": {
        "token": "[ACTION REQUIRED // MLRO_HOLE_OPEN]",
        "short_label": "MLRO TYPED HOLE OPEN",
        "border_geometry": "dashed",
        "css_class": "verdict-hole-open",
        "guidance": (
            "Cryptographic ledger proofs passed, but one or more Cyrus Omar TypedHoles (MLRO) "
            "remain unresolved. FinCEN SAR XML 2.0 is withheld pending independent MLRO judgment."
        ),
    },
    "VERIFIED_PENDING_REVIEW": {
        "token": "[UNAPPROVED DRAFT // VERIFIED_PENDING_REVIEW]",
        "short_label": "VERIFIED — PENDING INDEPENDENT MLRO REVIEW",
        "border_geometry": "dotted",
        "css_class": "verdict-pending",
        "guidance": (
            "All machine-verifiable proofs passed with zero unresolved TypedHoles, but independent "
            "reviewer Ed25519 approval (approval.json) is not yet attached. REVIEW_PACKAGE_NOT_FILED."
        ),
    },
    "VERIFIED_MLRO_APPROVED": {
        "token": "[SEALED & SIGNED // VERIFIED_MLRO_APPROVED]",
        "short_label": "VERIFIED & INDEPENDENTLY MLRO APPROVED",
        "border_geometry": "solid",
        "css_class": "verdict-approved",
        "guidance": (
            "All pinned proof morphisms (pi_INTAKE, pi_SETTLE, pi_SQL, pi_Z3, pi_IR, pi_TRACE, pi_COSE) and "
            "independent MLRO Ed25519 approval verified offline with zero unresolved TypedHoles. Filing remains an institutional act."
        ),
    },
}

STATUTORY_ANCHOR_CATALOG: tuple[tuple[str, str, str], ...] = (
    (
        "31 U.S.C. § 5324",
        "Structuring prohibition & sub-CTR rolling-window statutory floor",
        "BSA-FLOOR-STRUCTURING / BAAS-FLOOR-STRUCTURING / AMLW-FLOOR-STRUCTURING",
    ),
    (
        "31 CFR § 1020.320",
        "Suspicious activity reporting, 30-day clock (b)(3), layering & qualitative MLRO escalation",
        "BSA-ESC-LAYERING-CHAIN / BSA-ESC-SCATTER-GATHER / TypedHole (MLRO)",
    ),
    (
        "31 CFR § 1010.230",
        "CDD beneficial ownership temporal aggregation & 0-1 witness of amounts split over one owner's accounts",
        "BSA-UBO-SPLIT-AMOUNTS / owners_at(t)",
    ),
    (
        "31 CFR § 1010.520 (Section 314(a))",
        "Off-ledger law-enforcement information requests quarantined inside TypedHole (MLRO)",
        "EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
    ),
    (
        "FinCEN 91 FR 18704",
        "Outcomes-based AML/CFT program effectiveness & anti-defensive-SAR bidirectional gate",
        "UNGROUNDED_DEFENSIVE_SAR / 3-tier Z3 lattice",
    ),
    (
        "GENIUS Act (Pub. L. 119-27) & OCC 12 CFR Part 15",
        "6-decimal payment-stablecoin & agentic rails (USDC/PYUSD/x402/MPP) + >=1:1 reserve backing",
        "Exact Decimal 10^-6 conservation & FX USD_EQUIV scaling",
    ),
    (
        "Fed SR 26-2 / OCC 2026-13 / FDIC FIL-15-2026 Fn. 3",
        "GenAI/agentic models sit outside MRM safe harbor; deterministic non-LLM verification firewall",
        "Zero-LLM OfflineAuditReport + EU AI Act Art. 14 independence",
    ),
    (
        "31 U.S.C. § 5318(g)(2)",
        "BSA SAR confidentiality & anti-tipping-off isolation (zero salts, zero PII receipt, no-store)",
        "bsa_tipping_off_redacted=True + SaltedClaimTree root",
    ),
)

class BundleStoreSecurityError(ValueError):
    """Raised when a filesystem bundle-store lookup violates traversal or regular-file guards."""


def _assert_zero_salts_in_public_mapping(obj: Any) -> None:
    """Recursively verify zero 31 U.S.C. § 5318(g)(2) salt keys or private PEMs exist in public view state."""
    assert_zero_privileged_material(obj, context="public view model")


def derive_verdict_lattice(
    audit: OfflineAuditReport,
    *,
    unresolved_typed_hole_count: int,
) -> InspectorVerdict:
    """Derive the strict 4-state anti-gaslighting verdict exclusively from verified `OfflineAuditReport`."""
    if unresolved_typed_hole_count < 0:
        return "TAMPERED_OR_FAILED"
    # A file sealed before sentences were checked can be intact, even approved, and still say things nobody proved.
    unresolved_typed_hole_count += audit.unproven_statement_count
    awaiting_answer = audit.reviewer_signature_status == "MISSING" or audit.unproven_statement_count > 0
    hard_status_failure = (
        audit.compiler_signature_status != "VERIFIED"
        or audit.claim_verification_status != "VERIFIED"
        or audit.policy_status == "FAILED"
        or audit.sql_proof_status == "FAILED"
        or audit.settlement_anchor_status == "FAILED"
        or audit.claim_ir_status == "FAILED"
        or audit.intake_mapping_status == "FAILED"
        or audit.agent_trace_status == "FAILED"
        or audit.scitt_log_status in ("FAILED", "MISSING")
        or audit.witness_quorum_status in ("FAILED", "MISSING")
        or audit.fincen_xml_status in ("FAILED", "INVALID")
        or audit.provenance_status == "FAILED"
        or audit.reviewer_signature_status in ("FAILED", "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED")
    )
    non_hole_errors = [
        err
        for err in audit.errors
        if not (
            unresolved_typed_hole_count > 0
            and awaiting_answer
            and err.startswith(_UNRESOLVED_HOLE_APPROVAL_GATE_PREFIX)
        )
    ]
    hole_gate_only = (
        unresolved_typed_hole_count > 0
        and awaiting_answer
        and len(audit.errors) > 0
        and len(non_hole_errors) == 0
    )
    if hard_status_failure or non_hole_errors or (not audit.verified and not hole_gate_only):
        return "TAMPERED_OR_FAILED"
    if unresolved_typed_hole_count > 0:
        return "MLRO_HOLE_OPEN"
    if audit.reviewer_signature_status == "VERIFIED":
        return "VERIFIED_MLRO_APPROVED"
    return "VERIFIED_PENDING_REVIEW"


@dataclass(frozen=True)
class SealedInspectorArtifact:
    """Salt-free immutable bundle container suitable for bounded UI/inspector indexing.

    By construction, carries ZERO `salts_bytes` and ZERO `SaltedClaimTree` secrets.
    """

    bundle_id: str
    case_id: str
    revision_number: int
    narrative_bytes: bytes
    manifest_bytes: bytes
    signatures_bytes: bytes
    audit_receipt_bytes: bytes | None = None
    fincen_xml_bytes: bytes | None = None
    approval_bytes: bytes | None = None
    scitt_receipt_bytes: bytes | None = None
    scitt_cose_bytes: bytes | None = None
    scitt_statement_bytes: bytes | None = None
    scitt_quorum_bytes: bytes | None = None
    policy_pack_bytes: bytes | None = None
    compiler_public_key_pem: bytes | None = None
    reviewer_public_key_pem: bytes | None = None
    log_public_key_pem: bytes | None = None
    sql_public_key_pem: bytes | None = None
    settlement_public_key_pem: bytes | None = None
    intake_public_key_pem: bytes | None = None
    agent_trace_public_key_pem: bytes | None = None
    witness_quorum_policy: WitnessQuorumPolicy | None = None
    trust_root: InstitutionalTrustRoot | None = None
    trust_evaluation_time_utc: str | None = None
    require_approval: bool = False
    require_scitt: bool = False
    require_witness_quorum: bool = False
    archive_security_error: str | None = None
    showcase_slug: str | None = None
    showcase_label: str | None = None
    superseded_by_bundle_id: str | None = None
    superseded_by_revision: int | None = None

    @classmethod
    def from_compiled_bundle(
        cls,
        bundle: CompiledBundle,
        *,
        compiler_public_key_pem: bytes,
        approval_bytes: bytes | None = None,
        reviewer_public_key_pem: bytes | None = None,
        log_public_key_pem: bytes | None = None,
        sql_public_key_pem: bytes | None = None,
        settlement_public_key_pem: bytes | None = None,
        intake_public_key_pem: bytes | None = None,
        agent_trace_public_key_pem: bytes | None = None,
        witness_quorum_policy: WitnessQuorumPolicy | None = None,
        trust_root: InstitutionalTrustRoot | None = None,
        trust_evaluation_time_utc: str | None = None,
        require_approval: bool = False,
        require_scitt: bool = False,
        require_witness_quorum: bool = False,
        showcase_slug: str | None = None,
        showcase_label: str | None = None,
    ) -> SealedInspectorArtifact:
        """Project a `CompiledBundle` into a strictly salt-free `SealedInspectorArtifact`."""
        case_meta = bundle.manifest.get("case") if isinstance(bundle.manifest, Mapping) else {}
        case_id = str((case_meta or {}).get("case_id") or bundle.bundle_id)
        rev_raw = (case_meta or {}).get("revision_number", 1)
        rev = int(rev_raw) if isinstance(rev_raw, int) and not isinstance(rev_raw, bool) and rev_raw >= 1 else 1
        scitt_json_bytes: bytes | None = None
        if bundle.scitt_inclusion_proof is not None:
            from ..canonical import canonical_json

            scitt_json_bytes = canonical_json(bundle.scitt_inclusion_proof.to_dict())
        return cls(
            bundle_id=bundle.bundle_id,
            case_id=case_id,
            revision_number=rev,
            narrative_bytes=bundle.narrative_bytes,
            manifest_bytes=bundle.manifest_bytes,
            signatures_bytes=bundle.signatures_bytes,
            audit_receipt_bytes=bundle.audit_receipt_bytes,
            fincen_xml_bytes=bundle.fincen_xml_bytes,
            approval_bytes=approval_bytes,
            scitt_receipt_bytes=scitt_json_bytes,
            scitt_cose_bytes=bundle.scitt_cose_bytes,
            scitt_statement_bytes=bundle.scitt_statement_bytes,
            scitt_quorum_bytes=bundle.scitt_quorum_bytes,
            policy_pack_bytes=bundle.policy_pack_bytes,
            compiler_public_key_pem=compiler_public_key_pem,
            reviewer_public_key_pem=reviewer_public_key_pem,
            log_public_key_pem=log_public_key_pem,
            sql_public_key_pem=sql_public_key_pem,
            settlement_public_key_pem=settlement_public_key_pem,
            intake_public_key_pem=intake_public_key_pem,
            agent_trace_public_key_pem=agent_trace_public_key_pem,
            witness_quorum_policy=witness_quorum_policy,
            trust_root=trust_root,
            trust_evaluation_time_utc=trust_evaluation_time_utc,
            require_approval=require_approval,
            require_scitt=require_scitt,
            require_witness_quorum=require_witness_quorum,
            showcase_slug=showcase_slug,
            showcase_label=showcase_label,
        )


@dataclass(frozen=True)
class EntityRowVM:
    entity_id: str
    dom_id: str
    name: str
    entity_type: str
    country: str | None


@dataclass(frozen=True)
class LedgerTxRowVM:
    tx_id: str
    dom_id: str
    event_type: str
    event_at: str
    posted_at: str
    source_account_id: str | None
    source_owners: tuple[str, ...]
    target_account_id: str | None
    target_owners: tuple[str, ...]
    gross_amount: str
    net_amount: str
    currency: str
    fx_counter_amount: str | None
    fx_counter_currency: str | None
    payment_format: str | None
    eligible: bool
    ineligible_reason: str | None
    cited: bool
    record_digest: str


@dataclass(frozen=True)
class SqlLedgerPanelVM:
    sql_proof_status: str
    sql_proof_digest: str | None
    result_set_digest: str | None
    result_set_mode: str | None
    base_table: str | None
    returned_row_count: int | None
    untruncated_row_count: int | None
    omitted_row_count: int | None
    dropped_pk_count: int | None
    fanout_extra_rows: int | None
    omitted_amount_by_currency: dict[str, str]
    sql_violation_codes: tuple[str, ...]
    ledger_namespace: str
    ledger_digest: str
    reconciliation_status: str
    entities: tuple[EntityRowVM, ...]
    transactions: tuple[LedgerTxRowVM, ...]
    settlement_anchor_status: str = "NOT_PINNED"
    settlement_anchor_digest: str | None = None
    settlement_rails: tuple[str, ...] = ()
    camt053_conservation: str | None = None
    fedwire_imad_range: str | None = None
    fedwire_gap_count: int | None = None
    evm_verified_receipts: int = 0
    settlement_violation_codes: tuple[str, ...] = ()
    intake_mapping_status: str = "NOT_PINNED"
    intake_mapping_digest: str | None = None
    intake_vendor: str | None = None


@dataclass(frozen=True)
class PolicyRuleRowVM:
    rule_id: str
    dom_id: str
    effect: str
    citation: str
    description: str
    currency: str | None
    triggered: bool
    rule_kind: str


@dataclass(frozen=True)
class StatutoryAnchorVM:
    clause: str
    mandate: str
    mapped_controls: str


@dataclass(frozen=True)
class PolicyMatrixPanelVM:
    policy_id: str | None
    policy_version: str | None
    institution_name: str | None
    policy_digest: str | None
    policy_status: str
    rules: tuple[PolicyRuleRowVM, ...]
    statutory_anchors: tuple[StatutoryAnchorVM, ...]


@dataclass(frozen=True)
class ClaimRowVM:
    claim_id: str
    dom_id: str
    operation: str
    section: str
    statement: str
    cited_event_ids: tuple[str, ...]
    summary_value: str


@dataclass(frozen=True)
class TypedHoleRowVM:
    hole_id: str
    dom_id: str
    hole_kind: str
    section: str
    summary: str
    required_approver_role: str
    statutory_basis: str | None
    is_resolved: bool
    resolved_by: str | None
    resolution_rationale: str | None


@dataclass(frozen=True)
class ExclusionRowVM:
    event_id: str
    reason_code: str | None
    rationale: str


@dataclass(frozen=True)
class InterpretationRowVM:
    interpretation_id: str
    author_id: str
    text: str


@dataclass(frozen=True)
class GovernancePanelVM:
    smt_status: str | None
    smt_unsat_core: tuple[str, ...]
    smt_witness_event_ids: tuple[str, ...]
    smt_triggered_rule_ids: tuple[str, ...]
    claims: tuple[ClaimRowVM, ...]
    typed_holes: tuple[TypedHoleRowVM, ...]
    unresolved_typed_hole_count: int
    material_contributors: tuple[str, ...]
    structured_exclusions: tuple[ExclusionRowVM, ...]
    analyst_interpretations: tuple[InterpretationRowVM, ...]
    mlro_signoff_cli_template: str
    ingestion_contract: str = "LEGACY_UNTRUSTED_PROSE_V1"
    claim_ir_status: str = "NOT_PINNED"
    claim_ir_digest: str | None = None
    claim_ir_binding_counts: tuple[tuple[str, int], ...] = ()
    agent_trace_status: str = "NOT_PINNED"
    agent_trace_digest: str | None = None
    agent_trace_step_count: int = 0
    agent_trace_red_flag_count: int = 0


@dataclass(frozen=True)
class NarrativeSectionVM:
    section: str
    raw_text: str
    spans: tuple[ResolvedProofSpan, ...]
    segments: tuple[SectionSegment, ...]


@dataclass(frozen=True)
class NarrativeTourPanelVM:
    sections: tuple[NarrativeSectionVM, ...]
    all_spans: tuple[ResolvedProofSpan, ...]
    computed_totals_by_currency: dict[str, str]


@dataclass(frozen=True)
class AgentDelegationVM:
    agent_id: str
    delegator_principal_id: str
    allowed_scopes: tuple[str, ...]
    session_id: str | None
    expires_at_utc: str | None


@dataclass(frozen=True)
class CryptoCosePanelVM:
    bundle_id: str
    case_id: str
    subject_id: str
    revision_number: int
    compiled_at_utc: str
    disposition: str
    classification: str
    filing_status: str
    proposer_model: str
    payload_digest: str
    ledger_digest: str
    policy_digest: str | None
    field_merkle_root: str
    total_committed_fields: int | None
    compiler_key_id: str | None
    compiler_signature_status: str
    reviewer_id: str | None
    reviewer_key_id: str | None
    reviewer_decision: str | None
    reviewer_reviewed_at_utc: str | None
    reviewer_note: str | None
    reviewer_signature_status: str
    scitt_log_status: str
    scitt_log_id: str | None
    scitt_tree_size: int | None
    scitt_leaf_index: int | None
    has_cose_receipt: bool
    has_scitt_statement: bool
    fincen_xml_status: str
    fincen_whole_dollar_total: str | None
    fincen_exact_usd_total: str | None
    fincen_xml_withheld_reason: str | None
    agent_delegation: AgentDelegationVM | None
    bsa_tipping_off_redacted: bool
    audit_errors: tuple[str, ...]
    verification_limits: str
    witness_quorum_status: str = "NOT_ATTACHED"
    witness_cosignature_count: int = 0
    supersession_status: str = "NOT_CHECKED"
    superseded_by_bundle_id: str | None = None
    superseded_by_revision: int | None = None
    supersedes_bundle_id: str | None = None
    parent_bundle_digest: str | None = None
    trust_root_governed: bool = False


@dataclass(frozen=True)
class MorphismStepVM:
    """One verified link in the 6-Morphism compositional chain (`pi_INTAKE -> pi_SETTLE -> pi_SQL -> pi_Z3 -> pi_IR -> pi_COSE`)."""

    morphism_id: str
    symbol: str
    title: str
    status: str
    border_geometry: str
    css_class: str
    target_panel_id: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "morphism_id": self.morphism_id,
            "symbol": self.symbol,
            "title": self.title,
            "status": self.status,
            "border_geometry": self.border_geometry,
            "css_class": self.css_class,
            "target_panel_id": self.target_panel_id,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class WebCryptoEnvelopeVM:
    """Strictly PUBLIC detached Ed25519 verification envelope enabling zero-trust 8-domain browser `SubtleCrypto` re-audit."""

    expected_payload_digest: str
    compiler_public_key_pem: str | None
    compiler_signature: dict[str, str] | None
    reviewer_public_key_pem: str | None
    approval_payload_digest: str | None
    approval_envelope_digest: str | None
    approval_signature: dict[str, str] | None
    audit_receipt_payload_digest: str | None
    audit_receipt_digest: str | None
    audit_receipt_signature: dict[str, str] | None
    archive_security_error: str | None
    sql_public_key_pem: str | None = None
    sql_proof_digest: str | None = None
    sql_proof_signature: dict[str, str] | None = None
    settlement_public_key_pem: str | None = None
    settlement_anchor_digest: str | None = None
    settlement_anchor_signature: dict[str, str] | None = None
    intake_public_key_pem: str | None = None
    intake_mapping_digest: str | None = None
    intake_mapping_signature: dict[str, str] | None = None
    agent_trace_public_key_pem: str | None = None
    agent_trace_digest: str | None = None
    agent_trace_signature: dict[str, str] | None = None
    witness_cosignatures: tuple[dict[str, Any], ...] = ()
    signed_report: dict[str, str | None] | None = None  # the signed text and what else its digest is made of

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_prefix": "argus.ed25519.v1",
            "signed_report": dict(self.signed_report) if self.signed_report else None,
            "hybrid_protocol_prefix": "argus.hybrid.ed25519_mldsa65.v1",
            "expected_payload_digest": self.expected_payload_digest,
            "compiler_public_key_pem": self.compiler_public_key_pem,
            "compiler_signature": dict(self.compiler_signature) if self.compiler_signature else None,
            "reviewer_public_key_pem": self.reviewer_public_key_pem,
            "approval_payload_digest": self.approval_payload_digest,
            "approval_envelope_digest": self.approval_envelope_digest,
            "approval_signature": dict(self.approval_signature) if self.approval_signature else None,
            "audit_receipt_payload_digest": self.audit_receipt_payload_digest,
            "audit_receipt_digest": self.audit_receipt_digest,
            "audit_receipt_signature": dict(self.audit_receipt_signature) if self.audit_receipt_signature else None,
            "sql_public_key_pem": self.sql_public_key_pem,
            "sql_proof_digest": self.sql_proof_digest,
            "sql_proof_signature": dict(self.sql_proof_signature) if self.sql_proof_signature else None,
            "settlement_public_key_pem": self.settlement_public_key_pem,
            "settlement_anchor_digest": self.settlement_anchor_digest,
            "settlement_anchor_signature": (
                dict(self.settlement_anchor_signature) if self.settlement_anchor_signature else None
            ),
            "intake_public_key_pem": self.intake_public_key_pem,
            "intake_mapping_digest": self.intake_mapping_digest,
            "intake_mapping_signature": (
                dict(self.intake_mapping_signature) if self.intake_mapping_signature else None
            ),
            "agent_trace_public_key_pem": self.agent_trace_public_key_pem,
            "agent_trace_digest": self.agent_trace_digest,
            "agent_trace_signature": (
                dict(self.agent_trace_signature) if self.agent_trace_signature else None
            ),
            "witness_cosignatures": [dict(item) for item in self.witness_cosignatures],
            "archive_security_error": self.archive_security_error,
        }


@dataclass(frozen=True)
class InspectorViewModel:
    """Single-source verified proof model driving BOTH HTML and `/md` surfaces identically."""

    verdict: InspectorVerdict
    verdict_token: str
    verdict_short_label: str
    verdict_border_geometry: str
    verdict_css_class: str
    verdict_guidance: str
    trusted_verdict_commitment_sha256: str
    morphism_chain: tuple[MorphismStepVM, ...]
    webcrypto_envelope: WebCryptoEnvelopeVM
    audit_report: OfflineAuditReport
    showcase_slug: str | None
    showcase_label: str | None
    panel_sql_ledger: SqlLedgerPanelVM
    panel_policy_matrix: PolicyMatrixPanelVM
    panel_governance: GovernancePanelVM
    panel_narrative_tour: NarrativeTourPanelVM
    panel_crypto_cose: CryptoCosePanelVM
    first_failing_morphism: str | None = None
    epistemic_scope_notices: tuple[str, ...] = ()

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize salt-free, machine-verifiable public proof state (for JSON API & HTML Defractor/WebCrypto)."""
        payload: dict[str, Any] = {
            "view_model_version": "argus-inspector-vm-v1",
            "verdict": self.verdict,
            "verdict_token": self.verdict_token,
            "verdict_short_label": self.verdict_short_label,
            "verdict_border_geometry": self.verdict_border_geometry,
            "first_failing_morphism": self.first_failing_morphism,
            "epistemic_scope_notices": list(self.epistemic_scope_notices),
            "trusted_verdict_commitment_sha256": self.trusted_verdict_commitment_sha256,
            "morphism_chain": [m.to_dict() for m in self.morphism_chain],
            "webcrypto_audit": self.webcrypto_envelope.to_dict(),
            "showcase_slug": self.showcase_slug,
            "bundle_id": self.panel_crypto_cose.bundle_id,
            "case_id": self.panel_crypto_cose.case_id,
            "subject_id": self.panel_crypto_cose.subject_id,
            "revision_number": self.panel_crypto_cose.revision_number,
            "disposition": self.panel_crypto_cose.disposition,
            "classification": self.panel_crypto_cose.classification,
            "filing_status": self.panel_crypto_cose.filing_status,
            "payload_digest": self.panel_crypto_cose.payload_digest,
            "ledger_digest": self.panel_crypto_cose.ledger_digest,
            "policy_digest": self.panel_crypto_cose.policy_digest,
            "field_merkle_root": self.panel_crypto_cose.field_merkle_root,
            "total_committed_fields": self.panel_crypto_cose.total_committed_fields,
            "ingestion_contract": self.panel_governance.ingestion_contract,
            "claim_ir_status": self.panel_governance.claim_ir_status,
            "claim_ir_digest": self.panel_governance.claim_ir_digest,
            "agent_trace_status": self.audit_report.agent_trace_status,
            "agent_trace_digest": self.audit_report.agent_trace_digest,
            "settlement_anchor_status": self.panel_sql_ledger.settlement_anchor_status,
            "settlement_anchor_digest": self.panel_sql_ledger.settlement_anchor_digest,
            "witness_quorum_status": self.panel_crypto_cose.witness_quorum_status,
            "witness_cosignature_count": self.panel_crypto_cose.witness_cosignature_count,
            "supersession_status": self.panel_crypto_cose.supersession_status,
            "superseded_by_bundle_id": self.panel_crypto_cose.superseded_by_bundle_id,
            "superseded_by_revision": self.panel_crypto_cose.superseded_by_revision,
            "supersedes_bundle_id": self.panel_crypto_cose.supersedes_bundle_id,
            "parent_bundle_digest": self.panel_crypto_cose.parent_bundle_digest,
            "trust_root_governed": self.panel_crypto_cose.trust_root_governed,
            "intake_mapping_status": self.panel_sql_ledger.intake_mapping_status,
            "intake_mapping_digest": self.panel_sql_ledger.intake_mapping_digest,
            "intake_vendor": self.panel_sql_ledger.intake_vendor,
            "bsa_tipping_off_redacted": self.panel_crypto_cose.bsa_tipping_off_redacted,
            "unresolved_typed_hole_count": self.panel_governance.unresolved_typed_hole_count,
            "material_contributors": list(self.panel_governance.material_contributors),
            "mlro_signoff_cli_template": self.panel_governance.mlro_signoff_cli_template,
            "computed_totals_by_currency": dict(self.panel_narrative_tour.computed_totals_by_currency),
            "audit_report": self.audit_report.to_dict(),
            "spans": [s.to_dict() for s in self.panel_narrative_tour.all_spans],
            "transactions": {
                tx.tx_id: {
                    "dom_id": tx.dom_id,
                    "event_type": tx.event_type,
                    "event_at": tx.event_at,
                    "source_account_id": tx.source_account_id,
                    "target_account_id": tx.target_account_id,
                    "gross_amount": tx.gross_amount,
                    "net_amount": tx.net_amount,
                    "currency": tx.currency,
                    "payment_format": tx.payment_format,
                    "cited": tx.cited,
                    "eligible": tx.eligible,
                    "ineligible_reason": tx.ineligible_reason,
                    "record_digest": tx.record_digest,
                }
                for tx in self.panel_sql_ledger.transactions
            },
            "claims": {
                c.claim_id: {
                    "dom_id": c.dom_id,
                    "operation": c.operation,
                    "section": c.section,
                    "summary_value": c.summary_value,
                    "cited_event_ids": list(c.cited_event_ids),
                }
                for c in self.panel_governance.claims
            },
            "rules": {
                r.rule_id: {
                    "dom_id": r.dom_id,
                    "effect": r.effect,
                    "citation": r.citation,
                    "description": r.description,
                    "currency": r.currency,
                    "triggered": r.triggered,
                }
                for r in self.panel_policy_matrix.rules
            },
            "holes": {
                h.hole_id: {
                    "dom_id": h.dom_id,
                    "hole_kind": h.hole_kind,
                    "section": h.section,
                    "summary": h.summary,
                    "statutory_basis": h.statutory_basis,
                    "required_approver_role": h.required_approver_role,
                    "is_resolved": h.is_resolved,
                    "resolved_by": h.resolved_by,
                    "resolution_rationale": h.resolution_rationale,
                }
                for h in self.panel_governance.typed_holes
            },
        }
        _assert_zero_salts_in_public_mapping(payload)
        return payload


def _safe_json_loads_dict(raw: bytes | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _as_dict(val: Any) -> dict[str, Any]:
    return dict(val) if isinstance(val, Mapping) else {}


def _as_list(val: Any) -> list[Any]:
    return list(val) if isinstance(val, list) else []


def _signed_report(artifact: SealedInspectorArtifact) -> dict[str, str | None] | None:
    """What a browser needs to work out the signed digest from the report text itself."""
    try:
        narrative = artifact.narrative_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if artifact.archive_security_error is not None:
        return None
    return {
        "narrative": narrative,
        "manifest_sha256": sha256_hex(artifact.manifest_bytes),
        "fincen_xml_sha256": sha256_hex(artifact.fincen_xml_bytes) if artifact.fincen_xml_bytes is not None else None,
    }


def _extract_public_sig_dict(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, Mapping):
        return None
    alg = raw.get("algorithm")
    if alg == "Hybrid-Ed25519-ML-DSA-65":
        h_keys = (
            "algorithm",
            "key_id",
            "domain",
            "signed_digest",
            "ed25519_key_id",
            "ed25519_signature_b64",
            "mldsa65_signature_b64",
        )
        if not all(isinstance(raw.get(k), str) and raw.get(k) for k in h_keys):
            return None
        return {k: str(raw[k]) for k in h_keys}
    keys = ("algorithm", "key_id", "domain", "signed_digest", "signature_b64")
    if not all(isinstance(raw.get(k), str) and raw.get(k) for k in keys):
        return None
    return {k: str(raw[k]) for k in keys}


def _derive_morphism_chain(
    audit: OfflineAuditReport,
    *,
    verdict: InspectorVerdict,
    unresolved_count: int,
    bound_span_count: int,
    settlement_rails: tuple[str, ...] = (),
    intake_vendor: str | None = None,
) -> tuple[MorphismStepVM, ...]:
    """Derive the 5/6-Morphism compositional chain (`[pi_INTAKE ->] pi_SETTLE -> pi_SQL -> pi_Z3 -> pi_IR -> pi_COSE`)."""
    prefix_steps: list[MorphismStepVM] = []
    if audit.intake_mapping_status != "NOT_PINNED":
        if audit.intake_mapping_status == "FAILED":
            im_st, im_geom, im_cls = "FAILED", "double", "verdict-tampered"
        elif audit.intake_mapping_status == "VERIFIED":
            im_st, im_geom, im_cls = "VERIFIED", "solid", "verdict-approved"
        else:
            im_st, im_geom, im_cls = audit.intake_mapping_status, "dotted", "verdict-pending"
        prefix_steps.append(
            MorphismStepVM(
                morphism_id="pi_INTAKE",
                symbol="TMS -> L",
                title="Vendor TMS Intake Provenance",
                status=im_st,
                border_geometry=im_geom,
                css_class=im_cls,
                target_panel_id="panel-1-ledger",
                detail=f"vendor={intake_vendor or 'CUSTOM'} | cert={(audit.intake_mapping_digest or '')[:12] or 'NONE'}",
            )
        )

    # 0. pi_SETTLE: External multi-rail settlement & upstream ETL completeness
    if audit.settlement_anchor_status == "FAILED":
        st_st, st_geom, st_cls = "FAILED", "double", "verdict-tampered"
    elif audit.settlement_anchor_status == "VERIFIED":
        st_st, st_geom, st_cls = "VERIFIED", "solid", "verdict-approved"
    else:
        st_st, st_geom, st_cls = audit.settlement_anchor_status, "dotted", "verdict-pending"

    # 1. pi_SQL: Warehouse-to-Ledger completeness
    if audit.sql_proof_status == "FAILED":
        sql_st, sql_geom, sql_cls = "FAILED", "double", "verdict-tampered"
    elif audit.sql_proof_status == "VERIFIED":
        sql_st, sql_geom, sql_cls = "VERIFIED", "solid", "verdict-approved"
    else:
        sql_st, sql_geom, sql_cls = audit.sql_proof_status, "dotted", "verdict-pending"

    # 2. pi_Z3: Bidirectional statutory policy & claim soundness
    if audit.policy_status == "FAILED" or audit.claim_verification_status != "VERIFIED":
        z3_st, z3_geom, z3_cls = "FAILED", "double", "verdict-tampered"
    elif audit.policy_status == "VERIFIED":
        z3_st, z3_geom, z3_cls = "VERIFIED", "solid", "verdict-approved"
    else:
        z3_st, z3_geom, z3_cls = audit.policy_status, "dotted", "verdict-pending"

    # 3. pi_IR: ClaimIR narrative grounding, TypedHole (MLRO) & FinCEN SAR XML 2.0
    if (
        audit.claim_verification_status != "VERIFIED"
        or audit.claim_ir_status == "FAILED"
        or audit.fincen_xml_status in ("FAILED", "INVALID")
        or verdict == "TAMPERED_OR_FAILED"
    ):
        ir_st, ir_geom, ir_cls = "FAILED", "double", "verdict-tampered"
    elif unresolved_count > 0:
        ir_st, ir_geom, ir_cls = "MLRO_HOLE_OPEN", "dashed", "verdict-hole-open"
    else:
        ir_st, ir_geom, ir_cls = "VERIFIED", "solid", "verdict-approved"

    # 4. pi_COSE: Sovereign Ed25519 + RFC 9942 COSE SCITT + Independent MLRO Sign-Off
    if (
        audit.compiler_signature_status != "VERIFIED"
        or audit.scitt_log_status in ("FAILED", "MISSING")
        or audit.witness_quorum_status in ("FAILED", "MISSING")
        or audit.reviewer_signature_status in ("FAILED", "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED")
        or verdict == "TAMPERED_OR_FAILED"
    ):
        cose_st, cose_geom, cose_cls = "FAILED", "double", "verdict-tampered"
    elif unresolved_count > 0:
        cose_st, cose_geom, cose_cls = "MLRO_APPROVAL_REQUIRED", "dashed", "verdict-hole-open"
    elif audit.reviewer_signature_status == "VERIFIED":
        cose_st, cose_geom, cose_cls = "VERIFIED_MLRO_APPROVED", "solid", "verdict-approved"
    else:
        cose_st, cose_geom, cose_cls = "PENDING_MLRO_SIGN_OFF", "dotted", "verdict-pending"

    rails_label = "+".join(settlement_rails) if settlement_rails else "UNPINNED"
    anchor_short = (audit.settlement_anchor_digest or "")[:12] or "NONE"
    contract_short = (
        "CLAIM_IR" if audit.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1" else "LEGACY_PROSE"
    )

    trace_steps: list[MorphismStepVM] = []
    if audit.agent_trace_status != "NOT_PINNED":
        if audit.agent_trace_status == "FAILED":
            tr_st, tr_geom, tr_cls = "FAILED", "double", "verdict-tampered"
        elif audit.agent_trace_status == "VERIFIED":
            tr_st, tr_geom, tr_cls = "VERIFIED", "solid", "verdict-approved"
        else:
            tr_st, tr_geom, tr_cls = audit.agent_trace_status, "dotted", "verdict-pending"
        trace_steps.append(
            MorphismStepVM(
                morphism_id="pi_TRACE",
                symbol="T -> P",
                title="Anti-Rationalization Session Trace",
                status=tr_st,
                border_geometry=tr_geom,
                css_class=tr_cls,
                target_panel_id="panel-3-governance",
                detail=f"trace={audit.agent_trace_status} | digest={(audit.agent_trace_digest or '')[:12] or 'NONE'}",
            )
        )

    return (
        *prefix_steps,
        MorphismStepVM(
            morphism_id="pi_SETTLE",
            symbol="E -> W",
            title="Multi-Rail Settlement Anchor",
            status=st_st,
            border_geometry=st_geom,
            css_class=st_cls,
            target_panel_id="panel-1-ledger",
            detail=f"rails={rails_label} | anchor={anchor_short}",
        ),
        MorphismStepVM(
            morphism_id="pi_SQL",
            symbol="W -> L",
            title="SQL Warehouse Completeness",
            status=sql_st,
            border_geometry=sql_geom,
            css_class=sql_cls,
            target_panel_id="panel-1-ledger",
            detail=f"sql={audit.sql_proof_status} | ledger={audit.ledger_digest[:12] or 'NONE'}",
        ),
        MorphismStepVM(
            morphism_id="pi_Z3",
            symbol="L -> D",
            title="Bidirectional Policy / Z3",
            status=z3_st,
            border_geometry=z3_geom,
            css_class=z3_cls,
            target_panel_id="panel-2-policy",
            detail=f"policy={audit.policy_status} | claims={audit.claims_checked}",
        ),
        MorphismStepVM(
            morphism_id="pi_IR",
            symbol="D -> N",
            title="ClaimIR + TypedHole + XML",
            status=ir_st,
            border_geometry=ir_geom,
            css_class=ir_cls,
            target_panel_id="panel-4-defractor",
            detail=f"contract={contract_short} | spans={bound_span_count} | holes={unresolved_count} | xml={audit.fincen_xml_status}",
        ),
        *trace_steps,
        MorphismStepVM(
            morphism_id="pi_COSE",
            symbol="N -> R",
            title="Ed25519 + RFC 9942 COSE",
            status=cose_st,
            border_geometry=cose_geom,
            css_class=cose_cls,
            target_panel_id="panel-5-cose",
            detail=(
                f"sig={audit.compiler_signature_status} | mlro={audit.reviewer_signature_status} | "
                f"scitt={audit.scitt_log_status} | quorum={audit.witness_quorum_status}({audit.witness_cosignature_count})"
            ),
        ),
    )


def _deduplicate_errors(errors: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Deduplicate audit error strings deterministically while preserving first causal order."""
    seen: set[str] = set()
    out: list[str] = []
    for raw in errors:
        text = str(raw)
        if text not in seen:
            seen.add(text)
            out.append(text)
    return tuple(out)


def _derive_first_failing_morphism(
    morphism_chain: tuple[MorphismStepVM, ...],
    *,
    verdict: InspectorVerdict,
    archive_security_error: str | None,
) -> str | None:
    """Identify the earliest causal morphism failure along the compositional verification chain."""
    if verdict != "TAMPERED_OR_FAILED":
        return None
    if archive_security_error is not None:
        return "ARCHIVE_PERIMETER"
    for step in morphism_chain:
        if step.status == "FAILED":
            return step.morphism_id
    return "BUNDLE_INTEGRITY"


def _derive_epistemic_scope_notices(
    audit: OfflineAuditReport,
    *,
    smt_status: str | None,
    reconciliation_status: str,
) -> tuple[str, ...]:
    """Surface bounded verification scope transparently so partial/fallback checks never masquerade as full proof."""
    notices: list[str] = []
    if audit.policy_status == "NOT_PINNED":
        notices.append("POLICY:NOT_PINNED")
    elif smt_status is None:
        notices.append("ENGINE:CORE_4DEP_EXACT_LATTICE")
    unkeyed_checks: tuple[tuple[str, str], ...] = (
        ("INTAKE", audit.intake_mapping_status),
        ("SETTLE", audit.settlement_anchor_status),
        ("SQL", audit.sql_proof_status),
        ("TRACE", audit.agent_trace_status),
        ("SCITT", audit.scitt_log_status),
        ("QUORUM", audit.witness_quorum_status),
    )
    for domain_label, st_val in unkeyed_checks:
        if st_val in ("PINNED_NOT_RECHECKED", "NOT_VERIFIED_PUBLIC_KEY_NOT_SUPPLIED"):
            notices.append(f"{domain_label}:PINNED_UNKEYED")
    if reconciliation_status == "CONTROLS_NOT_SUPPLIED":
        notices.append("BATCH_CONTROLS:NOT_SUPPLIED")
    return tuple(notices)


def _format_verdict_guidance(
    verdict: InspectorVerdict,
    morphism_chain: tuple[MorphismStepVM, ...],
    *,
    unresolved_count: int,
    first_failing_morphism: str | None,
    epistemic_scope_notices: tuple[str, ...],
) -> str:
    """Construct truthful verdict guidance citing strictly the actually pinned morphisms and bounded scope."""
    made = [step for step in morphism_chain if not step.status.startswith("NOT_")]
    pinned_ids = ", ".join(step.morphism_id for step in made)
    m_count = len(made)
    not_made = ", ".join(step.morphism_id for step in morphism_chain if step.status.startswith("NOT_"))
    if verdict == "TAMPERED_OR_FAILED":
        root_prefix = (
            f"First causal break at {first_failing_morphism}. "
            if first_failing_morphism
            else ""
        )
        return (
            f"{root_prefix}Cryptographic, SQL completeness, policy, claim, or archive verification failed. "
            "Do NOT rely on narrative claims, totals, or embedded XML from this package."
        )
    if verdict == "MLRO_HOLE_OPEN":
        return (
            f"{m_count} pinned proof morphism(s) ({pinned_ids}) passed machine checks, but "
            f"{unresolved_count} Cyrus Omar TypedHole(s) (MLRO) remain unresolved. "
            "FinCEN SAR XML 2.0 is withheld pending independent MLRO judgment."
            + (f" Not supplied, so not checked: {not_made}." if not_made else "")
        )
    scope_clause = (f" Not supplied, so not checked: {not_made}." if not_made else "") + (
        f" Bounded scope notices: {', '.join(epistemic_scope_notices)}."
        if epistemic_scope_notices
        else ""
    )
    if verdict == "VERIFIED_PENDING_REVIEW":
        return (
            f"All {m_count} pinned proof morphism(s) ({pinned_ids}) passed with zero unresolved TypedHoles, "
            "but independent reviewer Ed25519 approval (approval.json) is not yet attached. "
            f"REVIEW_PACKAGE_NOT_FILED.{scope_clause}"
        )
    return (
        f"All {m_count} pinned proof morphism(s) ({pinned_ids}) and independent MLRO approval verified "
        f"offline with zero unresolved TypedHoles. Filing remains an institutional act.{scope_clause}"
    )


def _compute_trusted_verdict_commitment(
    *,
    verdict: InspectorVerdict,
    audit: OfflineAuditReport,
    bundle_id: str,
    unresolved_count: int,
) -> str:
    """Compute RFC-8785 CaMeL control-plane commitment over machine-verified kernel state."""
    return canonical_digest(
        {
            "verdict": verdict,
            "offline_audit_verified": bool(audit.verified),
            "bundle_id": bundle_id,
            "payload_digest": audit.payload_digest,
            "ledger_digest": audit.ledger_digest,
            "policy_digest": audit.policy_digest,
            "field_merkle_root": audit.field_merkle_root,
            "unresolved_typed_hole_count": int(unresolved_count),
            "compiler_signature_status": audit.compiler_signature_status,
            "reviewer_signature_status": audit.reviewer_signature_status,
            "scitt_log_status": audit.scitt_log_status,
            "witness_quorum_status": audit.witness_quorum_status,
            "witness_cosignature_count": int(audit.witness_cosignature_count),
            "sql_proof_status": audit.sql_proof_status,
            "settlement_anchor_status": audit.settlement_anchor_status,
            "settlement_anchor_digest": audit.settlement_anchor_digest,
            "ingestion_contract": audit.ingestion_contract,
            "claim_ir_status": audit.claim_ir_status,
            "claim_ir_digest": audit.claim_ir_digest,
            "agent_trace_status": audit.agent_trace_status,
            "agent_trace_digest": audit.agent_trace_digest,
            "policy_status": audit.policy_status,
            "fincen_xml_status": audit.fincen_xml_status,
        },
        domain=b"argus.inspector.verdict.v1",
    )


def _reconstruct_ledger_for_view(manifest: Mapping[str, Any]) -> CanonicalLedger | None:
    ledger_hdr = manifest.get("ledger")
    if not isinstance(ledger_hdr, Mapping):
        return None
    snap = ledger_hdr.get("snapshot")
    try:
        if isinstance(snap, Mapping) and "transactions" in snap:
            src_files: list[SourceFileMeta] = []
            for sf in snap.get("source_files") or ():
                if isinstance(sf, Mapping):
                    try:
                        src_files.append(SourceFileMeta(**dict(sf)))
                    except Exception:
                        pass
            ledger = CanonicalLedger.build(
                namespace=str(ledger_hdr.get("namespace", "embedded")),
                entities=snap.get("entities") or (),
                accounts=snap.get("accounts") or (),
                relationships=snap.get("relationships") or (),
                transactions=snap.get("transactions") or (),
                source_files=src_files,
                validate_references=False,
            )
            if isinstance(ledger_hdr.get("reconciliation"), dict):
                ledger.reconciliation = dict(ledger_hdr["reconciliation"])
            return ledger
        cited = manifest.get("cited_records")
        if isinstance(cited, list) and cited:
            ents = [r["payload"] for r in cited if isinstance(r, Mapping) and r.get("kind") == "entities"]
            accts = [r["payload"] for r in cited if isinstance(r, Mapping) and r.get("kind") == "accounts"]
            rels = [r["payload"] for r in cited if isinstance(r, Mapping) and r.get("kind") == "relationships"]
            txs = [r["payload"] for r in cited if isinstance(r, Mapping) and r.get("kind") == "transactions"]
            ledger = CanonicalLedger.build(
                namespace=str(ledger_hdr.get("namespace", "embedded")),
                entities=ents,
                accounts=accts,
                relationships=rels,
                transactions=txs,
                validate_references=False,
            )
            if isinstance(ledger_hdr.get("reconciliation"), dict):
                ledger.reconciliation = dict(ledger_hdr["reconciliation"])
            return ledger
    except Exception:
        return None
    return None


def _summarize_claim(claim: Mapping[str, Any]) -> str:
    op = str(claim.get("operation", "UNKNOWN"))
    if op == "SUM_BY_CURRENCY":
        return f"{claim.get('currency', '')} {claim.get('claimed_total', '')} ({claim.get('claimed_count', 0)} ev)"
    if op == "COUNT_EVENTS":
        return f"{claim.get('claimed_count', 0)} eligible event(s)"
    if op == "TIME_WINDOW":
        return f"{claim.get('claimed_start_utc', '')} .. {claim.get('claimed_end_utc', '')}"
    if op == "TEMPORAL_OWNERSHIP":
        return f"{claim.get('entity_id', '')} -> {claim.get('account_id', '')}"
    if op == "FLOW_PATH":
        return (
            f"{claim.get('currency', '')} {claim.get('claimed_start_amount') or '?'} -> "
            f"{claim.get('claimed_end_amount') or '?'} ({len(claim.get('cited_event_ids') or ())} hops)"
        )
    if op == "RECONCILIATION_STATUS":
        return str(claim.get("claimed_status", "UNVERIFIED"))
    if op == "NO_THRESHOLD_BREACH":
        return f"<= {claim.get('currency', '')} {claim.get('max_claimed_volume', '')}"
    if op == "REVERSAL_CLEARANCE":
        return f"{len(claim.get('reversed_event_ids') or ())} reversed event(s)"
    return op


def _build_sql_ledger_panel(
    audit: OfflineAuditReport,
    ledger: CanonicalLedger | None,
    ledger_meta: dict[str, Any],
    cited_event_set: set[str],
) -> tuple[SqlLedgerPanelVM, tuple[str, ...], str | None]:
    recon_meta: dict[str, Any] = _as_dict(ledger_meta.get("reconciliation"))
    sql_meta: dict[str, Any] = _as_dict(recon_meta.get("sql_proof"))
    sql_cert_meta: dict[str, Any] = _as_dict(sql_meta.get("certificate"))
    settlement_meta: dict[str, Any] = _as_dict(recon_meta.get("settlement_anchor"))
    intake_meta: dict[str, Any] = _as_dict(recon_meta.get("intake_mapping"))
    intake_vendor_str = str(intake_meta["vendor"]) if intake_meta.get("vendor") else None

    entity_rows: list[EntityRowVM] = []
    tx_rows: list[LedgerTxRowVM] = []
    if ledger is not None:
        for ent_id in sorted(ledger.entities):
            ent = ledger.entities[ent_id]
            entity_rows.append(
                EntityRowVM(
                    entity_id=ent.id,
                    dom_id=make_safe_dom_id("ent", ent.id),
                    name=ent.name,
                    entity_type=ent.entity_type,
                    country=ent.country,
                )
            )
        for tx_id in sorted(ledger.transactions):
            tx = ledger.transactions[tx_id]
            elig, reason = ledger.eligibility(tx_id)
            ev_dt = parse_utc_timestamp(tx.event_at)
            src_owners = tuple(ledger.owners_at(tx.source_account_id, ev_dt)) if tx.source_account_id else ()
            dst_owners = tuple(ledger.owners_at(tx.target_account_id, ev_dt)) if tx.target_account_id else ()
            net_amt_str = decimal_string(ledger.net_amount(tx_id)) if elig else "0"
            fx_net = ledger.net_counter_amount(tx_id) if (elig and tx.fx_counter_currency) else None
            prov = ledger.provenance.get(("transactions", tx_id))
            rec_digest = (
                prov.record_digest if prov else canonical_digest(tx.model_dump(exclude={"supersedes_hash"}))
            )
            tx_rows.append(
                LedgerTxRowVM(
                    tx_id=tx.id,
                    dom_id=make_safe_dom_id("tx", tx.id),
                    event_type=tx.event_type,
                    event_at=tx.event_at,
                    posted_at=tx.posted_at,
                    source_account_id=tx.source_account_id,
                    source_owners=src_owners,
                    target_account_id=tx.target_account_id,
                    target_owners=dst_owners,
                    gross_amount=tx.amount,
                    net_amount=net_amt_str,
                    currency=tx.currency,
                    fx_counter_amount=decimal_string(fx_net) if fx_net is not None else tx.fx_counter_amount,
                    fx_counter_currency=tx.fx_counter_currency,
                    payment_format=tx.payment_format,
                    eligible=elig,
                    ineligible_reason=reason,
                    cited=tx.id in cited_event_set,
                    record_digest=rec_digest,
                )
            )

    raw_omitted_map = sql_cert_meta.get("omitted_amount_by_currency")
    omitted_amt_map = (
        {str(k): str(v) for k, v in sorted(raw_omitted_map.items())}
        if isinstance(raw_omitted_map, Mapping)
        else {}
    )
    sql_viols_raw = sql_meta.get("violation_codes")
    sql_violation_codes = (
        tuple(str(v) for v in sql_viols_raw) if isinstance(sql_viols_raw, list) else ()
    )
    settlement_rails = tuple(
        str(r) for r in (settlement_meta.get("rails_verified") or ()) if isinstance(r, str)
    )
    camt_rows = [c for c in (settlement_meta.get("camt053_conservation") or ()) if isinstance(c, Mapping)]
    camt_summary_parts: list[str] = []
    for crow in camt_rows:
        ccy = str(crow.get("currency") or "")
        opn = next(
            (str(crow[k]) for k in ("opening_balance", "opening") if crow.get(k) not in (None, "")),
            "0",
        )
        crd = next(
            (str(crow[k]) for k in ("booked_credits_total", "total_credits", "credits") if crow.get(k) not in (None, "")),
            "0",
        )
        dbt = next(
            (str(crow[k]) for k in ("booked_debits_total", "total_debits", "debits") if crow.get(k) not in (None, "")),
            "0",
        )
        cls_b = next(
            (str(crow[k]) for k in ("closing_balance", "closing") if crow.get(k) not in (None, "")),
            "0",
        )
        if "internally_balanced" in crow and crow["internally_balanced"] is not None:
            is_balanced = bool(crow["internally_balanced"])
        elif "conserved" in crow and crow["conserved"] is not None:
            is_balanced = bool(crow["conserved"])
        elif crow.get("internal_balance_delta") not in (None, ""):
            is_balanced = str(crow["internal_balance_delta"]).strip() in ("0", "0.0", "0.00")
        else:
            is_balanced = False
        cons_flag = "CONSERVED" if is_balanced else "BREAK"
        camt_summary_parts.append(f"{ccy} {opn} + {crd} - {dbt} = {cls_b} ({cons_flag})")
    camt_conservation_str = "; ".join(camt_summary_parts) if camt_summary_parts else None
    fw_meta = _as_dict(settlement_meta.get("fedwire_continuity"))
    fw_range = str(fw_meta["imad_range_summary"]) if fw_meta.get("imad_range_summary") else None
    fw_gap_raw = fw_meta.get("gap_count")
    fw_gap_count = int(fw_gap_raw) if isinstance(fw_gap_raw, int) and not isinstance(fw_gap_raw, bool) else None
    evm_rcpts_raw = settlement_meta.get("evm_verified_receipts")
    evm_rcpt_count = len(evm_rcpts_raw) if isinstance(evm_rcpts_raw, list) else 0
    settle_viols_raw = settlement_meta.get("violations")
    settle_violation_codes = (
        tuple(str(v.get("code") or "") for v in settle_viols_raw if isinstance(v, Mapping) and v.get("code"))
        if isinstance(settle_viols_raw, list)
        else ()
    )

    panel = SqlLedgerPanelVM(
        sql_proof_status=audit.sql_proof_status,
        sql_proof_digest=audit.sql_proof_digest,
        result_set_digest=str(sql_meta["result_set_digest"]) if sql_meta.get("result_set_digest") else None,
        result_set_mode=str(sql_meta["result_set_mode"]) if sql_meta.get("result_set_mode") else None,
        base_table=str(sql_meta["base_table"]) if sql_meta.get("base_table") else None,
        returned_row_count=(
            int(sql_meta["returned_row_count"]) if isinstance(sql_meta.get("returned_row_count"), int) else None
        ),
        untruncated_row_count=(
            int(sql_meta["untruncated_row_count"]) if isinstance(sql_meta.get("untruncated_row_count"), int) else None
        ),
        omitted_row_count=(
            int(sql_meta["omitted_row_count"]) if isinstance(sql_meta.get("omitted_row_count"), int) else None
        ),
        dropped_pk_count=(
            int(sql_meta["dropped_pk_count"]) if isinstance(sql_meta.get("dropped_pk_count"), int) else None
        ),
        fanout_extra_rows=(
            int(sql_meta["fanout_extra_rows"]) if isinstance(sql_meta.get("fanout_extra_rows"), int) else None
        ),
        omitted_amount_by_currency=omitted_amt_map,
        sql_violation_codes=sql_violation_codes,
        ledger_namespace=str(ledger_meta.get("namespace") or "unknown"),
        ledger_digest=audit.ledger_digest,
        reconciliation_status=(
            "CONTROLS_NOT_SUPPLIED"
            if str(recon_meta.get("status") or "UNVERIFIED") == "UNVERIFIED"
            and recon_meta.get("reason") == "no_independent_controls_supplied"
            else str(recon_meta.get("status") or "UNVERIFIED")
        ),
        entities=tuple(entity_rows),
        transactions=tuple(tx_rows),
        settlement_anchor_status=audit.settlement_anchor_status,
        settlement_anchor_digest=audit.settlement_anchor_digest,
        settlement_rails=settlement_rails,
        camt053_conservation=camt_conservation_str,
        fedwire_imad_range=fw_range,
        fedwire_gap_count=fw_gap_count,
        evm_verified_receipts=evm_rcpt_count,
        settlement_violation_codes=settle_violation_codes,
        intake_mapping_status=audit.intake_mapping_status,
        intake_mapping_digest=audit.intake_mapping_digest,
        intake_vendor=intake_vendor_str,
    )
    return panel, settlement_rails, intake_vendor_str


def _build_policy_matrix_panel(
    audit: OfflineAuditReport,
    manifest: dict[str, Any],
    case_meta: dict[str, Any],
    ver_meta: dict[str, Any],
    policy_pack_obj: BankPolicyPack | None,
    ledger: CanonicalLedger | None,
    cited_event_ids: list[str],
    raw_holes: list[Any],
    verdict: InspectorVerdict,
) -> tuple[PolicyMatrixPanelVM, set[str]]:
    triggered_set: set[str] = {
        str(r) for r in (ver_meta.get("smt_triggered_rule_ids") or ()) if isinstance(r, str)
    }
    if policy_pack_obj is not None and ledger is not None and not triggered_set and verdict != "TAMPERED_OR_FAILED":
        try:
            prop_for_eval = ProposedInvestigation.model_validate({
                "case_id": case_meta["case_id"],
                "subject_id": case_meta["subject_id"],
                "disposition": audit.disposition,
                "classification": audit.classification,
                "typologies": case_meta.get("typologies") or [],
                "proposer_model": case_meta.get("proposer_model", "unknown"),
                "declared_window_start_utc": case_meta.get("declared_window_start_utc"),
                "declared_window_end_utc": case_meta.get("declared_window_end_utc"),
                "cited_event_ids": cited_event_ids,
                "cited_entity_ids": manifest.get("cited_entity_ids") or [],
                "cited_account_ids": manifest.get("cited_account_ids") or [],
                "excluded_event_explanations": case_meta.get("excluded_event_explanations") or {},
                "structured_exclusions": case_meta.get("structured_exclusions") or [],
                "typed_holes": raw_holes,
                "factual_claims": manifest.get("factual_claims") or [],
                "sections": manifest.get("sections"),
                "interpretations": manifest.get("analyst_interpretations") or [],
                "contributors": case_meta.get("material_contributors") or [],
            })
            snaps = extract_subject_policy_metrics(prop_for_eval, ledger, policy_pack_obj)
            exact_eval = evaluate_policy_pack_exact(policy_pack_obj, snaps)
            triggered_set.update(exact_eval.effective_triggered_ids)
        except Exception:
            pass

    policy_rules: list[PolicyRuleRowVM] = []
    if policy_pack_obj is not None:
        for rule in policy_pack_obj.rules:
            policy_rules.append(
                PolicyRuleRowVM(
                    rule_id=rule.rule_id,
                    dom_id=make_safe_dom_id("rule", rule.rule_id),
                    effect=rule.effect,
                    citation=rule.citation or "Internal BSA Policy",
                    description=rule.description,
                    currency=rule.currency,
                    triggered=rule.rule_id in triggered_set,
                    rule_kind="RULE",
                )
            )
        for ubo_rule in policy_pack_obj.ubo_subset_rules:
            policy_rules.append(
                PolicyRuleRowVM(
                    rule_id=ubo_rule.rule_id,
                    dom_id=make_safe_dom_id("rule", ubo_rule.rule_id),
                    effect=ubo_rule.effect,
                    citation=ubo_rule.citation or "31 CFR § 1010.230",
                    description=ubo_rule.description,
                    currency=ubo_rule.currency,
                    triggered=ubo_rule.rule_id in triggered_set,
                    rule_kind="UBO_SUBSET",
                )
            )
    pol_hdr: dict[str, Any] = _as_dict(manifest.get("policy"))
    panel = PolicyMatrixPanelVM(
        policy_id=(
            policy_pack_obj.policy_id
            if policy_pack_obj is not None
            else (str(pol_hdr["policy_id"]) if pol_hdr.get("policy_id") else None)
        ),
        policy_version=(
            policy_pack_obj.policy_version
            if policy_pack_obj is not None
            else (str(pol_hdr["policy_version"]) if pol_hdr.get("policy_version") else None)
        ),
        institution_name=policy_pack_obj.institution_name if policy_pack_obj is not None else None,
        policy_digest=audit.policy_digest,
        policy_status=audit.policy_status,
        rules=tuple(policy_rules),
        statutory_anchors=tuple(
            StatutoryAnchorVM(clause=c, mandate=m, mapped_controls=ctrl)
            for c, m, ctrl in STATUTORY_ANCHOR_CATALOG
        ),
    )
    return panel, triggered_set


def _build_governance_panel(
    audit: OfflineAuditReport,
    artifact: SealedInspectorArtifact,
    manifest: dict[str, Any],
    case_meta: dict[str, Any],
    ver_meta: dict[str, Any],
    raw_claims: list[Any],
    typed_hole_rows: list[TypedHoleRowVM],
    unresolved_count: int,
    triggered_set: set[str],
    case_id_str: str,
) -> GovernancePanelVM:
    claim_rows: list[ClaimRowVM] = []
    for c in raw_claims:
        if not isinstance(c, Mapping):
            continue
        cid = str(c.get("claim_id") or "CLM-UNKNOWN")
        c_eids = tuple(str(x) for x in (c.get("cited_event_ids") or ()) if isinstance(x, str))
        claim_rows.append(
            ClaimRowVM(
                claim_id=cid,
                dom_id=make_safe_dom_id("claim", cid),
                operation=str(c.get("operation") or "UNKNOWN"),
                section=str(c.get("section") or "WHAT"),
                statement=str(c.get("statement") or ""),
                cited_event_ids=c_eids,
                summary_value=_summarize_claim(c),
            )
        )

    exclusions: list[ExclusionRowVM] = []
    for raw_ex in case_meta.get("structured_exclusions") or ():
        if isinstance(raw_ex, Mapping):
            exclusions.append(
                ExclusionRowVM(
                    event_id=str(raw_ex.get("event_id") or ""),
                    reason_code=str(raw_ex.get("reason_code")) if raw_ex.get("reason_code") else None,
                    rationale=str(raw_ex.get("rationale") or ""),
                )
            )
    raw_excl_map = case_meta.get("excluded_event_explanations")
    if isinstance(raw_excl_map, Mapping):
        existing_excl_ids = {e.event_id for e in exclusions}
        for eid_k, rationale_v in sorted(raw_excl_map.items()):
            if str(eid_k) not in existing_excl_ids:
                exclusions.append(
                    ExclusionRowVM(event_id=str(eid_k), reason_code=None, rationale=str(rationale_v))
                )

    interpretations: list[InterpretationRowVM] = []
    for raw_it in manifest.get("analyst_interpretations") or ():
        if isinstance(raw_it, Mapping):
            interpretations.append(
                InterpretationRowVM(
                    interpretation_id=str(raw_it.get("interpretation_id") or ""),
                    author_id=str(raw_it.get("author_id") or ""),
                    text=str(raw_it.get("text") or ""),
                )
            )

    contributors = tuple(
        sorted({str(c) for c in (case_meta.get("material_contributors") or ()) if isinstance(c, str)})
    )
    safe_cli_name = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in case_id_str)[:48] or "case"
    if safe_cli_name.startswith("-") or not _SAFE_CLI_IDENTIFIER_RE.fullmatch(safe_cli_name):
        safe_cli_name = f"case_{safe_cli_name.lstrip('-')}"[:48] or "case"
    unresolved_hole_ids = [h.hole_id for h in typed_hole_rows if not h.is_resolved]
    unsafe_hole_ids = [hid for hid in unresolved_hole_ids if not _SAFE_CLI_IDENTIFIER_RE.fullmatch(hid)]
    if unsafe_hole_ids:
        # Fail-closed paste-jacking defense (W4): never interpolate untrusted manifest hole_id tokens
        # containing whitespace, quotes, or shell metacharacters into an executable CLI template.
        signoff_cmd = (
            "# CLI TEMPLATE WITHHELD BY PASTE-JACKING GUARD: untrusted manifest contains unsafe TypedHole "
            "identifier(s) failing ^[A-Za-z0-9._:-]{1,64}$; inspect manifest.json manually before signing."
        )
    elif unresolved_count > 0 or unresolved_hole_ids:
        hole_flags = " ".join(
            f'--resolve-hole {hid}="<independent MLRO rationale>"'
            for hid in (unresolved_hole_ids or ["HOLE-ID"])
        )
        scitt_flags = (
            " --log-file <scitt.jsonl> --log-key <log_ed25519.pem>"
            if (artifact.scitt_cose_bytes is not None or artifact.scitt_receipt_bytes is not None)
            else ""
        )
        signoff_cmd = (
            f"argus verify --bundle {safe_cli_name}.zip "
            "--reviewer-id <independent-mlro-id> --key <mlro_key.pem> "
            f"--compiler-key <compiler_key.pem> {hole_flags}{scitt_flags} "
            f"--approve-out {safe_cli_name}_approved.zip "
            '--note "Independent MLRO TypedHole resolution completed per 31 CFR 1020.320"'
        )
    else:
        signoff_cmd = (
            f"argus verify --bundle {safe_cli_name}.zip "
            "--reviewer-id <independent-mlro-id> --key <mlro_ed25519.pem> "
            f"--approve-out {safe_cli_name}_approved.zip "
            '--note "Independent MLRO review completed per 31 CFR 1020.320"'
        )
    claim_ir_raw = _as_dict(manifest.get("claim_ir"))
    ir_binding_counts: list[tuple[str, int]] = []
    if claim_ir_raw:
        for b_key, b_label in (
            ("aggregates", "aggregates"),
            ("event_legs", "event_legs"),
            ("ownerships", "ownerships"),
            ("flow_chains", "flow_chains"),
            ("no_threshold_breaches", "no_breach"),
            ("reversal_clearances", "reversals"),
            ("exclusions", "exclusions"),
            ("typed_holes", "typed_holes"),
        ):
            raw_b = claim_ir_raw.get(b_key)
            if isinstance(raw_b, list) and raw_b:
                ir_binding_counts.append((b_label, len(raw_b)))

    agent_trace_raw = _as_dict(case_meta.get("agent_trace"))
    trace_steps_raw = _as_list(agent_trace_raw.get("steps"))
    trace_step_count = sum(1 for st in trace_steps_raw if isinstance(st, Mapping))
    trace_red_flag_count = sum(
        1
        for st in trace_steps_raw
        if isinstance(st, Mapping)
        and (
            str(st.get("status") or "").upper() == "FAILED"
            or str(st.get("kind") or "").upper() == "EXTERNAL_314A_OR_SANCTIONS_HIT"
            or bool(st.get("violation_codes"))
        )
    )

    return GovernancePanelVM(
        smt_status=str(ver_meta["smt_status"]) if ver_meta.get("smt_status") else None,
        smt_unsat_core=tuple(str(x) for x in (ver_meta.get("smt_unsat_core") or ())),
        smt_witness_event_ids=tuple(str(x) for x in (ver_meta.get("smt_witness_event_ids") or ())),
        smt_triggered_rule_ids=tuple(sorted(triggered_set)),
        claims=tuple(claim_rows),
        typed_holes=tuple(typed_hole_rows),
        unresolved_typed_hole_count=unresolved_count,
        material_contributors=contributors,
        structured_exclusions=tuple(exclusions),
        analyst_interpretations=tuple(interpretations),
        mlro_signoff_cli_template=signoff_cmd,
        ingestion_contract=audit.ingestion_contract,
        claim_ir_status=audit.claim_ir_status,
        claim_ir_digest=audit.claim_ir_digest,
        claim_ir_binding_counts=tuple(ir_binding_counts),
        agent_trace_status=audit.agent_trace_status,
        agent_trace_digest=audit.agent_trace_digest,
        agent_trace_step_count=trace_step_count,
        agent_trace_red_flag_count=trace_red_flag_count,
    )


def _build_crypto_and_webcrypto_panels(
    audit: OfflineAuditReport,
    artifact: SealedInspectorArtifact,
    manifest: dict[str, Any],
    signatures: dict[str, Any],
    audit_receipt: dict[str, Any],
    approval_doc: dict[str, Any],
    scitt_json_doc: dict[str, Any],
    scitt_quorum_doc: dict[str, Any],
    case_meta: dict[str, Any],
    ledger_meta: dict[str, Any],
    bundle_id_str: str,
    case_id_str: str,
    unresolved_count: int,
) -> tuple[CryptoCosePanelVM, WebCryptoEnvelopeVM]:
    recon_meta: dict[str, Any] = _as_dict(ledger_meta.get("reconciliation"))
    sql_meta: dict[str, Any] = _as_dict(recon_meta.get("sql_proof"))
    sql_cert_meta: dict[str, Any] = _as_dict(sql_meta.get("certificate"))
    settlement_meta: dict[str, Any] = _as_dict(recon_meta.get("settlement_anchor"))
    intake_meta: dict[str, Any] = _as_dict(recon_meta.get("intake_mapping"))

    compiler_sig: dict[str, Any] = _as_dict(signatures.get("compiler_signature"))
    app_env: dict[str, Any] = _as_dict(approval_doc.get("envelope"))
    app_sig: dict[str, Any] = _as_dict(approval_doc.get("signature"))
    fincen_recon: dict[str, Any] = _as_dict(manifest.get("fincen_reconciliation"))
    deleg_raw_obj = case_meta.get("agent_delegation")
    deleg_raw: dict[str, Any] | None = dict(deleg_raw_obj) if isinstance(deleg_raw_obj, Mapping) else None
    deleg_vm = (
        AgentDelegationVM(
            agent_id=str(deleg_raw.get("agent_id") or ""),
            delegator_principal_id=str(deleg_raw.get("delegator_principal_id") or ""),
            allowed_scopes=tuple(str(s) for s in (deleg_raw.get("allowed_scopes") or ())),
            session_id=str(deleg_raw["session_id"]) if deleg_raw.get("session_id") else None,
            expires_at_utc=str(deleg_raw["expires_at_utc"]) if deleg_raw.get("expires_at_utc") else None,
        )
        if deleg_raw is not None
        else None
    )

    total_fields_raw = audit_receipt.get("total_committed_fields")
    if not isinstance(total_fields_raw, int) or isinstance(total_fields_raw, bool):
        total_fields_raw = signatures.get("total_committed_fields")
    total_committed_fields = (
        int(total_fields_raw)
        if isinstance(total_fields_raw, int) and not isinstance(total_fields_raw, bool)
        else None
    )

    fincen_withheld_reason: str | None = None
    if audit.fincen_xml_status == "NOT_INCLUDED":
        if unresolved_count > 0:
            fincen_withheld_reason = (
                f"Withheld automatically: {unresolved_count} unresolved MLRO TypedHole(s) require independent resolution"
            )
        elif audit.disposition != "SAR_ESCALATION_DRAFT":
            fincen_withheld_reason = f"Not emitted for disposition {audit.disposition}"

    scitt_sth: dict[str, Any] = _as_dict(scitt_json_doc.get("sth"))
    rev_raw_num = case_meta.get("revision_number", artifact.revision_number)
    rev_num = int(rev_raw_num) if isinstance(rev_raw_num, int) and not isinstance(rev_raw_num, bool) else 1
    eff_superseded_by = audit.superseded_by_bundle_id or artifact.superseded_by_bundle_id
    eff_supersession_status = (
        "SUPERSEDED"
        if (audit.supersession_status == "SUPERSEDED" or eff_superseded_by is not None)
        else audit.supersession_status
    )
    supersedes_bid = (
        str(audit_receipt["supersedes_bundle_id"])
        if isinstance(audit_receipt.get("supersedes_bundle_id"), str)
        and str(audit_receipt["supersedes_bundle_id"]).strip()
        else None
    )
    parent_digest = (
        str(case_meta["parent_bundle_digest"])
        if isinstance(case_meta.get("parent_bundle_digest"), str)
        and str(case_meta["parent_bundle_digest"]).strip()
        else None
    )

    panel_crypto_cose = CryptoCosePanelVM(
        bundle_id=bundle_id_str,
        case_id=case_id_str,
        subject_id=str(case_meta.get("subject_id") or "unknown-subject"),
        revision_number=rev_num,
        compiled_at_utc=str(manifest.get("compiled_at_utc") or ""),
        disposition=audit.disposition,
        classification=audit.classification,
        filing_status=str(manifest.get("filing_status") or "UNKNOWN"),
        proposer_model=str(case_meta.get("proposer_model") or "unknown"),
        payload_digest=audit.payload_digest,
        ledger_digest=audit.ledger_digest,
        policy_digest=audit.policy_digest,
        field_merkle_root=audit.field_merkle_root,
        total_committed_fields=total_committed_fields,
        compiler_key_id=str(compiler_sig["key_id"]) if compiler_sig.get("key_id") else None,
        compiler_signature_status=audit.compiler_signature_status,
        reviewer_id=str(app_env["reviewer_id"]) if app_env.get("reviewer_id") else None,
        reviewer_key_id=str(app_sig["key_id"]) if app_sig.get("key_id") else None,
        reviewer_decision=str(app_env["decision"]) if app_env.get("decision") else None,
        reviewer_reviewed_at_utc=str(app_env["reviewed_at_utc"]) if app_env.get("reviewed_at_utc") else None,
        reviewer_note=str(app_env["review_note"]) if app_env.get("review_note") else None,
        reviewer_signature_status=audit.reviewer_signature_status,
        scitt_log_status=audit.scitt_log_status,
        scitt_log_id=str(scitt_json_doc["log_id"]) if scitt_json_doc.get("log_id") else None,
        scitt_tree_size=int(scitt_sth["tree_size"]) if isinstance(scitt_sth.get("tree_size"), int) else None,
        scitt_leaf_index=int(scitt_json_doc["leaf_index"]) if isinstance(scitt_json_doc.get("leaf_index"), int) else None,
        has_cose_receipt=artifact.scitt_cose_bytes is not None,
        has_scitt_statement=artifact.scitt_statement_bytes is not None,
        fincen_xml_status=audit.fincen_xml_status,
        fincen_whole_dollar_total=(
            str(fincen_recon["fincen_whole_dollar_total"])
            if fincen_recon.get("fincen_whole_dollar_total") is not None
            else None
        ),
        fincen_exact_usd_total=(
            str(fincen_recon["exact_usd_total"])
            if fincen_recon.get("exact_usd_total") is not None
            else None
        ),
        fincen_xml_withheld_reason=fincen_withheld_reason,
        agent_delegation=deleg_vm,
        bsa_tipping_off_redacted=bool(audit_receipt.get("bsa_tipping_off_redacted") is True),
        audit_errors=_deduplicate_errors(audit.errors),
        verification_limits=audit.verification_limits,
        witness_quorum_status=audit.witness_quorum_status,
        witness_cosignature_count=audit.witness_cosignature_count,
        supersession_status=eff_supersession_status,
        superseded_by_bundle_id=eff_superseded_by,
        superseded_by_revision=artifact.superseded_by_revision,
        supersedes_bundle_id=supersedes_bid,
        parent_bundle_digest=parent_digest,
        trust_root_governed=artifact.trust_root is not None,
    )

    # Live-recomputed payload digest + strictly PUBLIC Ed25519 verification envelope for browser SubtleCrypto
    if artifact.archive_security_error is not None:
        expected_payload_digest = ""
    else:
        expected_payload_digest = compute_bundle_payload_digest(
            sha256_hex(artifact.narrative_bytes),
            sha256_hex(artifact.manifest_bytes),
            sha256_hex(artifact.fincen_xml_bytes) if artifact.fincen_xml_bytes is not None else None,
        )

    def _safe_public_pem_str(raw_pem: bytes | None) -> str | None:
        if not raw_pem:
            return None
        decoded = raw_pem.decode("utf-8", errors="replace").strip()
        if "PRIVATE KEY" in decoded:
            raise ValueError("Private key PEM forbidden in public inspector envelope")
        return decoded if "BEGIN PUBLIC KEY" in decoded else None

    sql_sig_raw = _extract_public_sig_dict(sql_cert_meta.get("signature"))
    sql_digest_raw = (
        str(sql_cert_meta["certificate_digest"])
        if sql_cert_meta.get("certificate_digest")
        else (str(sql_meta["certificate_digest"]) if sql_meta.get("certificate_digest") else None)
    )
    settle_sig_raw = _extract_public_sig_dict(settlement_meta.get("signature"))
    settle_digest_raw = (
        str(settlement_meta["anchor_digest"]) if settlement_meta.get("anchor_digest") else None
    )
    intake_sig_raw = _extract_public_sig_dict(intake_meta.get("signature"))
    intake_digest_raw = (
        str(intake_meta["certificate_digest"]) if intake_meta.get("certificate_digest") else None
    )
    agent_trace_meta: dict[str, Any] = _as_dict(case_meta.get("agent_trace"))
    agent_trace_sig_raw = _extract_public_sig_dict(agent_trace_meta.get("signature"))
    agent_trace_digest_raw = (
        str(agent_trace_meta["trace_digest"])
        if agent_trace_meta.get("trace_digest")
        else audit.agent_trace_digest
    )
    witness_policy_pems: dict[str, str | None] = (
        {
            w.witness_id: _safe_public_pem_str(w.public_key_pem.encode("utf-8"))
            for w in artifact.witness_quorum_policy.witnesses
        }
        if artifact.witness_quorum_policy is not None
        else {}
    )
    witness_wc_entries: list[dict[str, Any]] = []
    for raw_wc in _as_list(scitt_quorum_doc.get("witness_cosignatures")):
        if not isinstance(raw_wc, Mapping):
            continue
        wid_str = str(raw_wc.get("witness_id") or "")
        wsig_dict = _extract_public_sig_dict(raw_wc.get("signature"))
        if wid_str and wsig_dict is not None:
            witness_wc_entries.append({
                "witness_id": wid_str,
                "witness_public_key_pem": witness_policy_pems.get(wid_str),
                "cosig_digest": str(raw_wc["cosig_digest"]) if raw_wc.get("cosig_digest") else None,
                "signature": wsig_dict,
            })

    def _resolve_public_pem_str(raw_pem: bytes | None, sig_dict: dict[str, str] | None) -> str | None:
        direct = _safe_public_pem_str(raw_pem)
        if direct is not None:
            return direct
        if artifact.trust_root is not None and isinstance(sig_dict, Mapping):
            kid = sig_dict.get("key_id")
            if isinstance(kid, str) and kid.strip():
                rec = artifact.trust_root.record_for_key_id(kid)
                if rec is not None:
                    return _safe_public_pem_str(rec.public_key_bytes())
        return None

    compiler_sig_dict = _extract_public_sig_dict(compiler_sig)
    approval_sig_dict = _extract_public_sig_dict(app_sig)
    webcrypto_envelope = WebCryptoEnvelopeVM(
        expected_payload_digest=expected_payload_digest,
        compiler_public_key_pem=_resolve_public_pem_str(artifact.compiler_public_key_pem, compiler_sig_dict),
        compiler_signature=compiler_sig_dict,
        reviewer_public_key_pem=_resolve_public_pem_str(artifact.reviewer_public_key_pem, approval_sig_dict),
        approval_payload_digest=str(app_env["payload_digest"]) if app_env.get("payload_digest") else None,
        approval_envelope_digest=(
            str(approval_doc["envelope_digest"]) if approval_doc.get("envelope_digest") else None
        ),
        approval_signature=approval_sig_dict,
        audit_receipt_payload_digest=(
            str(audit_receipt["payload_digest"]) if audit_receipt.get("payload_digest") else None
        ),
        audit_receipt_digest=(
            str(audit_receipt["receipt_digest"]) if audit_receipt.get("receipt_digest") else None
        ),
        audit_receipt_signature=_extract_public_sig_dict(audit_receipt.get("receipt_signature")),
        archive_security_error=artifact.archive_security_error,
        sql_public_key_pem=_resolve_public_pem_str(artifact.sql_public_key_pem, sql_sig_raw),
        sql_proof_digest=sql_digest_raw,
        sql_proof_signature=sql_sig_raw,
        settlement_public_key_pem=_resolve_public_pem_str(artifact.settlement_public_key_pem, settle_sig_raw),
        settlement_anchor_digest=settle_digest_raw,
        settlement_anchor_signature=settle_sig_raw,
        intake_public_key_pem=_resolve_public_pem_str(artifact.intake_public_key_pem, intake_sig_raw),
        intake_mapping_digest=intake_digest_raw,
        intake_mapping_signature=intake_sig_raw,
        agent_trace_public_key_pem=_resolve_public_pem_str(artifact.agent_trace_public_key_pem, agent_trace_sig_raw),
        agent_trace_digest=agent_trace_digest_raw,
        agent_trace_signature=agent_trace_sig_raw,
        witness_cosignatures=tuple(witness_wc_entries),
        signed_report=_signed_report(artifact),
    )
    return panel_crypto_cose, webcrypto_envelope


def build_inspector_view_model(
    artifact: SealedInspectorArtifact,
    *,
    salts_bytes_for_audit_only: bytes | None = None,
) -> InspectorViewModel:
    """Run live cryptographic verification on `artifact` and build an immutable zero-salt `InspectorViewModel`."""
    if artifact.archive_security_error is not None:
        audit = OfflineAuditReport(
            verified=False,
            payload_digest="",
            ledger_digest="",
            field_merkle_root="",
            compiler_signature_status="FAILED",
            reviewer_signature_status="NOT_CHECKED",
            scitt_log_status="NOT_CHECKED",
            claim_verification_status="FAILED",
            fincen_xml_status="NOT_CHECKED",
            provenance_status="NOT_CHECKED",
            provenance_files_checked=0,
            claims_checked=0,
            classification="UNKNOWN",
            disposition="UNKNOWN",
            errors=[f"ZIP archive security violation: {artifact.archive_security_error}"],
            verification_limits="Archive rejected by hardened ZIP intake perimeter before parsing.",
        )
        manifest: dict[str, Any] = {}
        signatures: dict[str, Any] = {}
        audit_receipt: dict[str, Any] = {}
        approval_doc: dict[str, Any] = {}
        scitt_json_doc: dict[str, Any] = {}
        scitt_quorum_doc: dict[str, Any] = {}
        policy_pack_obj: BankPolicyPack | None = None
    else:
        audit = verify_bundle_files(
            narrative_bytes=artifact.narrative_bytes,
            manifest_bytes=artifact.manifest_bytes,
            signatures_bytes=artifact.signatures_bytes,
            fincen_xml_bytes=artifact.fincen_xml_bytes,
            approval_bytes=artifact.approval_bytes,
            audit_receipt_bytes=artifact.audit_receipt_bytes,
            scitt_receipt_bytes=artifact.scitt_receipt_bytes,
            scitt_cose_bytes=artifact.scitt_cose_bytes,
            scitt_statement_bytes=artifact.scitt_statement_bytes,
            scitt_quorum_bytes=artifact.scitt_quorum_bytes,
            policy_pack_bytes=artifact.policy_pack_bytes,
            salts_bytes=salts_bytes_for_audit_only,
            compiler_public_key_pem=artifact.compiler_public_key_pem,
            reviewer_public_key_pem=artifact.reviewer_public_key_pem,
            log_public_key_pem=artifact.log_public_key_pem,
            sql_public_key_pem=artifact.sql_public_key_pem,
            settlement_public_key_pem=artifact.settlement_public_key_pem,
            intake_public_key_pem=artifact.intake_public_key_pem,
            agent_trace_public_key_pem=artifact.agent_trace_public_key_pem,
            witness_quorum_policy=artifact.witness_quorum_policy,
            trust_root=artifact.trust_root,
            trust_evaluation_time_utc=artifact.trust_evaluation_time_utc,
            require_approval=artifact.require_approval,
            require_scitt=artifact.require_scitt,
            require_witness_quorum=artifact.require_witness_quorum,
            require_embedded_policy_file=artifact.policy_pack_bytes is not None,
        )
        # Immediately discard salts_bytes_for_audit_only after cryptographic check; never inspect or retain it.
        manifest = _safe_json_loads_dict(artifact.manifest_bytes)
        signatures = _safe_json_loads_dict(artifact.signatures_bytes)
        audit_receipt = _safe_json_loads_dict(artifact.audit_receipt_bytes)
        approval_doc = _safe_json_loads_dict(artifact.approval_bytes)
        scitt_json_doc = _safe_json_loads_dict(artifact.scitt_receipt_bytes)
        scitt_quorum_doc = _safe_json_loads_dict(artifact.scitt_quorum_bytes)
        policy_pack_obj = None
        if artifact.policy_pack_bytes:
            try:
                policy_pack_obj = BankPolicyPack.model_validate(_safe_json_loads_dict(artifact.policy_pack_bytes))
            except Exception:
                policy_pack_obj = None

    case_meta: dict[str, Any] = _as_dict(manifest.get("case"))
    ver_meta: dict[str, Any] = _as_dict(manifest.get("verification"))
    ledger_meta: dict[str, Any] = _as_dict(manifest.get("ledger"))

    raw_holes: list[Any] = _as_list(case_meta.get("typed_holes"))
    typed_hole_rows: list[TypedHoleRowVM] = []
    unresolved_count = 0
    for h in raw_holes:
        if not isinstance(h, Mapping):
            continue
        hid = str(h.get("hole_id") or "HOLE-UNKNOWN")
        resolved_by_val = str(h["resolved_by"]) if h.get("resolved_by") else None
        is_res = resolved_by_val is not None
        if not is_res:
            unresolved_count += 1
        typed_hole_rows.append(
            TypedHoleRowVM(
                hole_id=hid,
                dom_id=make_safe_dom_id("hole", hid),
                hole_kind=str(h.get("hole_kind") or "OFF_LEDGER_EVIDENCE"),
                section=str(h.get("section") or "WHY"),
                summary=str(h.get("summary") or ""),
                required_approver_role=str(h.get("required_approver_role") or "MLRO"),
                statutory_basis=str(h["statutory_basis"]) if h.get("statutory_basis") else None,
                is_resolved=is_res,
                resolved_by=resolved_by_val,
                resolution_rationale=str(h["resolution_rationale"]) if h.get("resolution_rationale") else None,
            )
        )
    # Honor manifest counter if higher so missing entries cannot under-report open holes;
    # fail closed if tampered negative.
    raw_unres_cnt = case_meta.get("unresolved_typed_hole_count")
    if isinstance(raw_unres_cnt, int) and not isinstance(raw_unres_cnt, bool):
        if raw_unres_cnt < 0:
            unresolved_count = -1
        elif raw_unres_cnt > unresolved_count:
            unresolved_count = raw_unres_cnt

    verdict = derive_verdict_lattice(audit, unresolved_typed_hole_count=unresolved_count)
    vmeta = VERDICT_METADATA[verdict]

    # Reconstruct embedded ledger for Panel 1 & Defractor span resolution
    ledger = _reconstruct_ledger_for_view(manifest)
    cited_event_ids = [str(x) for x in (manifest.get("cited_event_ids") or ()) if isinstance(x, str)]
    cited_event_set = set(cited_event_ids)
    bundle_id_str = str(signatures.get("bundle_id") or artifact.bundle_id or "unknown-bundle")
    case_id_str = str(case_meta.get("case_id") or artifact.case_id or "unknown-case")
    raw_claims: list[Any] = _as_list(manifest.get("factual_claims"))

    panel_sql_ledger, settlement_rails, intake_vendor_str = _build_sql_ledger_panel(
        audit, ledger, ledger_meta, cited_event_set
    )
    panel_policy_matrix, triggered_set = _build_policy_matrix_panel(
        audit,
        manifest,
        case_meta,
        ver_meta,
        policy_pack_obj,
        ledger,
        cited_event_ids,
        raw_holes,
        verdict,
    )
    panel_governance = _build_governance_panel(
        audit,
        artifact,
        manifest,
        case_meta,
        ver_meta,
        raw_claims,
        typed_hole_rows,
        unresolved_count,
        triggered_set,
        case_id_str,
    )

    # Panel 4: Defractor 6-Section Narrative Proof Tour
    raw_sections: dict[str, Any] = _as_dict(manifest.get("sections"))
    manifest_span_proofs: list[Any] = _as_list(
        manifest.get("span_proofs") or manifest.get("grounded_span_proofs")
    )
    claims_mappings: list[Mapping[str, Any]] = [c for c in raw_claims if isinstance(c, Mapping)]
    holes_mappings: list[Mapping[str, Any]] = [h for h in raw_holes if isinstance(h, Mapping)]
    span_proof_mappings: list[Mapping[str, Any]] = [sp for sp in manifest_span_proofs if isinstance(sp, Mapping)]
    is_verified_binding = verdict != "TAMPERED_OR_FAILED"
    section_vms: list[NarrativeSectionVM] = []
    all_spans: list[ResolvedProofSpan] = []
    claim_ir_mapping: Mapping[str, Any] | None = _as_dict(manifest.get("claim_ir")) or None
    for sec_key in ("who", "what", "where", "when", "why", "how"):
        sec_text = str(raw_sections.get(sec_key) or "")
        spans, segments = resolve_section_proof_spans(
            sec_key.upper(),
            sec_text,
            ledger=ledger,
            factual_claims=claims_mappings,
            typed_holes=holes_mappings,
            cited_event_ids=cited_event_ids,
            triggered_rule_ids=sorted(triggered_set),
            manifest_span_proofs=span_proof_mappings,
            claim_ir=claim_ir_mapping,
            verified_binding=is_verified_binding,
        )
        section_vms.append(
            NarrativeSectionVM(
                section=sec_key.upper(),
                raw_text=sec_text,
                spans=spans,
                segments=segments,
            )
        )
        all_spans.extend(spans)

    raw_totals = ver_meta.get("computed_totals_by_currency")
    computed_totals = (
        {str(k): str(v) for k, v in sorted(raw_totals.items())} if isinstance(raw_totals, Mapping) else {}
    )
    panel_narrative_tour = NarrativeTourPanelVM(
        sections=tuple(section_vms),
        all_spans=tuple(all_spans),
        computed_totals_by_currency=computed_totals,
    )

    panel_crypto_cose, webcrypto_envelope = _build_crypto_and_webcrypto_panels(
        audit,
        artifact,
        manifest,
        signatures,
        audit_receipt,
        approval_doc,
        scitt_json_doc,
        scitt_quorum_doc,
        case_meta,
        ledger_meta,
        bundle_id_str,
        case_id_str,
        unresolved_count,
    )
    morphism_chain = _derive_morphism_chain(
        audit,
        verdict=verdict,
        unresolved_count=unresolved_count,
        bound_span_count=len(all_spans),
        settlement_rails=settlement_rails,
        intake_vendor=intake_vendor_str,
    )
    first_failing_morphism = _derive_first_failing_morphism(
        morphism_chain,
        verdict=verdict,
        archive_security_error=artifact.archive_security_error,
    )
    epistemic_scope_notices = _derive_epistemic_scope_notices(
        audit,
        smt_status=panel_governance.smt_status,
        reconciliation_status=panel_sql_ledger.reconciliation_status,
    )
    verdict_guidance = _format_verdict_guidance(
        verdict,
        morphism_chain,
        unresolved_count=unresolved_count,
        first_failing_morphism=first_failing_morphism,
        epistemic_scope_notices=epistemic_scope_notices,
    )
    trusted_verdict_commitment = _compute_trusted_verdict_commitment(
        verdict=verdict,
        audit=audit,
        bundle_id=bundle_id_str,
        unresolved_count=unresolved_count,
    )

    return InspectorViewModel(
        verdict=verdict,
        verdict_token=vmeta["token"],
        verdict_short_label=vmeta["short_label"],
        verdict_border_geometry=vmeta["border_geometry"],
        verdict_css_class=vmeta["css_class"],
        verdict_guidance=verdict_guidance,
        trusted_verdict_commitment_sha256=trusted_verdict_commitment,
        morphism_chain=morphism_chain,
        webcrypto_envelope=webcrypto_envelope,
        audit_report=audit,
        showcase_slug=artifact.showcase_slug,
        showcase_label=artifact.showcase_label,
        panel_sql_ledger=panel_sql_ledger,
        panel_policy_matrix=panel_policy_matrix,
        panel_governance=panel_governance,
        panel_narrative_tour=panel_narrative_tour,
        panel_crypto_cose=panel_crypto_cose,
        first_failing_morphism=first_failing_morphism,
        epistemic_scope_notices=epistemic_scope_notices,
    )


def build_inspector_view_model_from_zip(
    zip_path: Path,
    *,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: WitnessQuorumPolicy | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
    showcase_slug: str | None = None,
    showcase_label: str | None = None,
    superseded_by_bundle_id: str | None = None,
    superseded_by_revision: int | None = None,
) -> InspectorViewModel:
    """Audit a hardened `.zip` bundle offline and build a strictly salt-free `InspectorViewModel`."""
    try:
        members = read_hardened_bundle_zip(zip_path)
    except BundleSecurityError as exc:
        failed_artifact = SealedInspectorArtifact(
            bundle_id=zip_path.stem,
            case_id=zip_path.stem,
            revision_number=1,
            narrative_bytes=b"",
            manifest_bytes=b"{}",
            signatures_bytes=b"{}",
            archive_security_error=str(exc),
            showcase_slug=showcase_slug,
            showcase_label=showcase_label,
        )
        return build_inspector_view_model(failed_artifact)

    manifest_obj = _safe_json_loads_dict(members.get("manifest.json"))
    sigs_obj = _safe_json_loads_dict(members.get("signatures.json"))
    case_obj: dict[str, Any] = _as_dict(manifest_obj.get("case"))
    rev_raw = case_obj.get("revision_number", 1)
    rev = int(rev_raw) if isinstance(rev_raw, int) and not isinstance(rev_raw, bool) and rev_raw >= 1 else 1
    artifact = SealedInspectorArtifact(
        bundle_id=str(sigs_obj.get("bundle_id") or zip_path.stem),
        case_id=str(case_obj.get("case_id") or zip_path.stem),
        revision_number=rev,
        narrative_bytes=members["narrative.txt"],
        manifest_bytes=members["manifest.json"],
        signatures_bytes=members["signatures.json"],
        audit_receipt_bytes=members.get("audit_receipt.json"),
        fincen_xml_bytes=members.get("fincen_sar.xml"),
        approval_bytes=members.get("approval.json"),
        scitt_receipt_bytes=members.get("scitt_receipt.json"),
        scitt_cose_bytes=members.get("scitt_receipt.cose"),
        scitt_statement_bytes=members.get("scitt_statement.cose"),
        scitt_quorum_bytes=members.get("scitt_quorum.json"),
        policy_pack_bytes=members.get("policy_pack.json"),
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
        showcase_slug=showcase_slug,
        showcase_label=showcase_label,
        superseded_by_bundle_id=superseded_by_bundle_id,
        superseded_by_revision=superseded_by_revision,
    )
    # Pass sealed salts.json ONLY to verify_bundle_files integrity check, never storing it on artifact/view model.
    return build_inspector_view_model(artifact, salts_bytes_for_audit_only=members.get("salts.json"))


def _resolve_safe_store_zip_path(store_dir: Path, safe_id: str) -> Path | None:
    """Safely locate `<store_dir>/<safe_id>.zip` (or `.argus`) blocking symlinks & sibling-prefix escapes."""
    store_resolved = store_dir.resolve()
    for ext in (".zip", ".argus"):
        cand = store_dir / f"{safe_id}{ext}"
        try:
            st = os.lstat(cand)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise BundleStoreSecurityError(f"Unreadable bundle store entry: {exc}") from None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise BundleStoreSecurityError(
                f"Non-regular or symlink file rejected in ARGUS_BUNDLE_STORE_DIR: {cand.name!r}"
            )
        cand_resolved = cand.resolve()
        if not cand_resolved.is_relative_to(store_resolved):
            raise BundleStoreSecurityError(
                f"Path escape rejected in ARGUS_BUNDLE_STORE_DIR: {cand.name!r}"
            )
        return cand_resolved
    return None


_DEFAULT_LIVE_TRUST_ROOT_VM_CACHE_TTL_SECONDS: float = 60.0
_TRUST_ROOT_EXPIRY_SAFETY_MARGIN_SECONDS: float = 0.05
_ARTIFACT_IDENTITY_CACHE_LOCK = threading.RLock()
_ARTIFACT_IDENTITY_CACHE: dict[int, tuple[weakref.ReferenceType[SealedInspectorArtifact], bool, str]] = {}


def _hash_framed_opt_bytes(hasher: Any, label: bytes, data: bytes | None) -> None:
    hasher.update(label)
    if data is None:
        hasher.update(b"\x00NONE\x00")
        return
    hasher.update(b"\x01")
    hasher.update(str(len(data)).encode("ascii"))
    hasher.update(b":")
    hasher.update(data)
    hasher.update(b"\x00")


def _hash_framed_opt_str(hasher: Any, label: bytes, value: str | None) -> None:
    _hash_framed_opt_bytes(hasher, label, value.encode("utf-8") if value is not None else None)


def _artifact_cache_identity(artifact: SealedInspectorArtifact) -> str:
    """Compute a collision-resistant content-addressed cache key over every audit-affecting artifact input."""
    smt_now = is_smt_available()
    art_id = id(artifact)
    with _ARTIFACT_IDENTITY_CACHE_LOCK:
        cached = _ARTIFACT_IDENTITY_CACHE.get(art_id)
        if cached is not None and cached[0]() is artifact and cached[1] == smt_now:
            return cached[2]
    h = hashlib.sha256()
    _hash_framed_opt_str(h, b"ver", VERIFIER_VERSION)
    _hash_framed_opt_str(h, b"smt", "1" if smt_now else "0")
    _hash_framed_opt_str(h, b"bid", artifact.bundle_id)
    _hash_framed_opt_str(h, b"cid", artifact.case_id)
    _hash_framed_opt_str(h, b"rev", str(artifact.revision_number))
    _hash_framed_opt_bytes(h, b"nar", artifact.narrative_bytes)
    _hash_framed_opt_bytes(h, b"man", artifact.manifest_bytes)
    _hash_framed_opt_bytes(h, b"sig", artifact.signatures_bytes)
    _hash_framed_opt_bytes(h, b"rec", artifact.audit_receipt_bytes)
    _hash_framed_opt_bytes(h, b"xml", artifact.fincen_xml_bytes)
    _hash_framed_opt_bytes(h, b"app", artifact.approval_bytes)
    _hash_framed_opt_bytes(h, b"scr", artifact.scitt_receipt_bytes)
    _hash_framed_opt_bytes(h, b"scc", artifact.scitt_cose_bytes)
    _hash_framed_opt_bytes(h, b"scs", artifact.scitt_statement_bytes)
    _hash_framed_opt_bytes(h, b"scq", artifact.scitt_quorum_bytes)
    _hash_framed_opt_bytes(h, b"pol", artifact.policy_pack_bytes)
    _hash_framed_opt_bytes(h, b"k_comp", artifact.compiler_public_key_pem)
    _hash_framed_opt_bytes(h, b"k_rev", artifact.reviewer_public_key_pem)
    _hash_framed_opt_bytes(h, b"k_log", artifact.log_public_key_pem)
    _hash_framed_opt_bytes(h, b"k_sql", artifact.sql_public_key_pem)
    _hash_framed_opt_bytes(h, b"k_set", artifact.settlement_public_key_pem)
    _hash_framed_opt_bytes(h, b"k_int", artifact.intake_public_key_pem)
    _hash_framed_opt_bytes(h, b"k_trc", artifact.agent_trace_public_key_pem)
    wqp_dig = artifact.witness_quorum_policy.policy_digest() if artifact.witness_quorum_policy is not None else None
    _hash_framed_opt_str(h, b"wqp", wqp_dig)
    tr_dig = artifact.trust_root.trust_root_digest if artifact.trust_root is not None else None
    _hash_framed_opt_str(h, b"tr", tr_dig)
    _hash_framed_opt_str(h, b"tr_eval", artifact.trust_evaluation_time_utc)
    flags = (
        f"{int(artifact.require_approval)}:{int(artifact.require_scitt)}:{int(artifact.require_witness_quorum)}"
    )
    _hash_framed_opt_str(h, b"flags", flags)
    _hash_framed_opt_str(h, b"err", artifact.archive_security_error)
    _hash_framed_opt_str(h, b"slug", artifact.showcase_slug)
    _hash_framed_opt_str(h, b"label", artifact.showcase_label)
    _hash_framed_opt_str(h, b"sup_bid", artifact.superseded_by_bundle_id)
    _hash_framed_opt_str(
        h,
        b"sup_rev",
        str(artifact.superseded_by_revision) if artifact.superseded_by_revision is not None else None,
    )
    digest = h.hexdigest()

    def _evict(dead_ref: Any, aid: int = art_id) -> None:
        with _ARTIFACT_IDENTITY_CACHE_LOCK:
            entry = _ARTIFACT_IDENTITY_CACHE.get(aid)
            if entry is not None and entry[0] is dead_ref:
                _ARTIFACT_IDENTITY_CACHE.pop(aid, None)

    art_ref = weakref.ref(artifact, _evict)
    with _ARTIFACT_IDENTITY_CACHE_LOCK:
        _ARTIFACT_IDENTITY_CACHE[art_id] = (art_ref, smt_now, digest)
    return digest


def _artifact_vm_cache_expiry_monotonic(
    artifact: SealedInspectorArtifact,
    *,
    now_monotonic: float,
    now_utc: datetime,
    max_live_trust_root_ttl_seconds: float = _DEFAULT_LIVE_TRUST_ROOT_VM_CACHE_TTL_SECONDS,
) -> tuple[bool, float | None]:
    """Compute fail-closed stated cache expiry for a `SealedInspectorArtifact`.

    Returns `(cacheable, expires_at_monotonic)`:
      - When `trust_root is None` or `trust_evaluation_time_utc is not None`, the audit is a pure
        mathematical function of immutable artifact bytes + fixed evaluation time (`(True, None)`).
      - When `trust_root` is evaluated against live wall-clock time (`trust_evaluation_time_utc is None`),
        caps cache lifetime strictly before the earliest upcoming key validity transition (`valid_from`,
        `valid_until`, `revoked_at`) and never beyond `max_live_trust_root_ttl_seconds`.
    """
    if artifact.trust_root is None or artifact.trust_evaluation_time_utc is not None:
        return True, None
    ttl = float(max(0.0, max_live_trust_root_ttl_seconds))
    for rec in artifact.trust_root.records:
        for ts_str in (rec.valid_from_utc, rec.valid_until_utc, rec.revoked_at_utc):
            if not ts_str:
                continue
            try:
                boundary = parse_utc_timestamp(ts_str)
            except Exception:
                return False, None
            delta = (boundary - now_utc).total_seconds()
            if 0.0 <= delta < ttl:
                ttl = delta
    if ttl <= _TRUST_ROOT_EXPIRY_SAFETY_MARGIN_SECONDS:
        return False, None
    return True, now_monotonic + max(0.0, ttl - _TRUST_ROOT_EXPIRY_SAFETY_MARGIN_SECONDS)


class InspectorBundleStore:
    """Bounded, thread-safe, strictly zero-salt inspector store with showcase + optional `.zip` directory lookup."""

    def __init__(
        self,
        *,
        max_entries: int = 128,
        bundle_store_dir: Path | None = None,
        compiler_public_key_pem: bytes | None = None,
        reviewer_public_key_pem: bytes | None = None,
        log_public_key_pem: bytes | None = None,
        sql_public_key_pem: bytes | None = None,
        settlement_public_key_pem: bytes | None = None,
        intake_public_key_pem: bytes | None = None,
        agent_trace_public_key_pem: bytes | None = None,
        showcase_loader: Callable[[], dict[str, SealedInspectorArtifact]] | None = None,
        live_trust_root_cache_ttl_seconds: float = _DEFAULT_LIVE_TRUST_ROOT_VM_CACHE_TTL_SECONDS,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._lock = threading.Lock()
        self._showcase_init_lock = threading.Lock()
        self._max_entries = int(max_entries)
        self._max_vm_cache = max(16, self._max_entries + 16)
        self._live_trust_root_cache_ttl_seconds = float(max(0.0, live_trust_root_cache_ttl_seconds))
        self._bundle_store_dir = bundle_store_dir
        self._compiler_pub = compiler_public_key_pem
        self._reviewer_pub = reviewer_public_key_pem
        self._log_pub = log_public_key_pem
        self._sql_pub = sql_public_key_pem
        self._settlement_pub = settlement_public_key_pem
        self._intake_pub = intake_public_key_pem
        self._agent_trace_pub = agent_trace_public_key_pem
        self._showcase_loader = showcase_loader
        self._showcase_cache: dict[str, SealedInspectorArtifact] | None = None
        self._artifacts: OrderedDict[str, SealedInspectorArtifact] = OrderedDict()
        self._artifact_disk_sig: dict[str, tuple[int, int]] = {}
        self._case_latest: dict[str, tuple[int, int, str]] = {}
        self._superseded_by: dict[str, tuple[str, int | None]] = {}
        self._superseded_journal_offset: int = 0
        self._vm_cache: OrderedDict[str, tuple[InspectorViewModel, float | None]] = OrderedDict()
        self._inflight_vm_locks: dict[str, tuple[threading.Lock, int]] = {}
        self._seq = 0
        self._state_generation = 0

    def _sync_superseded_from_disk_locked(self) -> None:
        if self._bundle_store_dir is None:
            return
        journal_path = self._bundle_store_dir / "_superseded_bundles.jsonl"
        if not journal_path.is_file():
            return
        try:
            size = journal_path.stat().st_size
            if size < self._superseded_journal_offset:
                self._superseded_journal_offset = 0
            if size == self._superseded_journal_offset:
                return
            with journal_path.open("rb") as fh:
                fh.seek(self._superseded_journal_offset)
                raw = fh.read()
        except OSError:
            return
        last_nl = raw.rfind(b"\n")
        if last_nl < 0:
            return
        complete = raw[: last_nl + 1]
        for line in complete.splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line.decode("utf-8"))
            except Exception:
                continue
            if (
                isinstance(rec, Mapping)
                and isinstance(rec.get("source_bundle_id"), str)
                and isinstance(rec.get("new_bundle_id"), str)
            ):
                src_bid = str(rec["source_bundle_id"])
                new_bid = str(rec["new_bundle_id"])
                existing = self._superseded_by.get(src_bid)
                new_rev = existing[1] if existing and existing[0] == new_bid else None
                if existing != (new_bid, new_rev):
                    self._superseded_by[src_bid] = (new_bid, new_rev)
                    self._state_generation += 1
        self._superseded_journal_offset += len(complete)

    def mark_superseded(
        self,
        source_bundle_id: str,
        new_bundle_id: str,
        *,
        new_revision_number: int | None = None,
    ) -> None:
        """Record that `source_bundle_id` has been superseded by `new_bundle_id` so UI surfaces stay honest."""
        src_clean = validate_inspector_id(source_bundle_id)
        new_clean = validate_inspector_id(new_bundle_id)
        with self._lock:
            self._sync_superseded_from_disk_locked()
            eff_rev = new_revision_number
            if eff_rev is None and new_clean in self._artifacts:
                eff_rev = self._artifacts[new_clean].revision_number
            self._superseded_by[src_clean] = (new_clean, eff_rev)
            self._state_generation += 1

    def _lookup_supersession_locked(self, art: SealedInspectorArtifact) -> tuple[str | None, int | None]:
        self._sync_superseded_from_disk_locked()
        direct = self._superseded_by.get(art.bundle_id)
        if direct is not None:
            succ_bid, succ_rev = direct
            if succ_rev is None and succ_bid in self._artifacts:
                succ_rev = self._artifacts[succ_bid].revision_number
            return succ_bid, succ_rev
        latest = self._case_latest.get(art.case_id)
        if latest is not None and latest[2] != art.bundle_id and latest[0] > art.revision_number:
            return latest[2], latest[0]
        return None, None

    def _ensure_showcase_loaded(self) -> dict[str, SealedInspectorArtifact]:
        with self._lock:
            if self._showcase_cache is not None:
                return dict(self._showcase_cache)
        with self._showcase_init_lock:
            with self._lock:
                if self._showcase_cache is not None:
                    return dict(self._showcase_cache)
            built = dict(self._showcase_loader()) if self._showcase_loader is not None else build_showcase_artifacts()
            with self._lock:
                if self._showcase_cache is None:
                    self._showcase_cache = built
                    self._state_generation += 1
                return dict(self._showcase_cache)

    def _ensure_showcase_loaded_locked(self) -> dict[str, SealedInspectorArtifact]:
        if self._showcase_cache is None:
            if self._showcase_loader is not None:
                self._showcase_cache = dict(self._showcase_loader())
            else:
                self._showcase_cache = build_showcase_artifacts()
            self._state_generation += 1
        return self._showcase_cache

    def _store_cached_view_model(
        self,
        cache_key: str,
        artifact: SealedInspectorArtifact,
        vm: InspectorViewModel,
    ) -> None:
        now_mono = time.monotonic()
        now_utc = datetime.now(UTC)
        cacheable, expires_at = _artifact_vm_cache_expiry_monotonic(
            artifact,
            now_monotonic=now_mono,
            now_utc=now_utc,
            max_live_trust_root_ttl_seconds=self._live_trust_root_cache_ttl_seconds,
        )
        if not cacheable:
            return
        with self._lock:
            self._vm_cache[cache_key] = (vm, expires_at)
            self._vm_cache.move_to_end(cache_key)
            while len(self._vm_cache) > self._max_vm_cache:
                self._vm_cache.popitem(last=False)

    def _get_or_build_view_model(self, artifact: SealedInspectorArtifact) -> InspectorViewModel:
        """Return a verified `InspectorViewModel` via bounded singleflight content-addressed memoization."""
        cache_key = _artifact_cache_identity(artifact)
        now_mono = time.monotonic()
        with self._lock:
            cached = self._vm_cache.get(cache_key)
            if cached is not None:
                vm_obj, expires_at = cached
                if expires_at is None or now_mono < expires_at:
                    self._vm_cache.move_to_end(cache_key)
                    return vm_obj
                del self._vm_cache[cache_key]
            lock_entry = self._inflight_vm_locks.get(cache_key)
            if lock_entry is None:
                key_lock = threading.Lock()
                self._inflight_vm_locks[cache_key] = (key_lock, 1)
            else:
                key_lock, waiters = lock_entry
                self._inflight_vm_locks[cache_key] = (key_lock, waiters + 1)

        try:
            with key_lock:
                recheck_mono = time.monotonic()
                with self._lock:
                    cached_after = self._vm_cache.get(cache_key)
                    if cached_after is not None:
                        vm_obj, expires_at = cached_after
                        if expires_at is None or recheck_mono < expires_at:
                            self._vm_cache.move_to_end(cache_key)
                            return vm_obj
                        del self._vm_cache[cache_key]
                vm_built = build_inspector_view_model(artifact)
                self._store_cached_view_model(cache_key, artifact, vm_built)
                return vm_built
        finally:
            with self._lock:
                cur_entry = self._inflight_vm_locks.get(cache_key)
                if cur_entry is not None:
                    cur_lock, cur_waiters = cur_entry
                    if cur_waiters <= 1:
                        self._inflight_vm_locks.pop(cache_key, None)
                    else:
                        self._inflight_vm_locks[cache_key] = (cur_lock, cur_waiters - 1)

    def overview_state_digest(self) -> str:
        """Compute a fast deterministic state fingerprint for `ETag` revalidation across showcase & user artifacts."""
        showcase = self._ensure_showcase_loaded()
        with self._lock:
            self._sync_superseded_from_disk_locked()
            h = hashlib.sha256()
            _hash_framed_opt_str(h, b"ver", VERIFIER_VERSION)
            _hash_framed_opt_str(h, b"smt", "1" if is_smt_available() else "0")
            _hash_framed_opt_str(h, b"gen", str(self._state_generation))
            for slug in ("demo", "demo-hole-open", "demo-tampered"):
                s_art = showcase.get(slug)
                if s_art is not None:
                    _hash_framed_opt_str(h, b"s", f"{slug}:{s_art.bundle_id}:{s_art.revision_number}")
            for art in reversed(list(self._artifacts.values())):
                succ_bid, succ_rev = self._lookup_supersession_locked(art)
                _hash_framed_opt_str(
                    h,
                    b"u",
                    f"{art.bundle_id}:{art.case_id}:{art.revision_number}:{succ_bid or ''}:{succ_rev or ''}",
                )
            return h.hexdigest()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    def put_compiled_bundle(
        self,
        bundle: CompiledBundle,
        *,
        compiler_public_key_pem: bytes,
        log_public_key_pem: bytes | None = None,
        sql_public_key_pem: bytes | None = None,
        settlement_public_key_pem: bytes | None = None,
        intake_public_key_pem: bytes | None = None,
        agent_trace_public_key_pem: bytes | None = None,
        approval_bytes: bytes | None = None,
        reviewer_public_key_pem: bytes | None = None,
    ) -> SealedInspectorArtifact:
        """Index a compiled bundle as a strictly salt-free artifact under both `bundle_id` and `case_id`."""
        artifact = SealedInspectorArtifact.from_compiled_bundle(
            bundle,
            compiler_public_key_pem=compiler_public_key_pem,
            approval_bytes=approval_bytes,
            reviewer_public_key_pem=reviewer_public_key_pem,
            log_public_key_pem=log_public_key_pem,
            sql_public_key_pem=sql_public_key_pem,
            settlement_public_key_pem=settlement_public_key_pem,
            intake_public_key_pem=intake_public_key_pem,
            agent_trace_public_key_pem=agent_trace_public_key_pem,
        )
        return self.put_artifact(artifact)

    def persist_redacted_artifact_zip(self, artifact: SealedInspectorArtifact) -> Path | None:
        """Persist a strictly salt-free deterministic `.zip` to `bundle_store_dir` atomically (31 U.S.C. 5318(g)(2))."""
        if self._bundle_store_dir is None:
            return None
        safe_id = validate_inspector_id(artifact.bundle_id)
        members: dict[str, bytes] = {
            "narrative.txt": artifact.narrative_bytes,
            "manifest.json": artifact.manifest_bytes,
            "signatures.json": artifact.signatures_bytes,
        }
        if artifact.audit_receipt_bytes is not None:
            members["audit_receipt.json"] = artifact.audit_receipt_bytes
        if artifact.fincen_xml_bytes is not None:
            members["fincen_sar.xml"] = artifact.fincen_xml_bytes
        if artifact.approval_bytes is not None:
            members["approval.json"] = artifact.approval_bytes
        if artifact.scitt_receipt_bytes is not None:
            members["scitt_receipt.json"] = artifact.scitt_receipt_bytes
        if artifact.scitt_cose_bytes is not None:
            members["scitt_receipt.cose"] = artifact.scitt_cose_bytes
        if artifact.scitt_statement_bytes is not None:
            members["scitt_statement.cose"] = artifact.scitt_statement_bytes
        if artifact.scitt_quorum_bytes is not None:
            members["scitt_quorum.json"] = artifact.scitt_quorum_bytes
        if artifact.policy_pack_bytes is not None:
            members["policy_pack.json"] = artifact.policy_pack_bytes
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for arcname in sorted(members):
                _write_deterministic_zip_member(zf, arcname, members[arcname])
        dest = self._bundle_store_dir / f"{safe_id}.zip"
        return atomic_write_bytes(dest, buf.getvalue(), mode=0o600, fsync=True)

    def put_artifact(
        self,
        artifact: SealedInspectorArtifact,
        *,
        persist_to_disk: bool = True,
    ) -> SealedInspectorArtifact:
        """Insert a salt-free `SealedInspectorArtifact`, persisting atomically to disk when configured."""
        persisted_path: Path | None = None
        if persist_to_disk and self._bundle_store_dir is not None:
            persisted_path = self.persist_redacted_artifact_zip(artifact)
        disk_sig: tuple[int, int] | None = None
        if persisted_path is not None and persisted_path.is_file():
            st = persisted_path.stat()
            disk_sig = (st.st_mtime_ns, st.st_size)
        with self._lock:
            self._seq += 1
            self._state_generation += 1
            bid = artifact.bundle_id
            if bid in self._artifacts:
                self._artifacts.move_to_end(bid)
            self._artifacts[bid] = artifact
            if disk_sig is not None:
                self._artifact_disk_sig[bid] = disk_sig

            if not bid.startswith("upload-"):
                prev = self._case_latest.get(artifact.case_id)
                if prev is None or (artifact.revision_number, self._seq) >= (prev[0], prev[1]):
                    self._case_latest[artifact.case_id] = (artifact.revision_number, self._seq, bid)

            while len(self._artifacts) > self._max_entries:
                evicted_bid, evicted_art = self._artifacts.popitem(last=False)
                self._artifact_disk_sig.pop(evicted_bid, None)
                cur_entry = self._case_latest.get(evicted_art.case_id)
                if cur_entry is not None and cur_entry[2] == evicted_bid:
                    # Re-point case_id to highest remaining revision if any, else drop cleanly
                    replacement: tuple[int, int, str] | None = None
                    for rem_bid, rem_art in self._artifacts.items():
                        if rem_art.case_id == evicted_art.case_id:
                            cand_key = (rem_art.revision_number, 0, rem_bid)
                            if replacement is None or cand_key >= replacement:
                                replacement = cand_key
                    if replacement is not None:
                        self._case_latest[evicted_art.case_id] = replacement
                    else:
                        del self._case_latest[evicted_art.case_id]
            return artifact

    def ingest_uploaded_zip_bytes(
        self,
        raw_zip_bytes: bytes,
        *,
        compiler_public_key_pem: bytes | None = None,
        reviewer_public_key_pem: bytes | None = None,
        log_public_key_pem: bytes | None = None,
        sql_public_key_pem: bytes | None = None,
        settlement_public_key_pem: bytes | None = None,
        intake_public_key_pem: bytes | None = None,
        agent_trace_public_key_pem: bytes | None = None,
        max_zip_bytes: int = 10 * 1024 * 1024,
    ) -> tuple[str, InspectorViewModel]:
        """Verify an uploaded `.zip` through the hardened Python verifier, strip salts, and index ephemerally.

        Never writes untrusted uploads to `ARGUS_BUNDLE_STORE_DIR` disk storage and unconditionally strips
        `salts.json` (`31 U.S.C. § 5318(g)(2)`) before constructing `SealedInspectorArtifact`.
        """
        if not isinstance(raw_zip_bytes, (bytes, bytearray)) or len(raw_zip_bytes) == 0:
            raise BundleSecurityError("Uploaded proof bundle .zip payload is empty")
        if len(raw_zip_bytes) > max_zip_bytes:
            raise BundleSecurityError(
                f"Uploaded proof bundle exceeds maximum allowed size ({max_zip_bytes} bytes)"
            )
        raw_bytes = bytes(raw_zip_bytes)
        members = dict(read_hardened_bundle_zip(raw_bytes))
        # Unconditionally strip 31 U.S.C. § 5318(g)(2) selective-disclosure salts before UI projection
        members.pop("salts.json", None)

        manifest_obj = _safe_json_loads_dict(members["manifest.json"])
        case_obj = _as_dict(manifest_obj.get("case"))
        recon_obj = _as_dict(_as_dict(manifest_obj.get("ledger")).get("reconciliation"))
        rev_raw = case_obj.get("revision_number", 1)
        rev = int(rev_raw) if isinstance(rev_raw, int) and not isinstance(rev_raw, bool) and rev_raw >= 1 else 1

        target_id = validate_inspector_id(f"upload-{sha256_hex(raw_bytes)[:16]}")
        case_id = str(case_obj.get("case_id") or target_id)
        has_scitt = any(
            members.get(k) is not None
            for k in ("scitt_receipt.json", "scitt_receipt.cose", "scitt_statement.cose")
        )
        eff_comp_pub = compiler_public_key_pem or self._compiler_pub
        eff_rev_pub = reviewer_public_key_pem or (
            self._reviewer_pub if members.get("approval.json") is not None else None
        )
        eff_log_pub = log_public_key_pem or (self._log_pub if has_scitt else None)
        eff_sql_pub = sql_public_key_pem or (
            self._sql_pub if isinstance(recon_obj.get("sql_proof"), Mapping) else None
        )
        eff_settle_pub = settlement_public_key_pem or (
            self._settlement_pub if isinstance(recon_obj.get("settlement_anchor"), Mapping) else None
        )
        eff_intake_pub = intake_public_key_pem or (
            self._intake_pub if isinstance(recon_obj.get("intake_mapping"), Mapping) else None
        )
        eff_trace_pub = agent_trace_public_key_pem or (
            self._agent_trace_pub if isinstance(case_obj.get("agent_trace"), Mapping) else None
        )

        artifact = SealedInspectorArtifact(
            bundle_id=target_id,
            case_id=case_id,
            revision_number=rev,
            narrative_bytes=members["narrative.txt"],
            manifest_bytes=members["manifest.json"],
            signatures_bytes=members["signatures.json"],
            audit_receipt_bytes=members.get("audit_receipt.json"),
            fincen_xml_bytes=members.get("fincen_sar.xml"),
            approval_bytes=members.get("approval.json"),
            scitt_receipt_bytes=members.get("scitt_receipt.json"),
            scitt_cose_bytes=members.get("scitt_receipt.cose"),
            scitt_statement_bytes=members.get("scitt_statement.cose"),
            scitt_quorum_bytes=members.get("scitt_quorum.json"),
            policy_pack_bytes=members.get("policy_pack.json"),
            compiler_public_key_pem=eff_comp_pub,
            reviewer_public_key_pem=eff_rev_pub,
            log_public_key_pem=eff_log_pub,
            sql_public_key_pem=eff_sql_pub,
            settlement_public_key_pem=eff_settle_pub,
            intake_public_key_pem=eff_intake_pub,
            agent_trace_public_key_pem=eff_trace_pub,
        )
        vm = self._get_or_build_view_model(artifact)
        self.put_artifact(artifact, persist_to_disk=False)
        return target_id, vm

    def list_overview_entries_with_vms(self) -> list[tuple[dict[str, Any], InspectorViewModel]]:
        """List pinned showcase + user bundle index entries alongside verified ViewModels in a single cached pass."""
        showcase = self._ensure_showcase_loaded()
        with self._lock:
            user_rows: list[tuple[SealedInspectorArtifact, str | None, int | None]] = []
            for art in reversed(list(self._artifacts.values())):
                succ_bid, succ_rev = self._lookup_supersession_locked(art)
                user_rows.append((art, succ_bid, succ_rev))

        items: list[tuple[dict[str, Any], InspectorViewModel]] = []
        for slug in ("demo", "demo-hole-open", "demo-tampered"):
            showcase_art = showcase.get(slug)
            if showcase_art is not None:
                vm = self._get_or_build_view_model(showcase_art)
                items.append((
                    {
                        "target_id": slug,
                        "bundle_id": vm.panel_crypto_cose.bundle_id,
                        "case_id": vm.panel_crypto_cose.case_id,
                        "revision_number": vm.panel_crypto_cose.revision_number,
                        "label": showcase_art.showcase_label or slug,
                        "verdict": vm.verdict,
                        "verdict_token": vm.verdict_token,
                        "disposition": vm.panel_crypto_cose.disposition,
                        "supersession_status": "HEAD",
                        "superseded_by_bundle_id": None,
                        "superseded_by_revision": None,
                        "is_showcase": True,
                    },
                    vm,
                ))
        for art, succ_bid, succ_rev in user_rows:
            eff_art = (
                replace(art, superseded_by_bundle_id=succ_bid, superseded_by_revision=succ_rev)
                if succ_bid is not None
                else art
            )
            vm = self._get_or_build_view_model(eff_art)
            items.append((
                {
                    "target_id": art.bundle_id,
                    "bundle_id": art.bundle_id,
                    "case_id": art.case_id,
                    "revision_number": art.revision_number,
                    "label": f"{art.case_id} (rev {art.revision_number})",
                    "verdict": vm.verdict,
                    "verdict_token": vm.verdict_token,
                    "disposition": vm.panel_crypto_cose.disposition,
                    "supersession_status": "SUPERSEDED" if succ_bid is not None else "HEAD",
                    "superseded_by_bundle_id": succ_bid,
                    "superseded_by_revision": succ_rev,
                    "supersedes_bundle_id": vm.panel_crypto_cose.supersedes_bundle_id,
                    "is_ephemeral_upload": art.bundle_id.startswith("upload-"),
                    "is_showcase": False,
                },
                vm,
            ))
        return items

    def list_index_entries(self) -> list[dict[str, Any]]:
        """List pinned showcase cases + recently compiled user bundles (salt-free metadata only)."""
        return [entry for entry, _ in self.list_overview_entries_with_vms()]

    def _load_artifact_from_bundle_dir(self, safe_id: str) -> SealedInspectorArtifact | None:
        if self._bundle_store_dir is None or not self._bundle_store_dir.is_dir():
            return None
        zip_file = _resolve_safe_store_zip_path(self._bundle_store_dir, safe_id)
        if zip_file is None:
            return None
        try:
            members = read_hardened_bundle_zip(zip_file)
            narrative_bytes = members["narrative.txt"]
            manifest_bytes = members["manifest.json"]
            signatures_bytes = members["signatures.json"]
        except (BundleError, ValueError, KeyError, OSError, zipfile.BadZipFile):
            return None
        manifest_obj = _safe_json_loads_dict(manifest_bytes)
        sigs_obj = _safe_json_loads_dict(signatures_bytes)
        case_obj: dict[str, Any] = _as_dict(manifest_obj.get("case"))
        recon_obj: dict[str, Any] = _as_dict(_as_dict(manifest_obj.get("ledger")).get("reconciliation"))
        rev_raw = case_obj.get("revision_number", 1)
        rev = int(rev_raw) if isinstance(rev_raw, int) and not isinstance(rev_raw, bool) and rev_raw >= 1 else 1
        sql_pub = self._sql_pub if isinstance(recon_obj.get("sql_proof"), Mapping) else None
        settle_pub = self._settlement_pub if isinstance(recon_obj.get("settlement_anchor"), Mapping) else None
        intake_pub = self._intake_pub if isinstance(recon_obj.get("intake_mapping"), Mapping) else None
        trace_pub = self._agent_trace_pub if isinstance(case_obj.get("agent_trace"), Mapping) else None
        has_scitt = any(
            members.get(k) is not None
            for k in ("scitt_receipt.json", "scitt_receipt.cose", "scitt_statement.cose")
        )
        return SealedInspectorArtifact(
            bundle_id=str(sigs_obj.get("bundle_id") or zip_file.stem),
            case_id=str(case_obj.get("case_id") or zip_file.stem),
            revision_number=rev,
            narrative_bytes=narrative_bytes,
            manifest_bytes=manifest_bytes,
            signatures_bytes=signatures_bytes,
            audit_receipt_bytes=members.get("audit_receipt.json"),
            fincen_xml_bytes=members.get("fincen_sar.xml"),
            approval_bytes=members.get("approval.json"),
            scitt_receipt_bytes=members.get("scitt_receipt.json"),
            scitt_cose_bytes=members.get("scitt_receipt.cose"),
            scitt_statement_bytes=members.get("scitt_statement.cose"),
            scitt_quorum_bytes=members.get("scitt_quorum.json"),
            policy_pack_bytes=members.get("policy_pack.json"),
            compiler_public_key_pem=self._compiler_pub,
            reviewer_public_key_pem=self._reviewer_pub if members.get("approval.json") is not None else None,
            log_public_key_pem=self._log_pub if has_scitt else None,
            sql_public_key_pem=sql_pub,
            settlement_public_key_pem=settle_pub,
            intake_public_key_pem=intake_pub,
            agent_trace_public_key_pem=trace_pub,
        )

    def _disk_zip_sig(self, safe_id: str) -> tuple[int, int] | None:
        if self._bundle_store_dir is None or not self._bundle_store_dir.is_dir():
            return None
        zip_file = _resolve_safe_store_zip_path(self._bundle_store_dir, safe_id)
        if zip_file is None:
            return None
        try:
            st = zip_file.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def get_artifact(self, raw_target_id: str) -> SealedInspectorArtifact | None:
        """Look up a salt-free `SealedInspectorArtifact` by `bundle_id`, `case_id`, or persisted disk `.zip`."""
        safe_id = validate_inspector_id(raw_target_id)
        with self._lock:
            cached_art: SealedInspectorArtifact | None = None
            cached_bid: str | None = None
            if safe_id in self._artifacts:
                cached_bid = safe_id
                cached_art = self._artifacts[safe_id]
            elif safe_id in self._case_latest:
                latest_bid = self._case_latest[safe_id][2]
                cached_bid = latest_bid
                cached_art = self._artifacts.get(latest_bid)
            cached_sig = self._artifact_disk_sig.get(cached_bid) if cached_bid is not None else None
        if cached_art is not None and cached_bid is not None:
            live_sig = self._disk_zip_sig(cached_bid)
            if live_sig is None or cached_sig == live_sig:
                with self._lock:
                    if cached_bid in self._artifacts:
                        self._artifacts.move_to_end(cached_bid)
                return cached_art
            refreshed = self._load_artifact_from_bundle_dir(cached_bid)
            if refreshed is not None:
                with self._lock:
                    self._artifacts[refreshed.bundle_id] = refreshed
                    self._artifact_disk_sig[refreshed.bundle_id] = live_sig
                    self._artifacts.move_to_end(refreshed.bundle_id)
                    self._state_generation += 1
                return refreshed
        disk_art = self._load_artifact_from_bundle_dir(safe_id)
        if disk_art is not None:
            live_sig = self._disk_zip_sig(disk_art.bundle_id)
            with self._lock:
                self._seq += 1
                self._state_generation += 1
                self._artifacts[disk_art.bundle_id] = disk_art
                if live_sig is not None:
                    self._artifact_disk_sig[disk_art.bundle_id] = live_sig
                self._artifacts.move_to_end(disk_art.bundle_id)
                while len(self._artifacts) > self._max_entries:
                    ev_bid, _ = self._artifacts.popitem(last=False)
                    self._artifact_disk_sig.pop(ev_bid, None)
            return disk_art
        return None

    def resolve_view_model(self, raw_target_id: str) -> InspectorViewModel | None:
        """Resolve a showcase slug, `bundle_id`, `case_id`, or `ARGUS_BUNDLE_STORE_DIR` `.zip` into a verified VM."""
        safe_id = validate_inspector_id(raw_target_id)
        showcase = self._ensure_showcase_loaded()
        if safe_id in showcase:
            return self._get_or_build_view_model(showcase[safe_id])
        artifact = self.get_artifact(safe_id)
        if artifact is not None:
            with self._lock:
                succ_bid, succ_rev = self._lookup_supersession_locked(artifact)
            eff_art = (
                replace(artifact, superseded_by_bundle_id=succ_bid, superseded_by_revision=succ_rev)
                if succ_bid is not None
                else artifact
            )
            return self._get_or_build_view_model(eff_art)

        if self._bundle_store_dir is not None and self._bundle_store_dir.is_dir():
            zip_file = _resolve_safe_store_zip_path(self._bundle_store_dir, safe_id)
            if zip_file is not None:
                with self._lock:
                    self._sync_superseded_from_disk_locked()
                    disk_succ = self._superseded_by.get(safe_id)
                sql_pub: bytes | None = None
                settle_pub: bytes | None = None
                intake_pub: bytes | None = None
                trace_pub: bytes | None = None
                if (
                    self._sql_pub is not None
                    or self._settlement_pub is not None
                    or self._intake_pub is not None
                    or self._agent_trace_pub is not None
                ):
                    try:
                        probe_members = read_hardened_bundle_zip(zip_file)
                        probe_manifest = _safe_json_loads_dict(probe_members.get("manifest.json"))
                        probe_recon = _as_dict(_as_dict(probe_manifest.get("ledger")).get("reconciliation"))
                        probe_case = _as_dict(probe_manifest.get("case"))
                        if self._sql_pub is not None and isinstance(probe_recon.get("sql_proof"), Mapping):
                            sql_pub = self._sql_pub
                        if self._settlement_pub is not None and isinstance(
                            probe_recon.get("settlement_anchor"), Mapping
                        ):
                            settle_pub = self._settlement_pub
                        if self._intake_pub is not None and isinstance(
                            probe_recon.get("intake_mapping"), Mapping
                        ):
                            intake_pub = self._intake_pub
                        if self._agent_trace_pub is not None and isinstance(
                            probe_case.get("agent_trace"), Mapping
                        ):
                            trace_pub = self._agent_trace_pub
                    except BundleError:
                        sql_pub = None
                        settle_pub = None
                        intake_pub = None
                        trace_pub = None
                return build_inspector_view_model_from_zip(
                    zip_file,
                    compiler_public_key_pem=self._compiler_pub,
                    log_public_key_pem=self._log_pub,
                    sql_public_key_pem=sql_pub,
                    settlement_public_key_pem=settle_pub,
                    intake_public_key_pem=intake_pub,
                    agent_trace_public_key_pem=trace_pub,
                    superseded_by_bundle_id=disk_succ[0] if disk_succ is not None else None,
                    superseded_by_revision=disk_succ[1] if disk_succ is not None else None,
                )
        return None


def build_showcase_artifacts() -> dict[str, SealedInspectorArtifact]:
    """Compile and verify all 3 live contrastive showcase artifacts (zero salts, zero canned strings)."""
    seeds = build_raw_showcase_seeds()
    clean_bundle = seeds.clean_bundle
    hole_bundle = seeds.hole_bundle

    demo_artifact = SealedInspectorArtifact.from_compiled_bundle(
        clean_bundle,
        compiler_public_key_pem=seeds.compiler_public_key_pem,
        approval_bytes=seeds.clean_approval_bytes,
        reviewer_public_key_pem=seeds.reviewer_public_key_pem,
        log_public_key_pem=seeds.log_public_key_pem,
        sql_public_key_pem=seeds.sql_public_key_pem,
        settlement_public_key_pem=seeds.settlement_public_key_pem,
        require_approval=True,
        require_scitt=True,
        showcase_slug="demo",
        showcase_label="Verified MLRO-Approved Structuring SAR ($29,500.00)",
    )

    hole_artifact = SealedInspectorArtifact.from_compiled_bundle(
        hole_bundle,
        compiler_public_key_pem=seeds.compiler_public_key_pem,
        approval_bytes=None,
        reviewer_public_key_pem=None,
        log_public_key_pem=seeds.log_public_key_pem,
        sql_public_key_pem=seeds.sql_public_key_pem,
        settlement_public_key_pem=seeds.settlement_public_key_pem,
        require_approval=False,
        require_scitt=True,
        showcase_slug="demo-hole-open",
        showcase_label="Open MLRO TypedHole (Section 314(a) — FinCEN XML Withheld)",
    )

    tampered_artifact = SealedInspectorArtifact(
        bundle_id=clean_bundle.bundle_id,
        case_id="CASE-SHOW-TAMPER-03",
        revision_number=1,
        narrative_bytes=seeds.tampered_narrative_bytes,
        manifest_bytes=seeds.tampered_manifest_bytes,
        signatures_bytes=clean_bundle.signatures_bytes,
        audit_receipt_bytes=clean_bundle.audit_receipt_bytes,
        fincen_xml_bytes=clean_bundle.fincen_xml_bytes,
        approval_bytes=seeds.clean_approval_bytes,
        scitt_receipt_bytes=demo_artifact.scitt_receipt_bytes,
        scitt_cose_bytes=clean_bundle.scitt_cose_bytes,
        scitt_statement_bytes=clean_bundle.scitt_statement_bytes,
        policy_pack_bytes=clean_bundle.policy_pack_bytes,
        compiler_public_key_pem=seeds.compiler_public_key_pem,
        reviewer_public_key_pem=seeds.reviewer_public_key_pem,
        log_public_key_pem=seeds.log_public_key_pem,
        sql_public_key_pem=seeds.sql_public_key_pem,
        settlement_public_key_pem=seeds.settlement_public_key_pem,
        require_approval=True,
        require_scitt=True,
        showcase_slug="demo-tampered",
        showcase_label="Caught Tampered Bundle (Signature, Ledger Digest, Settlement & SQL Break)",
    )

    # Confirm via an in-memory hardened .zip round-trip that demo_artifact verifies identically (zero temp-disk I/O)
    zip_buf = io.BytesIO()
    demo_zip_members: dict[str, bytes] = {
        "narrative.txt": clean_bundle.narrative_bytes,
        "manifest.json": clean_bundle.manifest_bytes,
        "signatures.json": clean_bundle.signatures_bytes,
        "audit_receipt.json": clean_bundle.audit_receipt_bytes,
        "salts.json": clean_bundle.salts_bytes,
    }
    if clean_bundle.fincen_xml_bytes is not None:
        demo_zip_members["fincen_sar.xml"] = clean_bundle.fincen_xml_bytes
    if seeds.clean_approval_bytes is not None:
        demo_zip_members["approval.json"] = seeds.clean_approval_bytes
    if demo_artifact.scitt_receipt_bytes is not None:
        demo_zip_members["scitt_receipt.json"] = demo_artifact.scitt_receipt_bytes
    if clean_bundle.scitt_cose_bytes is not None:
        demo_zip_members["scitt_receipt.cose"] = clean_bundle.scitt_cose_bytes
    if clean_bundle.scitt_statement_bytes is not None:
        demo_zip_members["scitt_statement.cose"] = clean_bundle.scitt_statement_bytes
    if clean_bundle.policy_pack_bytes is not None:
        demo_zip_members["policy_pack.json"] = clean_bundle.policy_pack_bytes
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname in sorted(demo_zip_members):
            _write_deterministic_zip_member(zf, arcname, demo_zip_members[arcname])
    zip_members = read_hardened_bundle_zip(zip_buf)
    vm_zip = build_inspector_view_model(
        demo_artifact,
        salts_bytes_for_audit_only=zip_members.get("salts.json"),
    )
    if vm_zip.verdict != "VERIFIED_MLRO_APPROVED":
        raise RuntimeError(f"Showcase demo.zip failed self-audit: {vm_zip.verdict} {vm_zip.audit_report.errors}")

    return {
        "demo": demo_artifact,
        "demo-hole-open": hole_artifact,
        "demo-tampered": tampered_artifact,
    }
