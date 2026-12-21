"""Stratum-S3 Proof-Carrying Incident Command, Harm Containment & Statutory Mending Engine (`ADR-028`).

Zero extra PyPI dependencies (stdlib + Stratum S0..S3 only). Turns incident response from
unverified ad-hoc prose into a fail-closed, cryptographically auditable lifecycle:
  1. Universal Blame-Free Declaration ("Condition Help / Mayday"): any authenticated role
     declares an incident in `< 2s` by observed harm without knowing root cause, immediately
     latching forensic evidence preservation and optional Vital Emergency Halt.
  2. Settled Command & Aloud Challenge-Readback Handover (`NIMS/ICS` & aviation `CRM`):
     tracks `incident_commander`, `operations_lead`, `communications_lead`, and `mlro_authority`
     with mandatory `confirm_incident_id` + `confirm_active_harm_status` readback.
  3. Anti-Fixation Competing-Hypothesis Board & One-Change-At-A-Time Lock: permits immediate
     harm-stopping containment before diagnosis (`ATLS <C>`), while gating `REPAIR_MUTATION`
     steps on `>= 2` competing hypotheses (or falsified alternative), explicit
     "could this leave people worse off?" checks, and strictly 1 in-flight repair at a time.
  4. Blast-Radius Person Accountability Report (`PAR`) & Statutory Mending: enumerates every
     sealed bundle/customer touched in `[harm_started_at_utc, harm_stopped_at_utc]`, locks
     tainted bundles into `IncidentQuarantineRegistry`, compiles XSD-valid FinCEN Item 1b
     Corrected/Amended SAR XML (`is_corrects_amends=True`), and emits `31 U.S.C. § 5318(g)(2)`
     tipping-off-verified `AFFECTED_CUSTOMER_NOTICE` + `SUPERVISORY_MLRO_EXAMINER_NOTICE`.
  5. Bounded Auto-Containment Harm Sentinel & 5-Gate Cold-Ember Closeout Prover: refuses to
     close an incident until service health, quarantine convergence, backlog accounting,
     restart + same-trigger persistence, and `PAR == 100%` person-level mending all pass.
"""
from __future__ import annotations

import hashlib
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from .bundle import read_hardened_bundle_zip
from .canonical import (
    atomic_write_secret_bytes,
    canonical_digest,
    canonical_json,
    cross_process_file_lock,
    loads_strict_json,
    parse_utc_timestamp,
    sha256_hex,
    uuid7,
)
from .confidentiality import (
    assert_zero_privileged_material,
    assert_zero_privileged_text,
    find_restricted_audience_token_violations,
)
from .crypto import AnySigner, serialize_signature_envelope
from .emergency_halt import (
    EmergencyHaltController,
    IncidentQuarantineRegistry,
    QuarantineEntry,
    validate_substantive_operator_rationale,
)
from .fincen_xml import (
    FilingInstitutionConfig,
    compile_fincen_sar_xml,
    validate_fincen_sar_xml,
)
from .ledger import CanonicalLedger, SourceFileMeta
from .proposer import ProposedInvestigation
from .selective_disclosure import TippingOffViolationError

INCIDENT_SCHEMA_VERSION: str = "argus-incident-record-v1"
INCIDENT_RECORD_DOMAIN: bytes = b"argus.incident.record.v1"
INCIDENT_RECORD_SIG_DOMAIN: bytes = b"argus.incident.record.sig.v1"
INCIDENT_PAR_DOMAIN: bytes = b"argus.incident.par.v1"
INCIDENT_REMEDIATION_DOMAIN: bytes = b"argus.incident.remediation.v1"
INCIDENT_NOTICE_DOMAIN: bytes = b"argus.incident.notice.v1"
INCIDENT_CLOSEOUT_DOMAIN: bytes = b"argus.incident.closeout.v1"
INCIDENT_CLOSEOUT_SIG_DOMAIN: bytes = b"argus.incident.closeout.sig.v1"

IncidentSeverity = Literal["SEV-1", "SEV-2", "SEV-3"]
IncidentStatus = Literal[
    "DECLARED_OPEN",
    "CONTAINED_INVESTIGATING",
    "REMEDIATING_PAR",
    "CLOSED_COLD_EMBER",
]
CommandRole = Literal[
    "incident_commander",
    "operations_lead",
    "communications_lead",
    "mlro_authority",
]
HypothesisStatus = Literal["OPEN", "FALSIFIED", "CONFIRMED"]
ResponseActionKind = Literal[
    "CONTAINMENT_HALT",
    "CONTAINMENT_QUARANTINE",
    "CONTAINMENT_TRAFFIC_ROLLBACK",
    "CONTAINMENT_SAFE_MODE",
    "DIAGNOSTIC_READ",
    "REPAIR_MUTATION",
]
RemediationDisposition = Literal[
    "SUPERSEDED_UNFILED",
    "CORRECTED_FINCEN_ITEM_1B",
    "REVERIFIED_SOUND_NO_HARM",
    "RESTRICTION_LIFTED_AND_NOTIFIED",
]
NoticeAudience = Literal[
    "AFFECTED_CUSTOMER_NOTICE",
    "SUPERVISORY_MLRO_EXAMINER_NOTICE",
]

_VALID_SEVERITIES: frozenset[str] = frozenset({"SEV-1", "SEV-2", "SEV-3"})
_VALID_COMMAND_ROLES: frozenset[str] = frozenset({
    "incident_commander",
    "operations_lead",
    "communications_lead",
    "mlro_authority",
})
_VALID_ACTION_KINDS: frozenset[str] = frozenset({
    "CONTAINMENT_HALT",
    "CONTAINMENT_QUARANTINE",
    "CONTAINMENT_TRAFFIC_ROLLBACK",
    "CONTAINMENT_SAFE_MODE",
    "DIAGNOSTIC_READ",
    "REPAIR_MUTATION",
})
_VALID_REMEDIATION_DISPOSITIONS: frozenset[str] = frozenset({
    "SUPERSEDED_UNFILED",
    "CORRECTED_FINCEN_ITEM_1B",
    "REVERIFIED_SOUND_NO_HARM",
    "RESTRICTION_LIFTED_AND_NOTIFIED",
})
_SAFE_INCIDENT_ID_RE = re.compile(r"^inc-[A-Za-z0-9._-]{4,96}$")

# Additional BSA tipping-off markers strictly banned in customer-facing incident notices
_CUSTOMER_NOTICE_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SAR_MENTION", re.compile(r"\bsars?\b", re.IGNORECASE)),
    ("SUSPICIOUS_ACTIVITY_MENTION", re.compile(r"suspicious\s+activity", re.IGNORECASE)),
    ("FINCEN_MENTION", re.compile(r"\bfincen\b", re.IGNORECASE)),
    ("GOAML_MENTION", re.compile(r"\bgoaml\b|\bfiu\b", re.IGNORECASE)),
    ("SECTION_314B_MENTION", re.compile(r"\b314\s*\(?b\)?\b|\b5318\s*\(?g\)?", re.IGNORECASE)),
    ("STRUCTURING_ACCUSATION", re.compile(r"\bstructuring\b|\bsmurfing\b|\bmoney\s+laundering\b", re.IGNORECASE)),
    ("PARTY33_MENTION", re.compile(r"\bparty\s*33\b|\bbsa\s+id\b|\bitem\s*1b\b", re.IGNORECASE)),
    ("BSA_AML_MENTION", re.compile(r"\bbsa\b|\baml\b|\banti[- ]money[- ]laundering\b|\bstr\b", re.IGNORECASE)),
)


class IncidentError(ValueError):
    """Base fail-closed error for incident command and statutory remediation violations."""


class IncidentHandoverError(IncidentError):
    """Raised when command handover fails challenge-readback verification."""


class IncidentSingleChangeViolationError(IncidentError):
    """Raised when a repair violates one-change-at-a-time or competing-hypothesis discipline."""


class IncidentCloseoutIncompleteError(IncidentError):
    """Raised fail-closed when an incident tries to close before all 5 Cold-Ember gates pass."""


def _now_utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _validate_incident_id(incident_id: str) -> str:
    clean = str(incident_id).strip()
    if not _SAFE_INCIDENT_ID_RE.fullmatch(clean):
        raise IncidentError(f"Invalid incident_id format: {incident_id!r}")
    return clean


def _validate_customer_notice_zero_tipping_off(text: str, *, context: str) -> None:
    """Enforce 31 U.S.C. § 5318(g)(2) tipping-off prohibition on affected-customer incident notices (M369 target)."""
    assert_zero_privileged_text(text, label=context)
    restricted = find_restricted_audience_token_violations(text.encode("utf-8"), label=context)
    if restricted:
        raise TippingOffViolationError(
            f"31 U.S.C. 5318(g)(2) customer notice blocked ({context}): forbidden SAR token(s) {restricted}"
        )
    for label, pat in _CUSTOMER_NOTICE_FORBIDDEN_PATTERNS:
        if pat.search(text):
            raise TippingOffViolationError(
                f"31 U.S.C. 5318(g)(2) customer notice blocked ({context}): matched forbidden pattern {label}"
            )


@dataclass(frozen=True)
class BlastRadiusRecord:
    """One sealed bundle / customer record within an incident's harm window."""

    bundle_id: str
    case_id: str
    subject_id: str
    cited_entity_ids: tuple[str, ...]
    disposition: str
    compiled_at_utc: str
    compiler_key_id: str
    policy_digest: str
    unresolved_typed_hole_count: int
    already_filed_bsa_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "cited_entity_ids": list(self.cited_entity_ids),
            "disposition": self.disposition,
            "compiled_at_utc": self.compiled_at_utc,
            "compiler_key_id": self.compiler_key_id,
            "policy_digest": self.policy_digest,
            "unresolved_typed_hole_count": self.unresolved_typed_hole_count,
            "already_filed_bsa_id": self.already_filed_bsa_id,
        }


@dataclass(frozen=True)
class BlastRadiusPAR:
    """Deterministic Person Accountability Report (`PAR`) enumerating every touched case/person."""

    incident_id: str
    computed_at_utc: str
    harm_started_at_utc: str | None
    harm_stopped_at_utc: str | None
    filter_compiler_key_ids: tuple[str, ...]
    filter_policy_digests: tuple[str, ...]
    affected_records: tuple[BlastRadiusRecord, ...]
    unique_subject_ids: tuple[str, ...]
    par_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "argus-incident-par-v1",
            "incident_id": self.incident_id,
            "computed_at_utc": self.computed_at_utc,
            "harm_started_at_utc": self.harm_started_at_utc,
            "harm_stopped_at_utc": self.harm_stopped_at_utc,
            "filter_compiler_key_ids": list(self.filter_compiler_key_ids),
            "filter_policy_digests": list(self.filter_policy_digests),
            "affected_count": len(self.affected_records),
            "unique_subject_count": len(self.unique_subject_ids),
            "unique_subject_ids": list(self.unique_subject_ids),
            "affected_records": [r.to_dict() for r in self.affected_records],
            "par_digest": self.par_digest,
        }


def compute_incident_blast_radius_par(
    *,
    incident_id: str,
    bundles_dir: Path | str,
    harm_started_at_utc: str | None = None,
    harm_stopped_at_utc: str | None = None,
    compiler_key_ids: Sequence[str] = (),
    policy_digests: Sequence[str] = (),
    explicit_bundle_ids: Sequence[str] = (),
    filed_bsa_ids_by_bundle: Mapping[str, str] | None = None,
) -> BlastRadiusPAR:
    """Scan sealed `.zip` bundles in `bundles_dir` and emit a deterministic `BlastRadiusPAR`."""
    inc = _validate_incident_id(incident_id)
    bdir = Path(bundles_dir)
    start_dt = parse_utc_timestamp(harm_started_at_utc) if harm_started_at_utc else None
    stop_dt = parse_utc_timestamp(harm_stopped_at_utc) if harm_stopped_at_utc else None
    key_filter = {str(k).strip() for k in compiler_key_ids if str(k).strip()}
    pol_filter = {str(p).strip() for p in policy_digests if str(p).strip()}
    bid_filter = {str(b).strip() for b in explicit_bundle_ids if str(b).strip()}
    filed_map = dict(filed_bsa_ids_by_bundle or {})

    records: list[BlastRadiusRecord] = []
    if bdir.is_dir():
        zip_candidates: list[Path] = []
        seen_paths: set[Path] = set()
        search_dirs = [bdir]
        nested_bundles = bdir / "bundles"
        if nested_bundles.is_dir():
            search_dirs.append(nested_bundles)
        for sd in search_dirs:
            for zp in sorted(sd.glob("*.zip"), key=lambda p: p.name):
                resolved = zp.resolve()
                if resolved not in seen_paths:
                    seen_paths.add(resolved)
                    zip_candidates.append(zp)
        for zp in sorted(zip_candidates, key=lambda p: (p.name, str(p))):
            try:
                members = read_hardened_bundle_zip(zp.read_bytes())
                manifest = loads_strict_json(members["manifest.json"])
                sigs = loads_strict_json(members["signatures.json"])
                if not isinstance(manifest, Mapping) or not isinstance(sigs, Mapping):
                    continue
            except Exception:
                continue
            bid = str(sigs.get("bundle_id") or zp.stem)
            raw_case = manifest.get("case")
            case_obj: Mapping[str, Any] = raw_case if isinstance(raw_case, Mapping) else {}
            raw_comp_sig = sigs.get("compiler_signature")
            comp_sig: Mapping[str, Any] = raw_comp_sig if isinstance(raw_comp_sig, Mapping) else {}
            comp_kid = str(comp_sig.get("key_id") or "")
            compiled_at = str(manifest.get("compiled_at_utc") or "")
            raw_pol_hdr = manifest.get("policy")
            pol_hdr: Mapping[str, Any] = raw_pol_hdr if isinstance(raw_pol_hdr, Mapping) else {}
            pol_dig = str(pol_hdr.get("policy_digest") or "")

            matched = True
            if bid_filter and bid not in bid_filter:
                matched = False
            if matched and key_filter and comp_kid not in key_filter:
                matched = False
            if matched and pol_filter and pol_dig not in pol_filter:
                matched = False
            if matched and (start_dt is not None or stop_dt is not None):
                if not compiled_at:
                    matched = False
                else:
                    cdt = parse_utc_timestamp(compiled_at)
                    if start_dt is not None and cdt < start_dt:
                        matched = False
                    if stop_dt is not None and cdt > stop_dt:
                        matched = False
            if not matched:
                continue
            cited_ents = tuple(str(e) for e in (manifest.get("cited_entity_ids") or []))
            records.append(
                BlastRadiusRecord(
                    bundle_id=bid,
                    case_id=str(case_obj.get("case_id") or ""),
                    subject_id=str(case_obj.get("subject_id") or ""),
                    cited_entity_ids=cited_ents,
                    disposition=str(case_obj.get("disposition") or ""),
                    compiled_at_utc=compiled_at,
                    compiler_key_id=comp_kid,
                    policy_digest=pol_dig,
                    unresolved_typed_hole_count=int(case_obj.get("unresolved_typed_hole_count") or 0),
                    already_filed_bsa_id=filed_map.get(bid),
                )
            )

    unique_subjects = tuple(sorted({r.subject_id for r in records if r.subject_id}))
    now_utc = _now_utc_iso()
    body: dict[str, Any] = {
        "schema_version": "argus-incident-par-v1",
        "incident_id": inc,
        "harm_started_at_utc": harm_started_at_utc,
        "harm_stopped_at_utc": harm_stopped_at_utc,
        "filter_compiler_key_ids": sorted(key_filter),
        "filter_policy_digests": sorted(pol_filter),
        "affected_records": [r.to_dict() for r in records],
    }
    return BlastRadiusPAR(
        incident_id=inc,
        computed_at_utc=now_utc,
        harm_started_at_utc=harm_started_at_utc,
        harm_stopped_at_utc=harm_stopped_at_utc,
        filter_compiler_key_ids=tuple(sorted(key_filter)),
        filter_policy_digests=tuple(sorted(pol_filter)),
        affected_records=tuple(records),
        unique_subject_ids=unique_subjects,
        par_digest=canonical_digest(body, domain=INCIDENT_PAR_DOMAIN),
    )


def compile_fincen_item_1b_amendment(
    *,
    source_bundle_zip: Path | bytes,
    prior_document_number: str,
    filing_config: FilingInstitutionConfig,
    correction_explanation: str,
    corrected_subject_id: str | None = None,
    out_xml_path: Path | None = None,
) -> dict[str, Any]:
    """Compile and XSD-validate a FinCEN Item 1b Corrected/Amended SAR XML 2.0 to clear wrongful filings.

    Reconstructs the verified ledger & proposal from the source bundle, sets `is_corrects_amends=True`
    and `prior_document_number` (14-digit BSA ID), prepends the mandatory FinCEN correction header to
    the narrative, and proves `EFILING_SUBMISSION_READY` validity.
    """
    clean_prior = str(prior_document_number).strip()
    if not re.fullmatch(r"[0-9]{14}", clean_prior):
        raise IncidentError(
            f"prior_document_number must be the 14-digit original FinCEN BSA ID (got {prior_document_number!r})"
        )
    clean_expl = validate_substantive_operator_rationale(
        correction_explanation,
        field_label="correction_explanation",
        min_chars=24,
        min_distinct_words=5,
    )
    raw_bytes = source_bundle_zip.read_bytes() if isinstance(source_bundle_zip, Path) else bytes(source_bundle_zip)
    members = read_hardened_bundle_zip(raw_bytes)
    manifest = loads_strict_json(members["manifest.json"])
    sigs = loads_strict_json(members["signatures.json"])
    if not isinstance(manifest, Mapping) or not isinstance(sigs, Mapping):
        raise IncidentError("Source bundle manifest.json or signatures.json is invalid")

    raw_case_m = manifest.get("case")
    case_meta: Mapping[str, Any] = raw_case_m if isinstance(raw_case_m, Mapping) else {}
    raw_led_m = manifest.get("ledger")
    ledger_hdr: Mapping[str, Any] = raw_led_m if isinstance(raw_led_m, Mapping) else {}
    raw_snap = ledger_hdr.get("snapshot")
    snap: Mapping[str, Any] | None = raw_snap if isinstance(raw_snap, Mapping) else None
    if snap is not None and "transactions" in snap:
        ledger = CanonicalLedger.build(
            namespace=str(ledger_hdr.get("namespace", "amended")),
            entities=list(snap.get("entities") or []),
            accounts=list(snap.get("accounts") or []),
            relationships=list(snap.get("relationships") or []),
            transactions=list(snap.get("transactions") or []),
            source_files=[SourceFileMeta(**sf) for sf in (snap.get("source_files") or [])],
            validate_references=False,
        )
    else:
        cited = manifest.get("cited_records") or []
        ledger = CanonicalLedger.build(
            namespace=str(ledger_hdr.get("namespace", "amended")),
            entities=[r["payload"] for r in cited if r["kind"] == "entities"],
            accounts=[r["payload"] for r in cited if r["kind"] == "accounts"],
            relationships=[r["payload"] for r in cited if r["kind"] == "relationships"],
            transactions=[r["payload"] for r in cited if r["kind"] == "transactions"],
            validate_references=False,
        )

    eff_subject_id = str(corrected_subject_id or case_meta.get("subject_id") or "")
    # Clear open TypedHoles in the amended filing payload because MLRO remediation authorizes the amendment
    proposal = ProposedInvestigation.model_validate({
        "case_id": str(case_meta.get("case_id") or ""),
        "subject_id": eff_subject_id,
        "disposition": "SAR_ESCALATION_DRAFT",
        "classification": "BSA_PRIVILEGED_SAR_DRAFT",
        "typologies": list(case_meta.get("typologies") or ["OTHER_SUSPICIOUS"]),
        "proposer_model": str(case_meta.get("proposer_model") or "incident-remediation"),
        "cited_event_ids": list(manifest.get("cited_event_ids") or []),
        "cited_entity_ids": list(manifest.get("cited_entity_ids") or [eff_subject_id]),
        "cited_account_ids": list(manifest.get("cited_account_ids") or []),
        "factual_claims": list(manifest.get("factual_claims") or []),
        "sections": manifest.get("sections"),
        "typed_holes": [],
    })
    orig_narrative = members["narrative.txt"].decode("utf-8")
    amended_narrative = (
        f"CORRECTED/AMENDED REPORT (PRIOR BSA ID: {clean_prior}): {clean_expl}\n\n"
        f"ORIGINAL RECORD SUMMARY:\n{orig_narrative}"
    )
    totals_raw = manifest.get("computed_totals_by_currency") or {"USD": "0"}
    totals_by_ccy = {str(k): str(v) for k, v in dict(totals_raw).items()}
    amended_cfg = FilingInstitutionConfig(
        transmitter_name=filing_config.transmitter_name,
        transmitter_tin=filing_config.transmitter_tin,
        transmitter_contact_name=filing_config.transmitter_contact_name,
        filing_institution_name=filing_config.filing_institution_name,
        filing_institution_tin=filing_config.filing_institution_tin,
        activity_institution_name=filing_config.activity_institution_name,
        activity_institution_rssd=filing_config.activity_institution_rssd,
        filing_date_yyyymmdd=filing_config.filing_date_yyyymmdd,
        is_continuing_activity=False,
        is_corrects_amends=True,
        is_joint_report=filing_config.is_joint_report,
        prior_document_number=clean_prior,
        activity_ip_addresses=filing_config.activity_ip_addresses,
        cyber_event_indicators=filing_config.cyber_event_indicators,
    )
    compiled = compile_fincen_sar_xml(
        proposal,
        ledger,
        amended_narrative,
        totals_by_ccy,
        institution=amended_cfg,
    )
    val = validate_fincen_sar_xml(compiled.xml_bytes)
    if not val.valid:
        raise IncidentError(f"Compiled FinCEN Item 1b amended XML failed validation: {val.errors[:3]}")
    if val.filing_readiness != "EFILING_SUBMISSION_READY":
        raise IncidentError(
            f"FinCEN Item 1b amended XML is not submission-ready: {val.placeholder_warnings[:3]}"
        )
    if out_xml_path is not None:
        atomic_write_secret_bytes(out_xml_path, compiled.xml_bytes, fsync=True)
    return {
        "status": "FINCEN_ITEM_1B_AMENDMENT_COMPILED",
        "source_bundle_id": str(sigs.get("bundle_id") or ""),
        "prior_document_number": clean_prior,
        "corrected_subject_id": eff_subject_id,
        "is_corrects_amends": True,
        "filing_readiness": val.filing_readiness,
        "total_suspicious_amount": val.total_suspicious_amount,
        "xml_sha256": sha256_hex(compiled.xml_bytes),
        "xml_bytes_len": len(compiled.xml_bytes),
        "out_xml_path": str(out_xml_path) if out_xml_path is not None else None,
    }


def compile_incident_notice(
    *,
    incident_id: str,
    audience: NoticeAudience,
    issued_by: str,
    known_facts: str,
    unknown_facts: str,
    remediation_taken: str,
    next_update_at_utc: str,
    contact_channel: str,
    par_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile a deterministic, early, plain-language incident notice (`AHRQ CANDOR` + `31 U.S.C. § 5318(g)(2)`).

    `AFFECTED_CUSTOMER_NOTICE` is scanned fail-closed to guarantee ZERO SAR / FinCEN / tipping-off
    disclosure; `SUPERVISORY_MLRO_EXAMINER_NOTICE` carries full statutory detail while still enforcing
    zero privileged salts or private key material.
    """
    inc = _validate_incident_id(incident_id)
    actor = str(issued_by).strip()
    if not actor:
        raise IncidentError("issued_by must be non-empty")
    clean_known = validate_substantive_operator_rationale(known_facts, field_label="known_facts", min_chars=16)
    clean_unknown = validate_substantive_operator_rationale(unknown_facts, field_label="unknown_facts", min_chars=16)
    clean_rem = validate_substantive_operator_rationale(
        remediation_taken, field_label="remediation_taken", min_chars=16
    )
    # Validate next_update_at_utc is a valid ISO-8601 UTC timestamp
    parse_utc_timestamp(next_update_at_utc)
    clean_contact = str(contact_channel).strip()
    if len(clean_contact) < 4:
        raise IncidentError("contact_channel must be a real contact path (>= 4 chars)")

    rendered = (
        f"INCIDENT UPDATE ({inc})\n"
        f"What we know now: {clean_known}\n"
        f"What is still being verified: {clean_unknown}\n"
        f"Steps taken to make you whole: {clean_rem}\n"
        f"Next confirmed update by (UTC): {next_update_at_utc}\n"
        f"Direct contact: {clean_contact}\n"
    )
    if audience == "AFFECTED_CUSTOMER_NOTICE":
        _validate_customer_notice_zero_tipping_off(rendered, context="AFFECTED_CUSTOMER_NOTICE")
    elif audience == "SUPERVISORY_MLRO_EXAMINER_NOTICE":
        assert_zero_privileged_text(rendered, label="SUPERVISORY_MLRO_EXAMINER_NOTICE")
    else:
        raise IncidentError(f"Unsupported notice audience: {audience!r}")

    issued_at = _now_utc_iso()
    body: dict[str, Any] = {
        "schema_version": "argus-incident-notice-v1",
        "notice_id": f"ntc-{uuid7()}",
        "incident_id": inc,
        "audience": audience,
        "issued_by": actor,
        "issued_at_utc": issued_at,
        "known_facts": clean_known,
        "unknown_facts": clean_unknown,
        "remediation_taken": clean_rem,
        "next_update_at_utc": next_update_at_utc,
        "contact_channel": clean_contact,
        "bsa_tipping_off_verified_clean": audience == "AFFECTED_CUSTOMER_NOTICE",
        "rendered_text": rendered,
    }
    if audience == "SUPERVISORY_MLRO_EXAMINER_NOTICE" and par_summary is not None:
        body["par_summary"] = dict(par_summary)
    assert_zero_privileged_material(body, context="incident_notice")
    body["notice_digest"] = canonical_digest(body, domain=INCIDENT_NOTICE_DOMAIN)
    return body


class IncidentCommanderController:
    """Crash-persistent, hash-chained Incident Command, Anti-Fixation & Cold-Ember Controller (`ADR-028`)."""

    def __init__(
        self,
        *,
        state_dir: Path | str | None = None,
        emergency_halt: EmergencyHaltController | None = None,
        quarantine_registry: IncidentQuarantineRegistry | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._state_dir: Path | None = Path(state_dir) if state_dir is not None else None
        self._incidents_dir: Path | None = (
            (self._state_dir / "_incidents") if self._state_dir is not None else None
        )
        self._emergency_halt: EmergencyHaltController = (
            emergency_halt if emergency_halt is not None else EmergencyHaltController(state_dir=self._state_dir)
        )
        self._quarantine: IncidentQuarantineRegistry = (
            quarantine_registry
            if quarantine_registry is not None
            else IncidentQuarantineRegistry(state_dir=self._state_dir)
        )
        self._mem_records: dict[str, dict[str, Any]] = {}

    @property
    def emergency_halt(self) -> EmergencyHaltController:
        return self._emergency_halt

    @property
    def quarantine_registry(self) -> IncidentQuarantineRegistry:
        return self._quarantine

    def _incident_paths(self, incident_id: str) -> tuple[Path, Path]:
        assert self._incidents_dir is not None
        inc = _validate_incident_id(incident_id)
        self._incidents_dir.mkdir(parents=True, exist_ok=True)
        return self._incidents_dir / f"{inc}.json", self._incidents_dir / f"{inc}.lock"

    def _load_locked(self, incident_id: str) -> dict[str, Any]:
        inc = _validate_incident_id(incident_id)
        if self._incidents_dir is None:
            rec = self._mem_records.get(inc)
            if rec is None:
                raise KeyError(f"Incident not found: {inc!r}")
            cloned = loads_strict_json(canonical_json(rec))
            assert isinstance(cloned, dict)
            return dict(cloned)
        rec_path, _ = self._incident_paths(inc)
        if not rec_path.is_file():
            raise KeyError(f"Incident not found: {inc!r}")
        parsed = loads_strict_json(rec_path.read_bytes())
        if not isinstance(parsed, dict) or parsed.get("incident_id") != inc:
            raise IncidentError(f"Corrupted incident record on disk: {inc!r}")
        body = {k: v for k, v in parsed.items() if k not in ("record_digest", "signature")}
        expected_digest = canonical_digest(body, domain=INCIDENT_RECORD_DOMAIN)
        if str(parsed.get("record_digest") or "") != expected_digest:
            raise IncidentError(f"Tampered incident record digest mismatch on disk: {inc!r}")
        return parsed

    def _append_timeline(
        self,
        rec: dict[str, Any],
        *,
        event_kind: str,
        actor_id: str,
        detail: str,
        data: Mapping[str, Any] | None = None,
    ) -> None:
        timeline: list[dict[str, Any]] = list(rec.get("timeline") or [])
        prev_hash = str(timeline[-1]["event_hash"]) if timeline else hashlib.sha256(b"GENESIS").hexdigest()
        ev_body: dict[str, Any] = {
            "seq": len(timeline) + 1,
            "timestamp_utc": _now_utc_iso(),
            "event_kind": event_kind,
            "actor_id": actor_id,
            "detail": detail,
            "prev_event_hash": prev_hash,
            "data": dict(data) if data is not None else {},
        }
        ev_body["event_hash"] = canonical_digest(ev_body, domain=INCIDENT_RECORD_DOMAIN)
        timeline.append(ev_body)
        rec["timeline"] = timeline

    def _save_locked(self, rec: dict[str, Any], *, signer: AnySigner | None = None) -> dict[str, Any]:
        inc = _validate_incident_id(str(rec["incident_id"]))
        body = {k: v for k, v in rec.items() if k not in ("record_digest", "signature")}
        assert_zero_privileged_material(body, context="incident_record")
        rec_digest = canonical_digest(body, domain=INCIDENT_RECORD_DOMAIN)
        out_doc: dict[str, Any] = {**body, "record_digest": rec_digest}
        if signer is not None:
            out_doc["signature"] = serialize_signature_envelope(signer, INCIDENT_RECORD_SIG_DOMAIN, rec_digest)
        if self._incidents_dir is None:
            self._mem_records[inc] = out_doc
            cloned_out = loads_strict_json(canonical_json(out_doc))
            assert isinstance(cloned_out, dict)
            return dict(cloned_out)
        rec_path, lock_path = self._incident_paths(inc)
        with cross_process_file_lock(lock_path):
            atomic_write_secret_bytes(rec_path, canonical_json(out_doc), fsync=True)
        return out_doc

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        with self._lock:
            return self._load_locked(incident_id)

    def list_incidents(self, *, active_only: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            out: list[dict[str, Any]] = []
            if self._incidents_dir is None:
                ids = sorted(self._mem_records.keys(), reverse=True)
            elif self._incidents_dir.is_dir():
                ids = sorted((p.stem for p in self._incidents_dir.glob("inc-*.json")), reverse=True)
            else:
                ids = []
            for inc_id in ids:
                rec = self._load_locked(inc_id)
                if active_only and rec.get("status") == "CLOSED_COLD_EMBER":
                    continue
                out.append(rec)
            return out

    def declare_incident(
        self,
        *,
        declared_by: str,
        declared_role: str,
        severity: IncidentSeverity,
        symptom_summary: str,
        harmed_population: str,
        first_harm_at_utc: str | None = None,
        stop_mutations: bool = True,
        scitt_tree_size_at_declare: int = 0,
        scitt_root_hash_at_declare: str = "",
        initial_commander: str | None = None,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Declare an incident in `< 2s` by observed harm (zero root-cause guess required)."""
        actor = str(declared_by).strip()
        role_lbl = str(declared_role).strip() or "operator"
        if severity not in _VALID_SEVERITIES:
            raise IncidentError(f"Unsupported incident severity: {severity!r}")
        clean_symptom = " ".join(str(symptom_summary).strip().split())
        clean_harmed = " ".join(str(harmed_population).strip().split())
        if not actor or len(clean_symptom) < 8 or len(clean_harmed) < 4:
            raise IncidentError("declared_by, symptom_summary (>= 8 chars), and harmed_population (>= 4 chars) required")
        now_utc = _now_utc_iso()
        eff_first_harm = first_harm_at_utc or now_utc
        parse_utc_timestamp(eff_first_harm)

        inc_id = f"inc-{uuid7()}"
        halt_id: str | None = None
        stopped_at: str | None = None
        if stop_mutations:
            halt_st = self._emergency_halt.trip(
                halted_by=actor,
                reason=f"[{inc_id} {severity}] {clean_symptom}",
                source=f"INCIDENT_DECLARE_{severity.replace('-', '')}",
                signer=signer,
            )
            halt_id = halt_st.halt_id
            stopped_at = halt_st.halted_at_utc
        self._quarantine.set_evidence_freeze(
            incident_id=inc_id,
            actor_id=actor,
            reason=f"Forensic evidence preservation latched on {inc_id} ({severity})",
            active=True,
            signer=signer,
        )

        ic_holder = (initial_commander or actor).strip()
        rec: dict[str, Any] = {
            "schema_version": INCIDENT_SCHEMA_VERSION,
            "incident_id": inc_id,
            "severity": severity,
            "status": "CONTAINED_INVESTIGATING" if stop_mutations else "DECLARED_OPEN",
            "symptom_summary": clean_symptom,
            "harmed_population": clean_harmed,
            "declared_by": actor,
            "declared_role": role_lbl,
            "first_harm_at_utc": eff_first_harm,
            "detected_at_utc": now_utc,
            "harm_stopped_at_utc": stopped_at,
            "mended_at_utc": None,
            "closed_at_utc": None,
            "linked_halt_id": halt_id,
            "scitt_tree_size_at_declare": int(scitt_tree_size_at_declare),
            "scitt_root_hash_at_declare": str(scitt_root_hash_at_declare or ""),
            "command_roles": {
                "incident_commander": ic_holder,
                "operations_lead": ic_holder,
                "communications_lead": ic_holder,
                "mlro_authority": "unassigned_pending_handover" if role_lbl != "mlro" else actor,
            },
            "hypotheses": [],
            "actions": [],
            "blast_radius_par": None,
            "remediations": {},
            "communications": [],
            "restart_and_retrigger_proof": None,
            "closeout_certificate": None,
            "timeline": [],
        }
        self._append_timeline(
            rec,
            event_kind="INCIDENT_DECLARED",
            actor_id=actor,
            detail=f"Declared {severity} ({role_lbl}); stop_mutations={stop_mutations}; halt_id={halt_id}",
            data={"severity": severity, "halt_id": halt_id, "evidence_frozen": True},
        )
        with self._lock:
            return self._save_locked(rec, signer=signer)

    def handover_command_role(
        self,
        *,
        incident_id: str,
        role: CommandRole,
        outgoing_holder: str,
        incoming_holder: str,
        confirm_incident_id: str,
        confirm_active_harm_status: str,
        briefing_summary: str,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Transfer Incident Command / Ops / Comms / MLRO authority aloud with mandatory challenge-readback."""
        if role not in _VALID_COMMAND_ROLES:
            raise IncidentHandoverError(f"Unsupported command role: {role!r}")
        inc_in = str(incoming_holder).strip()
        out_in = str(outgoing_holder).strip()
        if not inc_in or not out_in:
            raise IncidentHandoverError("outgoing_holder and incoming_holder must be non-empty")
        clean_brief = validate_substantive_operator_rationale(
            briefing_summary,
            field_label="briefing_summary",
            min_chars=16,
            min_distinct_words=3,
        )
        with self._lock:
            rec = self._load_locked(incident_id)
            if rec["status"] == "CLOSED_COLD_EMBER":
                raise IncidentHandoverError(f"Cannot transfer command on closed incident {incident_id!r}")
            if str(confirm_incident_id).strip() != rec["incident_id"]:
                raise IncidentHandoverError(
                    f"HANDOVER_READBACK_MISMATCH: confirm_incident_id={confirm_incident_id!r} != {rec['incident_id']!r}"
                )
            if str(confirm_active_harm_status).strip() != rec["status"]:
                raise IncidentHandoverError(
                    f"HANDOVER_STATUS_MISMATCH: confirm_active_harm_status={confirm_active_harm_status!r} != {rec['status']!r}"
                )
            prev_holder = str(rec["command_roles"].get(role) or "")
            rec["command_roles"][role] = inc_in
            self._append_timeline(
                rec,
                event_kind="COMMAND_ROLE_HANDOVER",
                actor_id=inc_in,
                detail=f"Transferred {role}: {prev_holder} -> {inc_in} (briefed by {out_in})",
                data={"role": role, "from": prev_holder, "to": inc_in, "briefing_summary": clean_brief},
            )
            return self._save_locked(rec, signer=signer)

    def register_hypothesis(
        self,
        *,
        incident_id: str,
        proposed_by: str,
        statement: str,
        falsifying_test: str,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Log a candidate explanation and the explicit check that would falsify it (anti-fixation)."""
        actor = str(proposed_by).strip()
        if not actor:
            raise IncidentError("proposed_by must be non-empty")
        clean_stmt = validate_substantive_operator_rationale(statement, field_label="statement", min_chars=16)
        clean_test = validate_substantive_operator_rationale(
            falsifying_test, field_label="falsifying_test", min_chars=16
        )
        with self._lock:
            rec = self._load_locked(incident_id)
            hyps: list[dict[str, Any]] = list(rec.get("hypotheses") or [])
            hyp_id = f"H{len(hyps) + 1}"
            entry = {
                "hypothesis_id": hyp_id,
                "statement": clean_stmt,
                "falsifying_test": clean_test,
                "status": "OPEN",
                "proposed_by": actor,
                "proposed_at_utc": _now_utc_iso(),
                "evidence_summary": None,
                "evidence_digest": None,
                "updated_at_utc": None,
            }
            hyps.append(entry)
            rec["hypotheses"] = hyps
            self._append_timeline(
                rec,
                event_kind="HYPOTHESIS_REGISTERED",
                actor_id=actor,
                detail=f"Logged {hyp_id}: {clean_stmt}",
                data={"hypothesis_id": hyp_id},
            )
            return self._save_locked(rec, signer=signer)

    def update_hypothesis(
        self,
        *,
        incident_id: str,
        hypothesis_id: str,
        status: HypothesisStatus,
        updated_by: str,
        evidence_summary: str,
        evidence_digest: str | None = None,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Record falsifying or confirming empirical evidence against a hypothesis."""
        if status not in ("OPEN", "FALSIFIED", "CONFIRMED"):
            raise IncidentError(f"Invalid hypothesis status: {status!r}")
        actor = str(updated_by).strip()
        clean_ev = validate_substantive_operator_rationale(
            evidence_summary, field_label="evidence_summary", min_chars=16
        )
        with self._lock:
            rec = self._load_locked(incident_id)
            found = False
            for h in rec["hypotheses"]:
                if h["hypothesis_id"] == hypothesis_id:
                    h["status"] = status
                    h["evidence_summary"] = clean_ev
                    h["evidence_digest"] = evidence_digest or sha256_hex(clean_ev.encode("utf-8"))
                    h["updated_at_utc"] = _now_utc_iso()
                    found = True
                    break
            if not found:
                raise KeyError(f"Hypothesis not found: {hypothesis_id!r}")
            self._append_timeline(
                rec,
                event_kind="HYPOTHESIS_UPDATED",
                actor_id=actor,
                detail=f"{hypothesis_id} -> {status}: {clean_ev}",
                data={"hypothesis_id": hypothesis_id, "status": status},
            )
            return self._save_locked(rec, signer=signer)

    def propose_action(
        self,
        *,
        incident_id: str,
        actor_id: str,
        action_kind: ResponseActionKind,
        description: str,
        evidence_basis: str,
        worse_than_doing_nothing_check: str,
        rollback_plan: str | None = None,
        signer: AnySigner | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Record a response step enforcing One-Change-At-A-Time and competing-hypothesis rules on repairs."""
        if action_kind not in _VALID_ACTION_KINDS:
            raise IncidentError(f"Unsupported action_kind: {action_kind!r}")
        actor = str(actor_id).strip()
        if not actor:
            raise IncidentError("actor_id must be non-empty")
        clean_desc = validate_substantive_operator_rationale(description, field_label="description", min_chars=12)
        clean_ev = validate_substantive_operator_rationale(evidence_basis, field_label="evidence_basis", min_chars=12)
        clean_worse = validate_substantive_operator_rationale(
            worse_than_doing_nothing_check,
            field_label="worse_than_doing_nothing_check",
            min_chars=16,
        )
        with self._lock:
            rec = self._load_locked(incident_id)
            if rec["status"] == "CLOSED_COLD_EMBER":
                raise IncidentError(f"Incident {incident_id!r} is already closed")
            actions: list[dict[str, Any]] = list(rec.get("actions") or [])
            if action_kind == "REPAIR_MUTATION":
                in_flight = [
                    a["action_id"]
                    for a in actions
                    if a.get("action_kind") == "REPAIR_MUTATION" and a.get("status") == "IN_PROGRESS"
                ]
                if in_flight:
                    raise IncidentSingleChangeViolationError(
                        f"CONCURRENT_REPAIR_MUTATION_FORBIDDEN: complete active repair {in_flight} "
                        "before starting another change (One-Change-At-A-Time rule)"
                    )
                hyps = rec.get("hypotheses") or []
                has_competing = len(hyps) >= 2 or any(h.get("status") == "CONFIRMED" for h in hyps)
                if not has_competing:
                    raise IncidentSingleChangeViolationError(
                        "ANTI_FIXATION_HYPOTHESIS_REQUIRED: log at least 2 competing hypotheses "
                        "(or 1 empirically CONFIRMED hypothesis) before executing a REPAIR_MUTATION"
                    )
                if not rollback_plan or len(rollback_plan.strip()) < 12:
                    raise IncidentSingleChangeViolationError(
                        "REPAIR_ROLLBACK_PLAN_REQUIRED: provide concrete rollback_plan (>= 12 chars) before REPAIR_MUTATION"
                    )
            act_id = f"ACT-{len(actions) + 1}"
            actions.append({
                "action_id": act_id,
                "action_kind": action_kind,
                "actor_id": actor,
                "description": clean_desc,
                "evidence_basis": clean_ev,
                "worse_than_doing_nothing_check": clean_worse,
                "rollback_plan": rollback_plan.strip() if rollback_plan else None,
                "status": "IN_PROGRESS",
                "started_at_utc": _now_utc_iso(),
                "completed_at_utc": None,
                "observed_outcome": None,
            })
            rec["actions"] = actions
            if action_kind.startswith("CONTAINMENT_") and rec["harm_stopped_at_utc"] is None:
                rec["harm_stopped_at_utc"] = _now_utc_iso()
                if rec["status"] == "DECLARED_OPEN":
                    rec["status"] = "CONTAINED_INVESTIGATING"
            self._append_timeline(
                rec,
                event_kind="ACTION_STARTED",
                actor_id=actor,
                detail=f"{act_id} [{action_kind}]: {clean_desc}",
                data={"action_id": act_id, "action_kind": action_kind},
            )
            saved = self._save_locked(rec, signer=signer)
            return saved, act_id

    def complete_action(
        self,
        *,
        incident_id: str,
        action_id: str,
        actor_id: str,
        observed_outcome: str,
        succeeded: bool = True,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Close an in-progress action with observed outcome before any next repair can begin."""
        clean_out = validate_substantive_operator_rationale(
            observed_outcome, field_label="observed_outcome", min_chars=16
        )
        with self._lock:
            rec = self._load_locked(incident_id)
            found = False
            for act in rec["actions"]:
                if act["action_id"] == action_id:
                    act["status"] = "COMPLETED" if succeeded else "ROLLED_BACK"
                    act["completed_at_utc"] = _now_utc_iso()
                    act["observed_outcome"] = clean_out
                    found = True
                    break
            if not found:
                raise KeyError(f"Action not found: {action_id!r}")
            self._append_timeline(
                rec,
                event_kind="ACTION_COMPLETED",
                actor_id=str(actor_id).strip() or "operator",
                detail=f"{action_id} -> {'COMPLETED' if succeeded else 'ROLLED_BACK'}: {clean_out}",
                data={"action_id": action_id, "succeeded": bool(succeeded)},
            )
            return self._save_locked(rec, signer=signer)

    def quarantine_blast_radius(
        self,
        *,
        incident_id: str,
        par: BlastRadiusPAR,
        quarantined_by: str,
        reason: str,
        signer: AnySigner | None = None,
    ) -> tuple[dict[str, Any], tuple[QuarantineEntry, ...]]:
        """Attach `BlastRadiusPAR` to the incident and atomically quarantine every touched bundle."""
        if par.incident_id != incident_id:
            raise IncidentError(f"PAR incident_id ({par.incident_id}) does not match {incident_id}")
        entries: list[QuarantineEntry] = []
        for item in par.affected_records:
            q = self._quarantine.quarantine(
                incident_id=incident_id,
                scope_kind="BUNDLE",
                target_value=item.bundle_id,
                reason=reason,
                quarantined_by=quarantined_by,
                signer=signer,
            )
            entries.append(q)
        with self._lock:
            rec = self._load_locked(incident_id)
            rec["blast_radius_par"] = par.to_dict()
            rec["status"] = "REMEDIATING_PAR"
            if rec["harm_stopped_at_utc"] is None:
                rec["harm_stopped_at_utc"] = _now_utc_iso()
            self._append_timeline(
                rec,
                event_kind="PAR_QUARANTINED",
                actor_id=quarantined_by,
                detail=f"Quarantined {len(entries)} bundle(s) across {len(par.unique_subject_ids)} unique subject(s)",
                data={"par_digest": par.par_digest, "quarantined_count": len(entries)},
            )
            saved = self._save_locked(rec, signer=signer)
            return saved, tuple(entries)

    def record_person_remediation(
        self,
        *,
        incident_id: str,
        bundle_id: str,
        disposition: RemediationDisposition,
        remediated_by: str,
        rationale: str,
        replacement_bundle_id: str | None = None,
        fincen_item_1b_xml_sha256: str | None = None,
        restriction_lifted_verified: bool = True,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Record concrete person-level mending for one `PAR` entry and mark its quarantine REMEDIATED."""
        if disposition not in _VALID_REMEDIATION_DISPOSITIONS:
            raise IncidentError(f"Unsupported remediation disposition: {disposition!r}")
        actor = str(remediated_by).strip()
        if not actor:
            raise IncidentError("remediated_by must be non-empty")
        clean_rat = validate_substantive_operator_rationale(rationale, field_label="rationale", min_chars=16)
        if disposition == "CORRECTED_FINCEN_ITEM_1B" and not (
            fincen_item_1b_xml_sha256 and len(fincen_item_1b_xml_sha256.strip()) == 64
        ):
            raise IncidentError("CORRECTED_FINCEN_ITEM_1B requires a 64-hex fincen_item_1b_xml_sha256 proof")
        if disposition == "SUPERSEDED_UNFILED" and not (replacement_bundle_id and replacement_bundle_id.strip()):
            raise IncidentError("SUPERSEDED_UNFILED requires replacement_bundle_id")

        rem_body: dict[str, Any] = {
            "incident_id": incident_id,
            "bundle_id": bundle_id,
            "disposition": disposition,
            "remediated_by": actor,
            "remediated_at_utc": _now_utc_iso(),
            "rationale": clean_rat,
            "replacement_bundle_id": replacement_bundle_id,
            "fincen_item_1b_xml_sha256": fincen_item_1b_xml_sha256,
            "restriction_lifted_verified": bool(restriction_lifted_verified),
        }
        rem_digest = canonical_digest(rem_body, domain=INCIDENT_REMEDIATION_DOMAIN)
        rem_body["remediation_digest"] = rem_digest

        # Transition matching active quarantine entry to REMEDIATED
        for q_entry in self._quarantine.active_entries(incident_id=incident_id):
            if q_entry.scope_kind == "BUNDLE" and q_entry.target_value == bundle_id:
                self._quarantine.mark_remediated(
                    entry_id=q_entry.entry_id,
                    remediated_by=actor,
                    remediation_reason=clean_rat,
                    remediation_bundle_id=replacement_bundle_id,
                    remediation_cert_digest=fincen_item_1b_xml_sha256 or rem_digest,
                    signer=signer,
                )

        with self._lock:
            rec = self._load_locked(incident_id)
            rems: dict[str, Any] = dict(rec.get("remediations") or {})
            rems[bundle_id] = rem_body
            rec["remediations"] = rems
            self._append_timeline(
                rec,
                event_kind="PERSON_REMEDIATED",
                actor_id=actor,
                detail=f"Mended bundle {bundle_id} via {disposition}",
                data={"bundle_id": bundle_id, "disposition": disposition, "remediation_digest": rem_digest},
            )
            return self._save_locked(rec, signer=signer)

    def attach_communication_notice(
        self,
        *,
        incident_id: str,
        notice: Mapping[str, Any],
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Record a verified early communication notice on the incident timeline."""
        if notice.get("incident_id") != incident_id:
            raise IncidentError("Notice incident_id does not match target incident")
        if notice.get("audience") == "AFFECTED_CUSTOMER_NOTICE":
            _validate_customer_notice_zero_tipping_off(
                str(notice.get("rendered_text") or ""),
                context="attach_communication_notice",
            )
        with self._lock:
            rec = self._load_locked(incident_id)
            comms: list[dict[str, Any]] = list(rec.get("communications") or [])
            comms.append(dict(notice))
            rec["communications"] = comms
            self._append_timeline(
                rec,
                event_kind="COMMUNICATION_ISSUED",
                actor_id=str(notice.get("issued_by") or "comms-lead"),
                detail=f"Issued {notice.get('audience')} (next update: {notice.get('next_update_at_utc')})",
                data={"notice_id": notice.get("notice_id"), "notice_digest": notice.get("notice_digest")},
            )
            return self._save_locked(rec, signer=signer)

    def record_restart_and_retrigger_proof(
        self,
        *,
        incident_id: str,
        verified_by: str,
        retrigger_scenario: str,
        retrigger_passed: bool,
        post_restart_health_digest: str,
        detail: str,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Attach evidence that the repaired system held across a restart AND defeated the same trigger."""
        actor = str(verified_by).strip()
        clean_det = validate_substantive_operator_rationale(detail, field_label="detail", min_chars=16)
        proof = {
            "verified_by": actor,
            "verified_at_utc": _now_utc_iso(),
            "retrigger_scenario": str(retrigger_scenario).strip(),
            "retrigger_passed": bool(retrigger_passed),
            "post_restart_health_digest": str(post_restart_health_digest).strip(),
            "detail": clean_det,
        }
        with self._lock:
            rec = self._load_locked(incident_id)
            rec["restart_and_retrigger_proof"] = proof
            self._append_timeline(
                rec,
                event_kind="RESTART_AND_RETRIGGER_PROVEN",
                actor_id=actor,
                detail=f"Restart+Retrigger ({proof['retrigger_scenario']}): passed={retrigger_passed}",
                data={"retrigger_passed": bool(retrigger_passed)},
            )
            return self._save_locked(rec, signer=signer)

    def close_incident_cold_ember(
        self,
        *,
        incident_id: str,
        closed_by: str,
        safeguards_all_healthy: bool,
        scitt_log_healthy: bool,
        queue_backlog_accounted: bool,
        preventive_check_ref: str,
        next_drill_due_utc: str,
        closeout_summary: str,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Enforce the 5-Gate Cold-Ember Closeout Prover before closing an incident (`SG-12`, `M370`)."""
        actor = str(closed_by).strip()
        if not actor:
            raise IncidentCloseoutIncompleteError("closed_by must be non-empty")
        clean_sum = validate_substantive_operator_rationale(
            closeout_summary, field_label="closeout_summary", min_chars=16
        )
        clean_check = str(preventive_check_ref).strip()
        if len(clean_check) < 4:
            raise IncidentCloseoutIncompleteError(
                "PREVENTIVE_CHECK_REQUIRED: closeout requires a machine-enforced check ref (test/mutant/safeguard ID)"
            )
        drill_dt = parse_utc_timestamp(next_drill_due_utc)
        if drill_dt <= datetime.now(UTC):
            raise IncidentCloseoutIncompleteError(
                f"NEXT_DRILL_DATE_IN_PAST: next_drill_due_utc ({next_drill_due_utc}) must be in the future"
            )

        with self._lock:
            rec = self._load_locked(incident_id)
            blockers: list[str] = []

            # Gate 1: Service & Safeguards healthy and Emergency Halt cleanly resumed
            halt_st = self._emergency_halt.get_state()
            if not safeguards_all_healthy:
                blockers.append("GATE_1_SAFEGUARDS_UNHEALTHY: all IEEE 603 safeguard probes must pass")
            if halt_st.halted:
                blockers.append(f"GATE_1_EMERGENCY_HALT_STILL_LATCHED ({halt_st.halt_id})")

            # Gate 2: SCITT data integrity & zero unresolved quarantine entries for this incident
            if not scitt_log_healthy:
                blockers.append("GATE_2_SCITT_LOG_UNHEALTHY: SCITT transparency log disk integrity must pass")
            active_q = self._quarantine.active_entries(incident_id=incident_id)
            if active_q:
                blockers.append(
                    f"GATE_2_UNREMEDIATED_QUARANTINES: {len(active_q)} bundle(s) still quarantined"
                )

            # Gate 3: Backlog & in-progress actions cleared
            open_actions = [a["action_id"] for a in rec.get("actions") or [] if a.get("status") == "IN_PROGRESS"]
            if open_actions:
                blockers.append(f"GATE_3_OPEN_ACTIONS: {open_actions} still IN_PROGRESS")
            if not queue_backlog_accounted:
                blockers.append("GATE_3_QUEUE_BACKLOG_UNACCOUNTED: 30-day pi_QUEUE backlog must be verified")

            # Gate 4: Restart + Same-Trigger persistence proven
            rr = rec.get("restart_and_retrigger_proof")
            if not isinstance(rr, Mapping) or not rr.get("retrigger_passed"):
                blockers.append("GATE_4_RESTART_RETRIGGER_UNPROVEN: attach passing RestartAndRetriggerProof")

            # Gate 5: PAR == 100% every affected person mended + early communication issued
            par_obj = rec.get("blast_radius_par")
            rems = rec.get("remediations") or {}
            if isinstance(par_obj, Mapping):
                affected = par_obj.get("affected_records") or []
                unmended = [
                    str(item["bundle_id"])
                    for item in affected
                    if isinstance(item, Mapping) and str(item.get("bundle_id") or "") not in rems
                ]
                if unmended:
                    blockers.append(
                        f"GATE_5_PAR_INCOMPLETE: {len(unmended)} affected record(s) still unmended: {unmended[:5]}"
                    )
            comms = rec.get("communications") or []
            if not comms:
                blockers.append("GATE_5_NO_COMMUNICATION_ISSUED: issue at least one verified early status/remediation notice")

            if blockers:
                raise IncidentCloseoutIncompleteError(
                    f"COLD_EMBER_CLOSEOUT_BLOCKED ({len(blockers)} gate failure(s)): " + "; ".join(blockers)
                )

            now_utc = _now_utc_iso()
            self._quarantine.set_evidence_freeze(
                incident_id=incident_id,
                actor_id=actor,
                reason=f"Released upon verified 5-Gate Cold-Ember closeout of {incident_id}",
                active=False,
                signer=signer,
            )
            cert_body: dict[str, Any] = {
                "schema_version": "argus-incident-closeout-v1",
                "incident_id": incident_id,
                "closed_by": actor,
                "closed_at_utc": now_utc,
                "first_harm_at_utc": rec["first_harm_at_utc"],
                "detected_at_utc": rec["detected_at_utc"],
                "harm_stopped_at_utc": rec["harm_stopped_at_utc"],
                "remediated_count": len(rems),
                "communications_count": len(comms),
                "preventive_check_ref": clean_check,
                "next_drill_due_utc": next_drill_due_utc,
                "closeout_summary": clean_sum,
                "all_five_gates_passed": True,
            }
            cert_digest = canonical_digest(cert_body, domain=INCIDENT_CLOSEOUT_DOMAIN)
            cert_doc: dict[str, Any] = {**cert_body, "closeout_digest": cert_digest}
            if signer is not None:
                cert_doc["signature"] = serialize_signature_envelope(signer, INCIDENT_CLOSEOUT_SIG_DOMAIN, cert_digest)

            rec["status"] = "CLOSED_COLD_EMBER"
            rec["mended_at_utc"] = now_utc
            rec["closed_at_utc"] = now_utc
            rec["closeout_certificate"] = cert_doc
            self._append_timeline(
                rec,
                event_kind="INCIDENT_CLOSED_COLD_EMBER",
                actor_id=actor,
                detail=f"All 5 Cold-Ember gates passed; preventive_check={clean_check}; next_drill={next_drill_due_utc}",
                data={"closeout_digest": cert_digest},
            )
            return self._save_locked(rec, signer=signer)


class IncidentHarmSentinel:
    """Bounded Autonomous Harm Detector with Hard Limit, Instant Disable Switch & Human Handover Target."""

    def __init__(
        self,
        controller: IncidentCommanderController,
        *,
        max_auto_containments: int = 1,
        handover_to_role: str = "mlro_authority",
        http_5xx_threshold: int = 3,
        confidentiality_trip_threshold: int = 2,
    ) -> None:
        self._lock = threading.Lock()
        self._controller = controller
        self._max_auto_containments = max(1, int(max_auto_containments))
        self._handover_to_role = str(handover_to_role).strip() or "mlro_authority"
        self._http_5xx_threshold = max(1, int(http_5xx_threshold))
        self._conf_threshold = max(1, int(confidentiality_trip_threshold))
        self._enabled = True
        self._auto_containment_count = 0
        self._last_auto_incident_id: str | None = None

    def set_enabled(self, enabled: bool) -> None:
        """Immediate operator stop/re-arm switch over autonomous sentinel actions."""
        with self._lock:
            self._enabled = bool(enabled)

    def evaluate_signals(
        self,
        *,
        safeguards_healthy: bool = True,
        log_store_healthy: bool = True,
        http_5xx_count: int = 0,
        confidentiality_violations: int = 0,
        queue_overdue_count: int = 0,
        vault_kek_portable_for_dr: bool = True,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Evaluate live zero-PII operational signals; auto-open & contain at most `max_auto_containments`."""
        findings: list[tuple[IncidentSeverity, str, str, bool]] = []
        if not safeguards_healthy:
            findings.append((
                "SEV-1",
                "IEEE 603 safeguard surveillance probe failed to trip",
                "All downstream bank customers and compliance reviewers",
                True,
            ))
        if not log_store_healthy:
            findings.append((
                "SEV-1",
                "SCITT transparency log disk integrity verification failed",
                "Examiners and archival evidentiary chain",
                True,
            ))
        if confidentiality_violations >= self._conf_threshold:
            findings.append((
                "SEV-1",
                f"Repeated 31 U.S.C. 5318(g)(2) confidentiality guard trips ({confidentiality_violations})",
                "Whistleblowers, crime victims, and SAR subjects",
                True,
            ))
        if http_5xx_count > self._http_5xx_threshold:
            findings.append((
                "SEV-2",
                f"Sidecar HTTP 5xx burst detected ({http_5xx_count} > {self._http_5xx_threshold})",
                "Live AML compliance verification pipelines",
                False,
            ))
        if queue_overdue_count > 0:
            findings.append((
                "SEV-2",
                f"pi_QUEUE 30-day statutory BSA clock breach detected ({queue_overdue_count} overdue alert(s))",
                "BSA compliance reviewers and financial crime victims",
                False,
            ))
        advisory_warnings: list[str] = []
        if not vault_kek_portable_for_dr:
            advisory_warnings.append(
                "VAULT_KEK_LOCAL_DEV_ONLY_DR_RISK: Durable enclave uses non-portable co-located Vault KEK; "
                "escrow 32-byte ARGUS_VAULT_KEK_HEX into Azure Key Vault and offline custody."
            )

        triggered_incident: dict[str, Any] | None = None
        with self._lock:
            can_act = self._enabled and self._auto_containment_count < self._max_auto_containments
            if findings and not can_act and self._enabled:
                advisory_warnings.append(
                    f"SENTINEL_BUDGET_EXHAUSTED: auto-containment limit "
                    f"({self._auto_containment_count}/{self._max_auto_containments}) reached; human "
                    f"'{self._handover_to_role}' action required."
                )
            if findings and can_act:
                sev, symptom, harmed, should_halt = findings[0]
                triggered_incident = self._controller.declare_incident(
                    declared_by="argus-harm-sentinel",
                    declared_role="autonomous_sentinel",
                    severity=sev,
                    symptom_summary=symptom,
                    harmed_population=harmed,
                    stop_mutations=should_halt,
                    initial_commander=self._handover_to_role,
                    signer=signer,
                )
                self._auto_containment_count += 1
                self._last_auto_incident_id = str(triggered_incident["incident_id"])
            status_out: dict[str, Any] = {
                "sentinel_enabled": self._enabled,
                "auto_containment_count": self._auto_containment_count,
                "max_auto_containments": self._max_auto_containments,
                "handover_to_role": self._handover_to_role,
                "findings_count": len(findings),
                "findings": [
                    {"severity": s, "symptom": sym, "harmed_population": hp, "auto_halt": ah}
                    for s, sym, hp, ah in findings
                ],
                "advisory_warnings": advisory_warnings,
                "auto_declared_incident_id": (
                    triggered_incident["incident_id"] if triggered_incident is not None else None
                ),
                "last_auto_incident_id": self._last_auto_incident_id,
            }
        assert_zero_privileged_material(status_out, context="harm_sentinel_status")
        return status_out
