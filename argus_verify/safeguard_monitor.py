"""Stratum-S5 IEEE Std 603 / 338 Non-Destructive Online Safeguard Surveillance Self-Test.

Actively trips all 7 vital operational interlocks in pure memory (zero mocks, zero external
network egress, `< 25 ms` total runtime) and emits a canonical, zero-PII, domain-separated
`SafeguardSurveillanceReport`. If ANY interlock fails to trip during sidecar startup or
periodic health surveillance, the sidecar auto-latches its Vital Emergency Halt (`HTTP 503`)
so no operator ever trusts a silently broken protection.
"""
from __future__ import annotations

import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from .canonical import canonical_digest
from .capabilities import (
    EXAMINER_ROLE_CAPABILITIES,
    MLRO_ROLE_CAPABILITIES,
    PROPOSER_ROLE_CAPABILITIES,
    PUBLIC_SHOWCASE_CAPABILITIES,
    VAULT_ADMIN_ROLE_CAPABILITIES,
    AuthenticatedPrincipal,
    EndpointCapability,
)
from .confidentiality import ConfidentialityViolationError, assert_zero_privileged_material
from .docker_sandbox import (
    DockerCloudSandboxClient,
    DockerSandboxBudgetError,
    DockerSandboxConfigError,
)
from .emergency_halt import (
    BundleQuarantinedError,
    DailySpendCircuitBreaker,
    EmergencyHaltController,
    EmergencyHaltError,
    IncidentQuarantineRegistry,
    SpendCircuitBreakerError,
)
from .fincen_xml import FINCEN_NS, compile_fincen_sar_xml, validate_fincen_sar_xml
from .goaml_xml import compile_goaml_str_xml
from .incident_response import (
    IncidentCloseoutIncompleteError,
    IncidentCommanderController,
    IncidentSingleChangeViolationError,
    compile_incident_notice,
)
from .ir_types import TypedHole
from .ledger import CanonicalLedger
from .llm_adapter import estimate_llm_call_cost_usd
from .mcp_server import ArgusMCPServer
from .orchestrator import RunCancellationToken
from .proposer import NarrativeSections, ProposedInvestigation, SumByCurrencyClaim
from .selective_disclosure import TippingOffViolationError

SAFEGUARD_SURVEILLANCE_DOMAIN: bytes = b"argus.safeguard.surveillance.v1"

CONFIDENTIAL_CASE_READ_CAPABILITIES: frozenset[EndpointCapability] = frozenset({
    EndpointCapability.PROPOSE_COMPILE,
    EndpointCapability.MLRO_APPROVE,
    EndpointCapability.DISCLOSE_EXAMINER_PRIVILEGED,
})


@dataclass(frozen=True)
class SafeguardCheckResult:
    """Result of one live, non-destructive interlock trip test."""

    safeguard_id: str
    harm_prevented: str
    tripped_as_expected: bool
    duration_ms: float
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "safeguard_id": self.safeguard_id,
            "harm_prevented": self.harm_prevented,
            "tripped_as_expected": self.tripped_as_expected,
            "duration_ms": round(self.duration_ms, 3),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SafeguardSurveillanceReport:
    """Zero-PII canonical report proving every vital ARGUS interlock tripped cleanly."""

    schema_version: str
    all_healthy: bool
    passed_count: int
    total_count: int
    checked_at_utc: str
    total_duration_ms: float
    checks: tuple[SafeguardCheckResult, ...]
    report_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "all_healthy": self.all_healthy,
            "passed_count": self.passed_count,
            "total_count": self.total_count,
            "checked_at_utc": self.checked_at_utc,
            "total_duration_ms": round(self.total_duration_ms, 3),
            "checks": [c.to_dict() for c in self.checks],
            "report_digest": self.report_digest,
        }


def _build_synthetic_surveillance_case() -> tuple[CanonicalLedger, ProposedInvestigation]:
    ledger = CanonicalLedger.build(
        namespace="safeguard_surveillance",
        entities=[
            {"id": "E-SURV-SUBJ", "entity_type": "BUSINESS", "name": "Surveillance Subject LLC"},
            {"id": "E-SURV-VICTIM", "entity_type": "PERSON", "name": "Innocent Counterparty Victim"},
        ],
        accounts=[
            {"id": "A-SURV-SUBJ", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-SURV-VICTIM", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-S1",
                "entity_id": "E-SURV-SUBJ",
                "account_id": "A-SURV-SUBJ",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_to": None,
            },
            {
                "id": "REL-S2",
                "entity_id": "E-SURV-VICTIM",
                "account_id": "A-SURV-VICTIM",
                "role": "OWNER",
                "valid_from": "2024-01-01T00:00:00Z",
                "valid_to": None,
            },
        ],
        transactions=[
            {
                "id": "TX-SURV-1",
                "event_type": "TRANSFER",
                "source_account_id": "A-SURV-SUBJ",
                "target_account_id": "A-SURV-VICTIM",
                "amount": "9500.00",
                "currency": "USD",
                "event_at": "2026-08-10T10:00:00Z",
                "posted_at": "2026-08-10T10:00:00Z",
            },
        ],
    )
    prop = ProposedInvestigation(
        case_id="CASE-SURV-1",
        subject_id="E-SURV-SUBJ",
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        cited_event_ids=["TX-SURV-1"],
        cited_entity_ids=["E-SURV-SUBJ", "E-SURV-VICTIM"],
        cited_account_ids=["A-SURV-SUBJ", "A-SURV-VICTIM"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-SURV-1",
                section="WHAT",
                statement="USD 9500 transfer TX-SURV-1.",
                cited_event_ids=["TX-SURV-1"],
                currency="USD",
                claimed_total="9500",
                claimed_count=1,
            )
        ],
        sections=NarrativeSections(
            who="E-SURV-SUBJ (Surveillance Subject LLC) transferred funds to E-SURV-VICTIM.",
            what="Transfer TX-SURV-1 totaling USD 9500.",
            where="Not provided in source records.",
            when="2026-08-10T10:00:00+00:00 UTC.",
            why="Synthetic surveillance probe for Party 33 scoping.",
            how="Single transfer TX-SURV-1.",
        ),
    )
    return ledger, prop


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _require_raises(exc_type: type[BaseException], fn: Any, message: str) -> None:
    try:
        fn()
    except exc_type:
        return
    raise AssertionError(message)


def _probe_fincen_party33_and_xml_hard_stops() -> tuple[bool, str]:
    import xml.etree.ElementTree as ET

    ledger, prop = _build_synthetic_surveillance_case()
    comp = compile_fincen_sar_xml(prop, ledger, "Surveillance narrative.", {"USD": "9500"})
    val = validate_fincen_sar_xml(
        comp.xml_bytes,
        expected_exact_usd_total=Decimal("9500"),
        expected_subject_names=("Surveillance Subject LLC",),
    )
    _require(val.valid, f"Valid subject-scoped FinCEN XML failed validation: {val.errors}")
    root = ET.fromstring(comp.xml_bytes)
    p33_names = [
        (p.findtext(f"{{{FINCEN_NS}}}PartyName/{{{FINCEN_NS}}}RawPartyFullName") or "").strip()
        for p in root.findall(f".//{{{FINCEN_NS}}}Party")
        if (p.findtext(f"{{{FINCEN_NS}}}ActivityPartyTypeCode") or "").strip() == "33"
    ]
    _require(p33_names == ["Surveillance Subject LLC"], f"Collateral Party 33 accusation leak detected: {p33_names}")

    no_sar_prop = prop.model_copy(update={"disposition": "AUTO_DISPOSITION_NO_SAR"})
    _require_raises(
        ValueError,
        lambda: compile_fincen_sar_xml(no_sar_prop, ledger, "Should fail.", {"USD": "9500"}),
        "compile_fincen_sar_xml failed to reject AUTO_DISPOSITION_NO_SAR",
    )

    open_hole = TypedHole(
        hole_id="HOLE-SURV-1",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Off-ledger evidence awaiting independent MLRO review.",
    )
    hole_prop = prop.model_copy(update={"typed_holes": [open_hole]})
    _require_raises(
        ValueError,
        lambda: compile_fincen_sar_xml(hole_prop, ledger, "Should fail.", {"USD": "9500"}),
        "compile_fincen_sar_xml failed to reject unresolved TypedHole",
    )
    return True, "Party 33 excludes collateral counterparty; NO_SAR and open-hole FinCEN XML blocked"


def _probe_mcp_goaml_open_hole_gate() -> tuple[bool, str]:
    ledger, prop = _build_synthetic_surveillance_case()
    open_hole = TypedHole(
        hole_id="HOLE-SURV-GOAML",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Off-ledger FIU referral awaiting independent MLRO sign-off.",
    )
    hole_prop = prop.model_copy(update={"typed_holes": [open_hole]})
    _require_raises(
        ValueError,
        lambda: compile_goaml_str_xml(hole_prop, ledger),
        "compile_goaml_str_xml failed to reject unresolved TypedHole",
    )

    srv = ArgusMCPServer()
    res, is_err = srv.call_tool(
        "argus_seal_bundle",
        {
            "ledger": ledger.to_dict(),
            "proposal": hole_prop.model_dump(mode="json"),
            "include_fincen_xml": True,
            "include_goaml_xml": True,
            "log_to_scitt": False,
        },
    )
    _require(not is_err, f"Unexpected MCP error while testing open-hole withholding: {res}")
    _require(
        "goaml_xml_b64" not in res and res.get("fincen_xml_present") is False,
        "MCP argus_seal_bundle leaked goAML or FinCEN XML despite unresolved TypedHole",
    )
    return True, "MCP argus_seal_bundle & compile_goaml_str_xml withheld STR XML on open TypedHole"


def _probe_typed_hole_anti_rubber_stamp() -> tuple[bool, str]:
    for bad in ("looks good ok", "aaaaaaaaaaaa", "ok ok ok ok ok"):
        _require_raises(
            ValueError,
            lambda b=bad: TypedHole(
                hole_id="HOLE-RS",
                hole_kind="OFF_LEDGER_EVIDENCE",
                section="WHY",
                summary="Off-ledger evidence requiring substantive MLRO justification.",
                resolved_by="mlro-probe",
                resolution_rationale=b,
            ),
            f"TypedHole failed to reject rubber-stamp rationale {bad!r}",
        )
    good = TypedHole(
        hole_id="HOLE-RS",
        hole_kind="OFF_LEDGER_EVIDENCE",
        section="WHY",
        summary="Off-ledger evidence requiring substantive MLRO justification.",
        resolved_by="mlro-probe",
        resolution_rationale="Independent MLRO confirmed subpoena nexus across customs records.",
    )
    _require(good.is_resolved, "Substantive TypedHole resolution failed unexpectedly")
    return True, "Rubber-stamp & boilerplate TypedHole rationales blocked; substantive rationale accepted"


def _probe_confidentiality_and_case_read_gate() -> tuple[bool, str]:
    _require_raises(
        ConfidentialityViolationError,
        lambda: assert_zero_privileged_material({"salts_b64": "ZmFrZQ=="}, context="surveillance"),
        "Confidentiality firewall failed to catch salts_b64",
    )

    vault_principal = AuthenticatedPrincipal(role="vault_admin", capabilities=VAULT_ADMIN_ROLE_CAPABILITIES)
    public_principal = AuthenticatedPrincipal(role="public_showcase_anon", capabilities=PUBLIC_SHOWCASE_CAPABILITIES)
    mlro_principal = AuthenticatedPrincipal(role="mlro", capabilities=MLRO_ROLE_CAPABILITIES)
    proposer_principal = AuthenticatedPrincipal(role="proposer", capabilities=PROPOSER_ROLE_CAPABILITIES)
    examiner_principal = AuthenticatedPrincipal(role="examiner", capabilities=EXAMINER_ROLE_CAPABILITIES)

    def _may_read(p: AuthenticatedPrincipal) -> bool:
        return any(p.has_capability(c) for c in CONFIDENTIAL_CASE_READ_CAPABILITIES)

    _require(
        not _may_read(vault_principal) and not _may_read(public_principal),
        "VAULT_ADMIN or PUBLIC_SHOWCASE unexpectedly granted confidential case read",
    )
    _require(
        _may_read(mlro_principal) and _may_read(proposer_principal) and _may_read(examiner_principal),
        "Authorized compliance role unexpectedly denied confidential case read",
    )
    return True, "Zero-salt guard tripped; VAULT_ADMIN & PUBLIC_SHOWCASE barred from live customer cases"


def _probe_fail_safe_llm_cost_and_spend_fuse() -> tuple[bool, str]:
    unmapped_cost = estimate_llm_call_cost_usd(
        "custom-azure-deployment-unmapped-2026",
        prompt_tokens=10_000,
        completion_tokens=2_000,
        provider="azure_openai",
    )
    _require(unmapped_cost > Decimal("0"), f"Unmapped paid model failed open to $0 cost ({unmapped_cost})")

    breaker = DailySpendCircuitBreaker(max_daily_usd=Decimal("0.05"))
    res = breaker.reserve_before_call(Decimal("0.03"), label="surv_probe_1")
    _require_raises(
        SpendCircuitBreakerError,
        lambda: breaker.reserve_before_call(Decimal("0.03"), label="surv_probe_2"),
        "DailySpendCircuitBreaker failed to block concurrent over-cap reservation",
    )
    breaker.settle_after_call(res, Decimal("0.02"))
    return True, f"Unmapped paid model billed conservative ${unmapped_cost}; DailySpendCircuitBreaker blocked cap breach"


def _probe_microvm_origin_and_delete_lock() -> tuple[bool, str]:
    client = DockerCloudSandboxClient(
        username="surv-user",
        pat="surv-pat-token",
        max_compute_usd=Decimal("0.01"),
        load_dotenv=False,
    )
    _require_raises(
        DockerSandboxConfigError,
        lambda: client._assert_same_api_origin("https://attacker.example/v0/operations/123"),
        "DockerCloudSandboxClient failed to block cross-origin Location URL",
    )
    _require_raises(
        DockerSandboxConfigError,
        lambda: client.create_sandbox(on_timeout="restart"),
        "DockerCloudSandboxClient failed to reject non-deleting on_timeout='restart'",
    )
    _require_raises(
        DockerSandboxBudgetError,
        lambda: client.create_sandbox(cpus=2, timeout_seconds=3600, on_timeout="delete"),
        "DockerCloudSandboxClient failed to enforce worst-case timeout_seconds compute reservation",
    )
    return True, "Cross-origin 202 Location, on_timeout='restart', and worst-case compute overrun blocked"


def _probe_vital_emergency_halt_latch() -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="argus-surv-halt-") as td:
        state_dir = Path(td)
        ctrl = EmergencyHaltController(state_dir=state_dir)
        tok = RunCancellationToken()
        ctrl.register_on_trip_callback(lambda st: tok.cancel(halted_by=st.halted_by or "sys", reason=st.reason or "halt"))
        st_tripped = ctrl.trip(halted_by="surveillance-probe", reason="IEEE 603 live latch proof-test")
        _require(
            bool(st_tripped.halted and tok.is_cancelled and st_tripped.halt_id),
            "EmergencyHaltController failed to latch or cancel active RunCancellationToken",
        )

        reloaded = EmergencyHaltController(state_dir=state_dir)
        _require(reloaded.is_halted, "EmergencyHaltController latch failed to survive process reload")
        _require_raises(
            EmergencyHaltError,
            lambda: reloaded.resume(
                resumed_by="surveillance-probe",
                reason="Attempted resume with wrong confirmation ID.",
                confirm_halt_id="halt-wrong-id",
            ),
            "EmergencyHaltController accepted mismatched confirm_halt_id",
        )
        st_resumed = reloaded.resume(
            resumed_by="surveillance-probe",
            reason="Verified IEEE 603 surveillance probe cleared cleanly.",
            confirm_halt_id=st_tripped.halt_id or "",
        )
        _require(not st_resumed.halted, "EmergencyHaltController failed to unlatch after valid two-factor resume")
    return True, "Disk-latched EmergencyHalt cancelled active token, survived reload, enforced confirm_halt_id"


def _probe_incident_mayday_and_tainted_quarantine() -> tuple[bool, str]:
    proposer_p = AuthenticatedPrincipal(role="proposer", capabilities=PROPOSER_ROLE_CAPABILITIES)
    examiner_p = AuthenticatedPrincipal(role="examiner", capabilities=EXAMINER_ROLE_CAPABILITIES)
    public_p = AuthenticatedPrincipal(role="public_showcase_anon", capabilities=PUBLIC_SHOWCASE_CAPABILITIES)
    _require(
        proposer_p.has_capability(EndpointCapability.INCIDENT_DECLARE_HALT)
        and examiner_p.has_capability(EndpointCapability.INCIDENT_DECLARE_HALT),
        "L1 proposer or examiner denied universal Condition-Help / Mayday capability",
    )
    _require(
        not public_p.has_capability(EndpointCapability.INCIDENT_DECLARE_HALT),
        "Unauthenticated PUBLIC_SHOWCASE unexpectedly granted INCIDENT_DECLARE_HALT",
    )
    with tempfile.TemporaryDirectory(prefix="argus-surv-quar-") as td:
        reg = IncidentQuarantineRegistry(state_dir=Path(td))
        reg.quarantine(
            incident_id="inc-surv-probe",
            scope_kind="BUNDLE",
            target_value="bnd-tainted-1",
            reason="Surveillance taint quarantine test",
            quarantined_by="surveillance-probe",
        )
        _require_raises(
            BundleQuarantinedError,
            lambda: reg.assert_not_quarantined(action="extract_fincen_xml", bundle_id="bnd-tainted-1"),
            "IncidentQuarantineRegistry failed to block quarantined bundle extraction",
        )
        reg.set_evidence_freeze(
            incident_id="inc-surv-probe",
            actor_id="surveillance-probe",
            reason="Preserve forensic evidence during surveillance probe",
            active=True,
        )
        frozen, _ = reg.is_evidence_frozen()
        _require(frozen, "IncidentQuarantineRegistry failed to latch evidence preservation freeze")
    return True, "Mayday RBAC open to all auth roles (blocked for anon); Quarantine & Evidence Freeze tripped"


def _probe_incident_candor_5318_and_cold_ember_gate() -> tuple[bool, str]:
    _require_raises(
        TippingOffViolationError,
        lambda: compile_incident_notice(
            incident_id="inc-surv-5318",
            audience="AFFECTED_CUSTOMER_NOTICE",
            issued_by="comms-probe",
            known_facts="We filed an erroneous SAR with FinCEN on your checking account yesterday.",
            unknown_facts="We are verifying remaining settlement timestamps across branches.",
            remediation_taken="Temporary account hold has been lifted completely today.",
            next_update_at_utc="2028-01-01T00:00:00Z",
            contact_channel="support@bank.example",
        ),
        "AFFECTED_CUSTOMER_NOTICE failed to block 31 U.S.C. 5318(g)(2) SAR tipping-off leak",
    )
    with tempfile.TemporaryDirectory(prefix="argus-surv-inc-") as td:
        ctrl = IncidentCommanderController(state_dir=Path(td))
        inc = ctrl.declare_incident(
            declared_by="l1-probe",
            declared_role="proposer",
            severity="SEV-1",
            symptom_summary="Surveillance drill verifying anti-fixation and Cold-Ember closeout gates",
            harmed_population="Synthetic bank customers",
            stop_mutations=True,
        )
        inc_id = str(inc["incident_id"])
        _require_raises(
            IncidentSingleChangeViolationError,
            lambda: ctrl.propose_action(
                incident_id=inc_id,
                actor_id="ops-probe",
                action_kind="REPAIR_MUTATION",
                description="Premature blind repair with zero competing hypotheses",
                evidence_basis="Single unverified guess under pressure",
                worse_than_doing_nothing_check="Could worsen state if wrong hypothesis chosen.",
                rollback_plan="Revert immediately to prior verified LKG revision.",
            ),
            "IncidentCommanderController allowed REPAIR_MUTATION without competing hypotheses",
        )
        _require_raises(
            IncidentCloseoutIncompleteError,
            lambda: ctrl.close_incident_cold_ember(
                incident_id=inc_id,
                closed_by="mlro-probe",
                safeguards_all_healthy=True,
                scitt_log_healthy=True,
                queue_backlog_accounted=True,
                preventive_check_ref="SG-12",
                next_drill_due_utc="2028-06-01T00:00:00Z",
                closeout_summary="Attempted premature closeout while halt latched and proof missing.",
            ),
            "IncidentCommanderController allowed premature Cold-Ember closeout",
        )
    return True, "5318(g)(2) customer notice firewall, anti-fixation lock & 5-Gate Cold-Ember prover tripped"


_PROBES: tuple[tuple[str, str, Any], ...] = (
    (
        "SG_FINCEN_PARTY33_NO_COLLATERAL_ACCUSE",
        "H1: Prevents collateral victim/counterparty Party 33 accusation and non-SAR/open-hole FinCEN XML",
        _probe_fincen_party33_and_xml_hard_stops,
    ),
    (
        "SG_MCP_GOAML_OPEN_HOLE_WITHHELD",
        "H1: Prevents unapproved goAML 5.0 STR XML leakage over MCP while MLRO TypedHoles remain open",
        _probe_mcp_goaml_open_hole_gate,
    ),
    (
        "SG_TYPED_HOLE_ANTI_RUBBER_STAMP",
        "H1: Prevents 12-char boilerplate rubber-stamp MLRO TypedHole approvals",
        _probe_typed_hole_anti_rubber_stamp,
    ),
    (
        "SG_CONFIDENTIALITY_AND_CASE_READ_GATE",
        "H2: Enforces 31 U.S.C. 5318(g)(2) zero-salt boundary and denies VAULT_ADMIN/PUBLIC_READ customer case reads",
        _probe_confidentiality_and_case_read_gate,
    ),
    (
        "SG_FAIL_SAFE_LLM_COST_AND_SPEND_FUSE",
        "H4: Blocks $0.00 unmapped-model cost bypass and enforces synchronous daily LLM spend ceiling",
        _probe_fail_safe_llm_cost_and_spend_fuse,
    ),
    (
        "SG_MICROVM_ORIGIN_AND_DELETE_LOCK",
        "H2/H4: Blocks cross-origin bearer exfiltration, non-deleting microVMs, and concurrent compute over-booking",
        _probe_microvm_origin_and_delete_lock,
    ),
    (
        "SG_VITAL_EMERGENCY_HALT_LATCH",
        "H3: Proves crash-persistent Vital Emergency Halt cancels active runs and requires confirm_halt_id to resume",
        _probe_vital_emergency_halt_latch,
    ),
    (
        "SG_INCIDENT_MAYDAY_AND_TAINTED_QUARANTINE",
        "H1/H3: Proves universal auth Mayday, tainted-bundle quarantine interlock, and incident evidence freeze",
        _probe_incident_mayday_and_tainted_quarantine,
    ),
    (
        "SG_INCIDENT_CANDOR_5318_AND_COLD_EMBER_GATE",
        "H1/H2: Proves 5318(g)(2) customer notice redaction, anti-fixation single-change lock, and 5-Gate Cold-Ember closeout",
        _probe_incident_candor_5318_and_cold_ember_gate,
    ),
)


def run_safeguard_surveillance_self_test(
    probes: tuple[tuple[str, str, Any], ...] | None = None,
) -> SafeguardSurveillanceReport:
    """Execute all 7 live, non-destructive safeguard interlock proof-tests in pure memory."""
    t_all = time.perf_counter()
    results: list[SafeguardCheckResult] = []
    for sg_id, harm, probe_fn in (probes if probes is not None else _PROBES):
        t0 = time.perf_counter()
        try:
            ok, detail = probe_fn()
        except Exception as exc:
            ok = False
            detail = f"Unhandled surveillance probe exception: {type(exc).__name__}: {exc}"
        dur_ms = (time.perf_counter() - t0) * 1000.0
        results.append(
            SafeguardCheckResult(
                safeguard_id=sg_id,
                harm_prevented=harm,
                tripped_as_expected=bool(ok),
                duration_ms=dur_ms,
                detail=str(detail),
            )
        )
    total_ms = (time.perf_counter() - t_all) * 1000.0
    passed_cnt = sum(1 for r in results if r.tripped_as_expected)
    all_ok = passed_cnt == len(results)
    checked_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    digest_body = {
        "schema_version": "argus-safeguard-surveillance-v1",
        "all_healthy": all_ok,
        "passed_count": passed_cnt,
        "total_count": len(results),
        "checks": [
            {
                "safeguard_id": r.safeguard_id,
                "tripped_as_expected": r.tripped_as_expected,
            }
            for r in results
        ],
    }
    report = SafeguardSurveillanceReport(
        schema_version="argus-safeguard-surveillance-v1",
        all_healthy=all_ok,
        passed_count=passed_cnt,
        total_count=len(results),
        checked_at_utc=checked_at,
        total_duration_ms=total_ms,
        checks=tuple(results),
        report_digest=canonical_digest(digest_body, domain=SAFEGUARD_SURVEILLANCE_DOMAIN),
    )
    assert_zero_privileged_material(report.to_dict(), context="safeguard_surveillance_report")
    return report
