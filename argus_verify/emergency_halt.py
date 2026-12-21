"""Stratum-S0 Crash-Persistent Vital Emergency Halt Latch & Synchronous Daily Spend Circuit Breaker.

Implements two independent, zero-external-dependency safety interlocks inspired by:
  1. Railway Vital Signalling (`CENELEC EN 50129` SIL-4) & Nuclear Reactor Protection Systems
     (`IEEE Std 603`): an operator- or surveillance-triggered Emergency Halt that latches
     durably on disk (`_EMERGENCY_HALT_LATCH.json`), cancels all registered in-flight autonomous
     workers immediately, survives process crashes/restarts, and requires deliberate two-factor
     readback (`confirm_halt_id` + substantive non-boilerplate `reason`) to resume.
  2. Electronic Market Access Pre-Entry Credit Controls (`SEC Rule 15c3-5`): a synchronous,
     cross-process file-locked, exact-`Decimal` daily LLM spend circuit breaker
     (`_DAILY_LLM_SPEND_LEDGER.json`) enforcing `ARGUS_MAX_DAILY_LLM_SPEND_USD` BEFORE any
     outbound paid LLM socket opens — immune to async billing-alert lag and crash-reset loss.
"""
from __future__ import annotations

import os
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

from .canonical import (
    atomic_write_secret_bytes,
    canonical_digest,
    canonical_json,
    cross_process_file_lock,
    decimal_string,
    loads_strict_json,
    uuid7,
)
from .confidentiality import assert_zero_privileged_material
from .crypto import AnySigner, serialize_signature_envelope

EMERGENCY_HALT_STATE_DOMAIN: bytes = b"argus.emergency.halt.v1"
EMERGENCY_HALT_SIG_DOMAIN: bytes = b"argus.emergency.halt.sig.v1"
DAILY_SPEND_LEDGER_DOMAIN: bytes = b"argus.spend.ledger.v1"
INCIDENT_QUARANTINE_DOMAIN: bytes = b"argus.incident.quarantine.v1"
INCIDENT_QUARANTINE_SIG_DOMAIN: bytes = b"argus.incident.quarantine.sig.v1"

DEFAULT_MAX_DAILY_LLM_SPEND_USD: Decimal = Decimal("5.00")
_EMERGENCY_HALT_FILENAME: str = "_EMERGENCY_HALT_LATCH.json"
_EMERGENCY_HALT_LOCK_FILENAME: str = "_EMERGENCY_HALT_LATCH.lock"
_DAILY_SPEND_FILENAME: str = "_DAILY_LLM_SPEND_LEDGER.json"
_DAILY_SPEND_LOCK_FILENAME: str = "_DAILY_LLM_SPEND_LEDGER.lock"
_QUARANTINE_FILENAME: str = "_INCIDENT_QUARANTINE_REGISTRY.json"
_QUARANTINE_LOCK_FILENAME: str = "_INCIDENT_QUARANTINE_REGISTRY.lock"

QuarantineScopeKind = Literal["BUNDLE", "CASE", "COMPILER_KEY", "POLICY_DIGEST"]
_VALID_QUARANTINE_SCOPES: frozenset[str] = frozenset({"BUNDLE", "CASE", "COMPILER_KEY", "POLICY_DIGEST"})

_WORD_RE = re.compile(r"[A-Za-z]{2,}")
_BOILERPLATE_PHRASES: frozenset[str] = frozenset({
    "ok",
    "okay",
    "lgtm",
    "approved",
    "looks good",
    "looks good ok",
    "looks good to me",
    "approved ok",
    "resume",
    "resume now",
    "all good",
    "all good now",
    "test",
    "testing",
    "will monitor",
    "no issues",
    "fine",
})


class EmergencyHaltError(RuntimeError):
    """Raised fail-closed when the system-wide Vital Emergency Halt latch is active or misconfigured."""


class SpendCircuitBreakerError(RuntimeError):
    """Raised fail-closed before outbound LLM execution when daily spend limit would be exceeded."""


def validate_substantive_operator_rationale(
    rationale: str,
    *,
    field_label: str = "rationale",
    min_chars: int = 16,
    min_distinct_words: int = 3,
) -> str:
    """Reject empty, short, repeated-character, or boilerplate rubber-stamp rationales fail-closed."""
    if not isinstance(rationale, str):
        raise ValueError(f"{field_label} must be a non-empty string")
    clean = " ".join(rationale.strip().split())
    if len(clean) < min_chars:
        raise ValueError(
            f"{field_label} must be at least {min_chars} characters of substantive explanation (got {len(clean)})"
        )
    lowered = re.sub(r"[^a-z0-9\s]", "", clean.lower()).strip()
    if lowered in _BOILERPLATE_PHRASES:
        raise ValueError(
            f"{field_label} rejected as rubber-stamp boilerplate ({clean!r}); state concrete verification evidence"
        )
    # Reject single-character or tiny-alphabet padding like "aaaaaaaaaaaa" or "ok ok ok ok ok"
    alpha_chars = [ch for ch in clean.lower() if ch.isalpha()]
    if len(set(alpha_chars)) < 5:
        raise ValueError(
            f"{field_label} rejected due to low character entropy; provide genuine verification rationale"
        )
    distinct_words = {m.group(0).lower() for m in _WORD_RE.finditer(clean)}
    if len(distinct_words) < min_distinct_words:
        raise ValueError(
            f"{field_label} must contain at least {min_distinct_words} distinct substantive words "
            f"(got {len(distinct_words)})"
        )
    return clean


def resolve_max_daily_llm_spend_usd(explicit_usd: Decimal | str | float | None = None) -> Decimal:
    """Resolve `ARGUS_MAX_DAILY_LLM_SPEND_USD` fail-closed (default `$5.00/day` for `$100` budget)."""
    raw: Any = explicit_usd
    if raw is None:
        env_val = os.environ.get("ARGUS_MAX_DAILY_LLM_SPEND_USD")
        if env_val is None or not env_val.strip():
            return DEFAULT_MAX_DAILY_LLM_SPEND_USD
        raw = env_val.strip()
    try:
        dec = raw if isinstance(raw, Decimal) else Decimal(str(raw).strip())
    except (InvalidOperation, ValueError) as exc:
        raise SpendCircuitBreakerError(
            f"Invalid ARGUS_MAX_DAILY_LLM_SPEND_USD value {raw!r}; must be a finite non-negative Decimal"
        ) from exc
    if not dec.is_finite() or dec < Decimal("0"):
        raise SpendCircuitBreakerError(
            f"ARGUS_MAX_DAILY_LLM_SPEND_USD must be finite and >= 0 (got {dec})"
        )
    return dec


@dataclass(frozen=True)
class EmergencyHaltState:
    """Immutable snapshot of the system-wide Vital Emergency Halt latch."""

    halted: bool
    halt_id: str | None
    halted_at_utc: str | None
    halted_by: str | None
    reason: str | None
    source: str | None
    resumed_at_utc: str | None = None
    resumed_by: str | None = None
    resume_reason: str | None = None
    state_digest: str = ""
    signature: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": "argus-emergency-halt-v1",
            "halted": self.halted,
            "halt_id": self.halt_id,
            "halted_at_utc": self.halted_at_utc,
            "halted_by": self.halted_by,
            "reason": self.reason,
            "source": self.source,
            "resumed_at_utc": self.resumed_at_utc,
            "resumed_by": self.resumed_by,
            "resume_reason": self.resume_reason,
            "state_digest": self.state_digest,
        }
        if self.signature is not None:
            payload["signature"] = dict(self.signature)
        return payload


def _build_halt_state(
    *,
    halted: bool,
    halt_id: str | None,
    halted_at_utc: str | None,
    halted_by: str | None,
    reason: str | None,
    source: str | None,
    resumed_at_utc: str | None = None,
    resumed_by: str | None = None,
    resume_reason: str | None = None,
    signer: AnySigner | None = None,
) -> EmergencyHaltState:
    body: dict[str, Any] = {
        "schema_version": "argus-emergency-halt-v1",
        "halted": bool(halted),
        "halt_id": halt_id,
        "halted_at_utc": halted_at_utc,
        "halted_by": halted_by,
        "reason": reason,
        "source": source,
        "resumed_at_utc": resumed_at_utc,
        "resumed_by": resumed_by,
        "resume_reason": resume_reason,
    }
    assert_zero_privileged_material(body, context="emergency_halt_state")
    digest = canonical_digest(body, domain=EMERGENCY_HALT_STATE_DOMAIN)
    sig = serialize_signature_envelope(signer, EMERGENCY_HALT_SIG_DOMAIN, digest) if signer is not None else None
    return EmergencyHaltState(
        halted=bool(halted),
        halt_id=halt_id,
        halted_at_utc=halted_at_utc,
        halted_by=halted_by,
        reason=reason,
        source=source,
        resumed_at_utc=resumed_at_utc,
        resumed_by=resumed_by,
        resume_reason=resume_reason,
        state_digest=digest,
        signature=sig,
    )


class EmergencyHaltController:
    """Crash-persistent, cross-worker Vital Emergency Halt latch.

    When `state_dir` is provided, latch state is stored atomically in
    `<state_dir>/_EMERGENCY_HALT_LATCH.json` with `0o600` permissions and
    re-checked via O(1) `stat().st_mtime_ns` so multi-worker deployments
    and container restarts inherit an active halt immediately.

    If a persisted latch file exists on disk and is corrupted or unreadable,
    the controller FAILS CLOSED (treats the system as HALTED) rather than
    silently clearing the interlock.
    """

    def __init__(self, *, state_dir: Path | str | None = None) -> None:
        self._lock = threading.RLock()
        self._state_dir: Path | None = Path(state_dir) if state_dir is not None else None
        self._latch_path: Path | None = (
            (self._state_dir / _EMERGENCY_HALT_FILENAME) if self._state_dir is not None else None
        )
        self._lock_path: Path | None = (
            (self._state_dir / _EMERGENCY_HALT_LOCK_FILENAME) if self._state_dir is not None else None
        )
        self._last_mtime_ns: int = -1
        self._on_trip_callbacks: list[Callable[[EmergencyHaltState], None]] = []
        self._state: EmergencyHaltState = _build_halt_state(
            halted=False,
            halt_id=None,
            halted_at_utc=None,
            halted_by=None,
            reason=None,
            source=None,
        )
        if self._latch_path is not None:
            self._sync_from_disk_locked()

    def register_on_trip_callback(self, callback: Callable[[EmergencyHaltState], None]) -> None:
        """Register a callback invoked immediately whenever Emergency Halt trips (e.g., cancel active runs)."""
        with self._lock:
            if callback not in self._on_trip_callbacks:
                self._on_trip_callbacks.append(callback)

    def _parse_disk_state(self, raw_bytes: bytes) -> EmergencyHaltState:
        parsed = loads_strict_json(raw_bytes)
        if not isinstance(parsed, dict):
            raise EmergencyHaltError("Corrupted emergency halt latch JSON (expected object)")
        halted = parsed.get("halted")
        if not isinstance(halted, bool):
            raise EmergencyHaltError("Corrupted emergency halt latch JSON (invalid 'halted' flag)")
        body: dict[str, Any] = {
            "schema_version": str(parsed.get("schema_version") or "argus-emergency-halt-v1"),
            "halted": halted,
            "halt_id": parsed.get("halt_id"),
            "halted_at_utc": parsed.get("halted_at_utc"),
            "halted_by": parsed.get("halted_by"),
            "reason": parsed.get("reason"),
            "source": parsed.get("source"),
            "resumed_at_utc": parsed.get("resumed_at_utc"),
            "resumed_by": parsed.get("resumed_by"),
            "resume_reason": parsed.get("resume_reason"),
        }
        expected_digest = canonical_digest(body, domain=EMERGENCY_HALT_STATE_DOMAIN)
        recorded_digest = str(parsed.get("state_digest") or "")
        if recorded_digest and recorded_digest != expected_digest:
            raise EmergencyHaltError("Tampered emergency halt latch digest mismatch on disk")
        sig = parsed.get("signature")
        sig_dict: dict[str, str] | None = (
            {str(k): str(v) for k, v in sig.items()} if isinstance(sig, dict) else None
        )
        return EmergencyHaltState(
            halted=halted,
            halt_id=str(body["halt_id"]) if body["halt_id"] is not None else None,
            halted_at_utc=str(body["halted_at_utc"]) if body["halted_at_utc"] is not None else None,
            halted_by=str(body["halted_by"]) if body["halted_by"] is not None else None,
            reason=str(body["reason"]) if body["reason"] is not None else None,
            source=str(body["source"]) if body["source"] is not None else None,
            resumed_at_utc=str(body["resumed_at_utc"]) if body["resumed_at_utc"] is not None else None,
            resumed_by=str(body["resumed_by"]) if body["resumed_by"] is not None else None,
            resume_reason=str(body["resume_reason"]) if body["resume_reason"] is not None else None,
            state_digest=expected_digest,
            signature=sig_dict,
        )

    def _sync_from_disk_locked(self) -> None:
        if self._latch_path is None:
            return
        try:
            st = self._latch_path.stat()
        except FileNotFoundError:
            self._last_mtime_ns = -1
            return
        except OSError as exc:
            # Fail closed if latch state cannot be stat'd
            self._state = _build_halt_state(
                halted=True,
                halt_id=self._state.halt_id or f"corrupt-{uuid7()}",
                halted_at_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                halted_by="system_fail_closed",
                reason=f"Emergency halt latch unreadable on disk ({type(exc).__name__}); failing closed.",
                source="LATCH_DISK_ERROR_FAIL_CLOSED",
            )
            return

        if st.st_mtime_ns == self._last_mtime_ns:
            return

        try:
            raw = self._latch_path.read_bytes()
            self._state = self._parse_disk_state(raw)
            self._last_mtime_ns = st.st_mtime_ns
        except Exception as exc:
            # Fail closed on corrupted or tampered latch file
            self._state = _build_halt_state(
                halted=True,
                halt_id=self._state.halt_id or f"corrupt-{uuid7()}",
                halted_at_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                halted_by="system_fail_closed",
                reason=f"Emergency halt latch corrupted or tampered on disk ({type(exc).__name__}); failing closed.",
                source="LATCH_CORRUPT_FAIL_CLOSED",
            )
            self._last_mtime_ns = st.st_mtime_ns

    def _persist_locked(self, state: EmergencyHaltState) -> None:
        if self._latch_path is None or self._lock_path is None:
            return
        payload_bytes = canonical_json(state.to_dict())
        with cross_process_file_lock(self._lock_path):
            atomic_write_secret_bytes(self._latch_path, payload_bytes)
            try:
                self._last_mtime_ns = self._latch_path.stat().st_mtime_ns
            except OSError:
                self._last_mtime_ns = -1

    def get_state(self) -> EmergencyHaltState:
        """Return the current Vital Emergency Halt state (synced from disk in O(1))."""
        with self._lock:
            self._sync_from_disk_locked()
            return self._state

    @property
    def is_halted(self) -> bool:
        return self.get_state().halted

    def assert_not_halted(self, *, action: str = "operation") -> None:
        """Raise `EmergencyHaltError` fail-closed if the Emergency Halt latch is active."""
        st = self.get_state()
        if st.halted:
            raise EmergencyHaltError(
                f"SYSTEM_EMERGENCY_HALT_ACTIVE: blocked '{action}' "
                f"(halt_id={st.halt_id}, source={st.source}, reason={st.reason})"
            )

    def trip(
        self,
        *,
        halted_by: str,
        reason: str,
        source: str = "OPERATOR_MANUAL",
        signer: AnySigner | None = None,
    ) -> EmergencyHaltState:
        """Trip the Vital Emergency Halt latch immediately and cancel all registered in-flight workers.

        Never requires a long essay to STOP (stopping at 3 a.m. must be fast and frictionless);
        only requires a non-empty actor and reason (`>= 4` chars).
        """
        actor = str(halted_by).strip()
        if not actor:
            raise ValueError("halted_by must be a non-empty operator or subsystem identifier")
        clean_reason = " ".join(str(reason).strip().split())
        if len(clean_reason) < 4:
            raise ValueError("Emergency halt reason must be at least 4 characters")
        clean_source = str(source).strip().upper() or "OPERATOR_MANUAL"
        now_utc = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._sync_from_disk_locked()
            # Keep existing halt_id if already halted from the same incident unless a fresh incident trips
            halt_id = f"halt-{uuid7()}"
            new_state = _build_halt_state(
                halted=True,
                halt_id=halt_id,
                halted_at_utc=now_utc,
                halted_by=actor,
                reason=clean_reason,
                source=clean_source,
                signer=signer,
            )
            self._state = new_state
            self._persist_locked(new_state)
            callbacks = list(self._on_trip_callbacks)
        for cb in callbacks:
            try:
                cb(new_state)
            except Exception:
                # Never allow a callback exception to unlatch an emergency halt
                continue
        return new_state

    def resume(
        self,
        *,
        resumed_by: str,
        reason: str,
        confirm_halt_id: str,
        signer: AnySigner | None = None,
    ) -> EmergencyHaltState:
        """Deliberately clear an active Vital Emergency Halt latch with two-factor readback.

        Requires exact `confirm_halt_id` matching the active `halt_id` and a substantive
        operator rationale (`>= 16` chars, `>= 3` distinct words, non-boilerplate).
        """
        actor = str(resumed_by).strip()
        if not actor:
            raise ValueError("resumed_by must be a non-empty operator identifier")
        clean_reason = validate_substantive_operator_rationale(
            reason,
            field_label="resume_reason",
            min_chars=16,
            min_distinct_words=3,
        )
        clean_confirm = str(confirm_halt_id).strip()
        now_utc = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._sync_from_disk_locked()
            cur = self._state
            if not cur.halted:
                return cur
            if not clean_confirm or clean_confirm != (cur.halt_id or ""):
                raise EmergencyHaltError(
                    f"EMERGENCY_RESUME_CONFIRM_MISMATCH: confirm_halt_id={clean_confirm!r} "
                    f"does not match active halt_id={cur.halt_id!r}"
                )
            new_state = _build_halt_state(
                halted=False,
                halt_id=cur.halt_id,
                halted_at_utc=cur.halted_at_utc,
                halted_by=cur.halted_by,
                reason=cur.reason,
                source=cur.source,
                resumed_at_utc=now_utc,
                resumed_by=actor,
                resume_reason=clean_reason,
                signer=signer,
            )
            self._state = new_state
            self._persist_locked(new_state)
            return new_state


@dataclass(frozen=True)
class DailySpendSnapshot:
    """Point-in-time exact-Decimal status of the synchronous Daily LLM Spend Circuit Breaker."""

    utc_date: str
    max_daily_usd: str
    spent_today_usd: str
    active_reserved_usd: str
    remaining_usd: str
    call_count: int
    tripped: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "utc_date": self.utc_date,
            "max_daily_usd": self.max_daily_usd,
            "spent_today_usd": self.spent_today_usd,
            "active_reserved_usd": self.active_reserved_usd,
            "remaining_usd": self.remaining_usd,
            "call_count": self.call_count,
            "tripped": self.tripped,
        }


class DailySpendCircuitBreaker:
    """Synchronous pre-call SEC Rule 15c3-5 Daily LLM Spend Circuit Breaker.

    Tracks both settled USD spend (persisted atomically per UTC day on disk when `state_dir`
    is set) and in-flight worst-case reservations (`active_reserved_usd`) under lock so
    concurrent requests cannot race past `max_daily_usd`.
    """

    def __init__(
        self,
        *,
        max_daily_usd: Decimal | str | float | None = None,
        state_dir: Path | str | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._max_daily_usd: Decimal = resolve_max_daily_llm_spend_usd(max_daily_usd)
        self._state_dir: Path | None = Path(state_dir) if state_dir is not None else None
        self._ledger_path: Path | None = (
            (self._state_dir / _DAILY_SPEND_FILENAME) if self._state_dir is not None else None
        )
        self._lock_path: Path | None = (
            (self._state_dir / _DAILY_SPEND_LOCK_FILENAME) if self._state_dir is not None else None
        )
        self._utc_date: str = self._today_utc()
        self._spent_today_usd: Decimal = Decimal("0")
        self._active_reserved_usd: Decimal = Decimal("0")
        self._call_count: int = 0
        if self._ledger_path is not None:
            self._load_locked()

    @staticmethod
    def _today_utc() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d")

    @property
    def max_daily_usd(self) -> Decimal:
        return self._max_daily_usd

    def _roll_day_locked(self) -> None:
        today = self._today_utc()
        if today != self._utc_date:
            self._utc_date = today
            self._spent_today_usd = Decimal("0")
            self._call_count = 0

    def _load_locked(self) -> None:
        self._roll_day_locked()
        if self._ledger_path is None or not self._ledger_path.is_file():
            return
        try:
            parsed = loads_strict_json(self._ledger_path.read_bytes())
            if not isinstance(parsed, dict):
                raise SpendCircuitBreakerError("Corrupted daily spend ledger (expected JSON object)")
            stored_date = str(parsed.get("utc_date") or "")
            if stored_date != self._utc_date:
                self._spent_today_usd = Decimal("0")
                self._call_count = 0
                return
            spent_raw = str(parsed.get("spent_today_usd") or "0")
            spent_dec = Decimal(spent_raw)
            if not spent_dec.is_finite() or spent_dec < Decimal("0"):
                raise SpendCircuitBreakerError("Corrupted negative or non-finite daily spend on disk")
            self._spent_today_usd = spent_dec
            self._call_count = max(0, int(parsed.get("call_count") or 0))
        except SpendCircuitBreakerError:
            raise
        except Exception as exc:
            # Fail closed: if persisted spend ledger is corrupted, block new paid calls
            self._spent_today_usd = self._max_daily_usd
            raise SpendCircuitBreakerError(
                f"Daily LLM spend ledger unreadable/corrupted on disk ({type(exc).__name__}); failing closed"
            ) from exc

    def _persist_locked(self) -> None:
        if self._ledger_path is None:
            return
        payload = {
            "schema_version": "argus-daily-spend-ledger-v1",
            "utc_date": self._utc_date,
            "max_daily_usd": decimal_string(self._max_daily_usd),
            "spent_today_usd": decimal_string(self._spent_today_usd),
            "call_count": self._call_count,
        }
        payload["ledger_digest"] = canonical_digest(payload, domain=DAILY_SPEND_LEDGER_DOMAIN)
        atomic_write_secret_bytes(self._ledger_path, canonical_json(payload))

    def snapshot(self) -> DailySpendSnapshot:
        """Return exact current daily LLM spend and remaining ceiling."""
        with self._lock:
            if self._lock_path is not None:
                with cross_process_file_lock(self._lock_path):
                    self._load_locked()
                    return self._build_snapshot_locked()
            self._roll_day_locked()
            return self._build_snapshot_locked()

    def _build_snapshot_locked(self) -> DailySpendSnapshot:
        committed = self._spent_today_usd + self._active_reserved_usd
        remaining = max(Decimal("0"), self._max_daily_usd - committed)
        return DailySpendSnapshot(
            utc_date=self._utc_date,
            max_daily_usd=decimal_string(self._max_daily_usd),
            spent_today_usd=decimal_string(self._spent_today_usd),
            active_reserved_usd=decimal_string(self._active_reserved_usd),
            remaining_usd=decimal_string(remaining),
            call_count=self._call_count,
            tripped=committed >= self._max_daily_usd,
        )

    def reserve_before_call(self, estimated_worst_case_usd: Decimal, *, label: str = "llm_call") -> Decimal:
        """Synchronously reserve worst-case USD spend BEFORE an outbound LLM call; fail closed on breach."""
        if not isinstance(estimated_worst_case_usd, Decimal) or not estimated_worst_case_usd.is_finite():
            raise SpendCircuitBreakerError(
                f"Invalid estimated_worst_case_usd for '{label}': {estimated_worst_case_usd!r}"
            )
        if estimated_worst_case_usd < Decimal("0"):
            raise SpendCircuitBreakerError(
                f"Negative estimated_worst_case_usd rejected for '{label}': {estimated_worst_case_usd}"
            )
        with self._lock:
            if self._lock_path is not None:
                with cross_process_file_lock(self._lock_path):
                    self._load_locked()
                    return self._reserve_inner_locked(estimated_worst_case_usd, label=label)
            self._roll_day_locked()
            return self._reserve_inner_locked(estimated_worst_case_usd, label=label)

    def _reserve_inner_locked(self, est_usd: Decimal, *, label: str) -> Decimal:
        projected = self._spent_today_usd + self._active_reserved_usd + est_usd
        if projected > self._max_daily_usd:
            raise SpendCircuitBreakerError(
                f"DAILY_LLM_SPEND_CAP_EXCEEDED: '{label}' requires ${decimal_string(est_usd)} USD "
                f"(spent_today=${decimal_string(self._spent_today_usd)}, "
                f"active_reserved=${decimal_string(self._active_reserved_usd)}, "
                f"max_daily_usd=${decimal_string(self._max_daily_usd)})"
            )
        self._active_reserved_usd += est_usd
        return est_usd

    def settle_after_call(self, reserved_usd: Decimal, actual_usd: Decimal) -> DailySpendSnapshot:
        """Release `reserved_usd` and atomically record `actual_usd` to the daily spend ledger."""
        if not isinstance(reserved_usd, Decimal) or not reserved_usd.is_finite() or reserved_usd < Decimal("0"):
            raise SpendCircuitBreakerError(f"Invalid reserved_usd: {reserved_usd!r}")
        if not isinstance(actual_usd, Decimal) or not actual_usd.is_finite() or actual_usd < Decimal("0"):
            raise SpendCircuitBreakerError(f"Invalid actual_usd: {actual_usd!r}")
        with self._lock:
            if self._lock_path is not None:
                with cross_process_file_lock(self._lock_path):
                    self._load_locked()
                    return self._settle_inner_locked(reserved_usd, actual_usd)
            self._roll_day_locked()
            return self._settle_inner_locked(reserved_usd, actual_usd)

    def _settle_inner_locked(self, reserved_usd: Decimal, actual_usd: Decimal) -> DailySpendSnapshot:
        self._active_reserved_usd = max(Decimal("0"), self._active_reserved_usd - reserved_usd)
        if actual_usd > Decimal("0"):
            self._spent_today_usd += actual_usd
            self._call_count += 1
        self._persist_locked()
        return self._build_snapshot_locked()


class BundleQuarantinedError(RuntimeError):
    """Raised fail-closed when a bundle, case, signer key, or policy digest is quarantined by an incident."""


@dataclass(frozen=True)
class QuarantineEntry:
    """Immutable incident quarantine record blocking regulatory XML extraction & disclosure."""

    entry_id: str
    incident_id: str
    scope_kind: QuarantineScopeKind
    target_value: str
    reason: str
    quarantined_by: str
    quarantined_at_utc: str
    status: Literal["ACTIVE", "REMEDIATED"] = "ACTIVE"
    remediation_bundle_id: str | None = None
    remediation_cert_digest: str | None = None
    remediated_by: str | None = None
    remediated_at_utc: str | None = None
    remediation_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "incident_id": self.incident_id,
            "scope_kind": self.scope_kind,
            "target_value": self.target_value,
            "reason": self.reason,
            "quarantined_by": self.quarantined_by,
            "quarantined_at_utc": self.quarantined_at_utc,
            "status": self.status,
            "remediation_bundle_id": self.remediation_bundle_id,
            "remediation_cert_digest": self.remediation_cert_digest,
            "remediated_by": self.remediated_by,
            "remediated_at_utc": self.remediated_at_utc,
            "remediation_reason": self.remediation_reason,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QuarantineEntry:
        scope_raw = str(raw.get("scope_kind") or "").strip().upper()
        if scope_raw not in _VALID_QUARANTINE_SCOPES:
            raise BundleQuarantinedError(f"Corrupted quarantine entry scope_kind: {scope_raw!r}")
        status_raw = str(raw.get("status") or "ACTIVE").strip().upper()
        if status_raw not in ("ACTIVE", "REMEDIATED"):
            raise BundleQuarantinedError(f"Corrupted quarantine entry status: {status_raw!r}")
        scope_typed: QuarantineScopeKind = scope_raw  # type: ignore[assignment]
        status_typed: Literal["ACTIVE", "REMEDIATED"] = status_raw  # type: ignore[assignment]
        return cls(
            entry_id=str(raw.get("entry_id") or ""),
            incident_id=str(raw.get("incident_id") or ""),
            scope_kind=scope_typed,
            target_value=str(raw.get("target_value") or ""),
            reason=str(raw.get("reason") or ""),
            quarantined_by=str(raw.get("quarantined_by") or ""),
            quarantined_at_utc=str(raw.get("quarantined_at_utc") or ""),
            status=status_typed,
            remediation_bundle_id=(
                str(raw["remediation_bundle_id"]) if raw.get("remediation_bundle_id") is not None else None
            ),
            remediation_cert_digest=(
                str(raw["remediation_cert_digest"]) if raw.get("remediation_cert_digest") is not None else None
            ),
            remediated_by=str(raw["remediated_by"]) if raw.get("remediated_by") is not None else None,
            remediated_at_utc=str(raw["remediated_at_utc"]) if raw.get("remediated_at_utc") is not None else None,
            remediation_reason=str(raw["remediation_reason"]) if raw.get("remediation_reason") is not None else None,
        )


class IncidentQuarantineRegistry:
    """Stratum-S0 crash-persistent tainted-bundle Quarantine & Evidence-Freeze Interlock (`SG-11`).

    Persisted atomically in `<state_dir>/_INCIDENT_QUARANTINE_REGISTRY.json` (`0o600`), synced
    across workers via `st_mtime_ns`. Fails CLOSED (blocks extractions & vault shredding) if the
    registry file on disk is corrupted or tampered.
    """

    def __init__(self, *, state_dir: Path | str | None = None) -> None:
        self._lock = threading.RLock()
        self._state_dir: Path | None = Path(state_dir) if state_dir is not None else None
        self._registry_path: Path | None = (
            (self._state_dir / _QUARANTINE_FILENAME) if self._state_dir is not None else None
        )
        self._lock_path: Path | None = (
            (self._state_dir / _QUARANTINE_LOCK_FILENAME) if self._state_dir is not None else None
        )
        self._last_mtime_ns: int = -1
        self._entries: list[QuarantineEntry] = []
        self._evidence_freezes: dict[str, dict[str, str]] = {}
        self._corrupted_error: str | None = None
        self._registry_digest: str = ""
        self._signature: dict[str, str] | None = None
        if self._registry_path is not None:
            self._sync_from_disk_locked()

    @property
    def registry_path(self) -> Path | None:
        return self._registry_path

    def _compute_body(self) -> dict[str, Any]:
        return {
            "schema_version": "argus-incident-quarantine-v1",
            "entries": [e.to_dict() for e in self._entries],
            "active_evidence_freezes": {k: dict(self._evidence_freezes[k]) for k in sorted(self._evidence_freezes)},
        }

    def _sync_from_disk_locked(self) -> None:
        if self._registry_path is None:
            return
        try:
            st = self._registry_path.stat()
        except FileNotFoundError:
            self._last_mtime_ns = -1
            self._corrupted_error = None
            return
        except OSError as exc:
            self._corrupted_error = f"Quarantine registry unreadable on disk ({type(exc).__name__})"
            return

        if st.st_mtime_ns == self._last_mtime_ns:
            return

        try:
            parsed = loads_strict_json(self._registry_path.read_bytes())
            if not isinstance(parsed, dict) or parsed.get("schema_version") != "argus-incident-quarantine-v1":
                raise BundleQuarantinedError("Invalid incident quarantine registry schema")
            raw_entries = parsed.get("entries")
            raw_freezes = parsed.get("active_evidence_freezes")
            if not isinstance(raw_entries, list) or not isinstance(raw_freezes, dict):
                raise BundleQuarantinedError("Corrupted entries or freezes in quarantine registry")
            entries = [QuarantineEntry.from_dict(dict(item)) for item in raw_entries if isinstance(item, dict)]
            if len(entries) != len(raw_entries):
                raise BundleQuarantinedError("Malformed entry object in quarantine registry")
            freezes: dict[str, dict[str, str]] = {}
            for inc_id, info in raw_freezes.items():
                if not isinstance(info, dict):
                    raise BundleQuarantinedError("Malformed evidence freeze record in quarantine registry")
                freezes[str(inc_id)] = {str(k): str(v) for k, v in info.items()}
            body = {
                "schema_version": "argus-incident-quarantine-v1",
                "entries": [e.to_dict() for e in entries],
                "active_evidence_freezes": {k: dict(freezes[k]) for k in sorted(freezes)},
            }
            expected_digest = canonical_digest(body, domain=INCIDENT_QUARANTINE_DOMAIN)
            recorded_digest = str(parsed.get("registry_digest") or "")
            if recorded_digest and recorded_digest != expected_digest:
                raise BundleQuarantinedError("Tampered incident quarantine registry digest mismatch on disk")
            self._entries = entries
            self._evidence_freezes = freezes
            self._registry_digest = expected_digest
            raw_sig = parsed.get("signature")
            self._signature = {str(k): str(v) for k, v in raw_sig.items()} if isinstance(raw_sig, dict) else None
            self._corrupted_error = None
            self._last_mtime_ns = st.st_mtime_ns
        except Exception as exc:
            self._corrupted_error = f"Quarantine registry corrupted or tampered ({type(exc).__name__}: {exc})"
            self._last_mtime_ns = st.st_mtime_ns

    def _persist_locked(self, *, signer: AnySigner | None = None) -> None:
        body = self._compute_body()
        assert_zero_privileged_material(body, context="incident_quarantine_registry")
        digest = canonical_digest(body, domain=INCIDENT_QUARANTINE_DOMAIN)
        sig = serialize_signature_envelope(signer, INCIDENT_QUARANTINE_SIG_DOMAIN, digest) if signer is not None else None
        self._registry_digest = digest
        self._signature = sig
        if self._registry_path is None or self._lock_path is None:
            return
        doc: dict[str, Any] = {**body, "registry_digest": digest}
        if sig is not None:
            doc["signature"] = sig
        with cross_process_file_lock(self._lock_path):
            atomic_write_secret_bytes(self._registry_path, canonical_json(doc), fsync=True)
            try:
                self._last_mtime_ns = self._registry_path.stat().st_mtime_ns
            except OSError:
                self._last_mtime_ns = -1

    def set_evidence_freeze(
        self,
        *,
        incident_id: str,
        actor_id: str,
        reason: str,
        active: bool = True,
        signer: AnySigner | None = None,
    ) -> dict[str, Any]:
        """Latch or release an incident forensic evidence-preservation freeze (blocks vault shredding)."""
        inc = str(incident_id).strip()
        actor = str(actor_id).strip()
        clean_reason = " ".join(str(reason).strip().split())
        if not inc or not actor or len(clean_reason) < 4:
            raise ValueError("incident_id, actor_id, and reason (>= 4 chars) are required")
        now_utc = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._sync_from_disk_locked()
            if self._corrupted_error is not None:
                raise BundleQuarantinedError(self._corrupted_error)
            if active:
                self._evidence_freezes[inc] = {
                    "incident_id": inc,
                    "frozen_by": actor,
                    "frozen_at_utc": now_utc,
                    "reason": clean_reason,
                }
            else:
                self._evidence_freezes.pop(inc, None)
            self._persist_locked(signer=signer)
            return self.snapshot()

    def is_evidence_frozen(self) -> tuple[bool, str | None]:
        """Return `(frozen, detail)` failing closed if registry is corrupted or any incident freeze is active."""
        with self._lock:
            self._sync_from_disk_locked()
            if self._corrupted_error is not None:
                return True, self._corrupted_error
            if self._evidence_freezes:
                inc_ids = ", ".join(sorted(self._evidence_freezes))
                return True, f"active incident evidence freeze(s): {inc_ids}"
            return False, None

    def quarantine(
        self,
        *,
        incident_id: str,
        scope_kind: QuarantineScopeKind,
        target_value: str,
        reason: str,
        quarantined_by: str,
        signer: AnySigner | None = None,
    ) -> QuarantineEntry:
        """Atomically quarantine a bundle, case, compiler key, or policy digest during an incident."""
        inc = str(incident_id).strip()
        target = str(target_value).strip()
        actor = str(quarantined_by).strip()
        clean_reason = " ".join(str(reason).strip().split())
        if scope_kind not in _VALID_QUARANTINE_SCOPES:
            raise ValueError(f"Unsupported quarantine scope_kind: {scope_kind!r}")
        if not inc or not target or not actor or len(clean_reason) < 4:
            raise ValueError("incident_id, target_value, quarantined_by, and reason (>= 4 chars) are required")
        now_utc = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._sync_from_disk_locked()
            if self._corrupted_error is not None:
                raise BundleQuarantinedError(self._corrupted_error)
            for existing in self._entries:
                if (
                    existing.status == "ACTIVE"
                    and existing.incident_id == inc
                    and existing.scope_kind == scope_kind
                    and existing.target_value == target
                ):
                    return existing
            entry = QuarantineEntry(
                entry_id=f"quar-{uuid7()}",
                incident_id=inc,
                scope_kind=scope_kind,
                target_value=target,
                reason=clean_reason,
                quarantined_by=actor,
                quarantined_at_utc=now_utc,
                status="ACTIVE",
            )
            self._entries.append(entry)
            self._persist_locked(signer=signer)
            return entry

    def mark_remediated(
        self,
        *,
        entry_id: str,
        remediated_by: str,
        remediation_reason: str,
        remediation_bundle_id: str | None = None,
        remediation_cert_digest: str | None = None,
        signer: AnySigner | None = None,
    ) -> QuarantineEntry:
        """Transition an ACTIVE quarantine entry to REMEDIATED only with concrete proof & substantive rationale."""
        actor = str(remediated_by).strip()
        if not actor:
            raise ValueError("remediated_by must be non-empty")
        clean_reason = validate_substantive_operator_rationale(
            remediation_reason,
            field_label="remediation_reason",
            min_chars=16,
            min_distinct_words=3,
        )
        rep_bid = str(remediation_bundle_id).strip() if remediation_bundle_id else None
        rep_dig = str(remediation_cert_digest).strip() if remediation_cert_digest else None
        if not rep_bid and not rep_dig:
            raise ValueError(
                "Quarantine remediation requires concrete remediation_bundle_id or remediation_cert_digest proof"
            )
        now_utc = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._sync_from_disk_locked()
            if self._corrupted_error is not None:
                raise BundleQuarantinedError(self._corrupted_error)
            for idx, entry in enumerate(self._entries):
                if entry.entry_id == entry_id:
                    updated = QuarantineEntry(
                        entry_id=entry.entry_id,
                        incident_id=entry.incident_id,
                        scope_kind=entry.scope_kind,
                        target_value=entry.target_value,
                        reason=entry.reason,
                        quarantined_by=entry.quarantined_by,
                        quarantined_at_utc=entry.quarantined_at_utc,
                        status="REMEDIATED",
                        remediation_bundle_id=rep_bid,
                        remediation_cert_digest=rep_dig,
                        remediated_by=actor,
                        remediated_at_utc=now_utc,
                        remediation_reason=clean_reason,
                    )
                    self._entries[idx] = updated
                    self._persist_locked(signer=signer)
                    return updated
            raise KeyError(f"Quarantine entry not found: {entry_id!r}")

    def find_active_match(
        self,
        *,
        bundle_id: str | None = None,
        case_id: str | None = None,
        compiler_key_id: str | None = None,
        policy_digest: str | None = None,
    ) -> QuarantineEntry | None:
        """Return the first ACTIVE quarantine entry matching any supplied artifact attribute."""
        with self._lock:
            self._sync_from_disk_locked()
            if self._corrupted_error is not None:
                raise BundleQuarantinedError(self._corrupted_error)
            checks: tuple[tuple[QuarantineScopeKind, str | None], ...] = (
                ("BUNDLE", bundle_id),
                ("CASE", case_id),
                ("COMPILER_KEY", compiler_key_id),
                ("POLICY_DIGEST", policy_digest),
            )
            for entry in self._entries:
                if entry.status != "ACTIVE":
                    continue
                for scope_k, val in checks:
                    if val is not None and entry.scope_kind == scope_k and entry.target_value == str(val):
                        return entry
            return None

    def assert_not_quarantined(
        self,
        *,
        action: str = "operation",
        bundle_id: str | None = None,
        case_id: str | None = None,
        compiler_key_id: str | None = None,
        policy_digest: str | None = None,
    ) -> None:
        """Fail closed with `BundleQuarantinedError` if the artifact is quarantined or registry is corrupted."""
        hit = self.find_active_match(
            bundle_id=bundle_id,
            case_id=case_id,
            compiler_key_id=compiler_key_id,
            policy_digest=policy_digest,
        )
        if hit is not None:
            raise BundleQuarantinedError(
                f"BUNDLE_QUARANTINED_BY_INCIDENT: blocked '{action}' by entry {hit.entry_id} "
                f"(incident_id={hit.incident_id}, scope={hit.scope_kind}:{hit.target_value}, reason={hit.reason})"
            )

    def active_entries(self, *, incident_id: str | None = None) -> tuple[QuarantineEntry, ...]:
        with self._lock:
            self._sync_from_disk_locked()
            if self._corrupted_error is not None:
                raise BundleQuarantinedError(self._corrupted_error)
            return tuple(
                e
                for e in self._entries
                if e.status == "ACTIVE" and (incident_id is None or e.incident_id == incident_id)
            )

    def all_entries(self, *, incident_id: str | None = None) -> tuple[QuarantineEntry, ...]:
        with self._lock:
            self._sync_from_disk_locked()
            if self._corrupted_error is not None:
                raise BundleQuarantinedError(self._corrupted_error)
            return tuple(
                e for e in self._entries if incident_id is None or e.incident_id == incident_id
            )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._sync_from_disk_locked()
            active = [e.to_dict() for e in self._entries if e.status == "ACTIVE"]
            remediated = [e.to_dict() for e in self._entries if e.status == "REMEDIATED"]
            return {
                "schema_version": "argus-incident-quarantine-v1",
                "corrupted": self._corrupted_error is not None,
                "corrupted_error": self._corrupted_error,
                "active_quarantine_count": len(active),
                "remediated_quarantine_count": len(remediated),
                "active_evidence_freeze_count": len(self._evidence_freezes),
                "active_evidence_freezes": {k: dict(self._evidence_freezes[k]) for k in sorted(self._evidence_freezes)},
                "active_entries": active,
                "remediated_entries": remediated,
                "registry_digest": self._registry_digest,
            }


def check_enclave_evidence_freeze_or_halt(enclave_subdir: Path | str | None) -> str | None:
    """Inspect `enclave_subdir` and sibling `bundles/` for an active Emergency Halt or Incident Evidence Freeze.

    Returns a non-None blocking reason if any halt or evidence freeze is latched (or latch/registry is corrupted).
    """
    if enclave_subdir is None:
        return None
    base = Path(enclave_subdir)
    candidate_dirs: list[Path] = [base]
    if base.parent != base and base.parent.is_dir():
        candidate_dirs.append(base.parent)
    sibling_bundles = base.parent / "bundles"
    if sibling_bundles != base and sibling_bundles.is_dir():
        candidate_dirs.append(sibling_bundles)
    for d in candidate_dirs:
        if (d / _EMERGENCY_HALT_FILENAME).exists():
            halt_st = EmergencyHaltController(state_dir=d).get_state()
            if halt_st.halted:
                return f"EmergencyHalt active (halt_id={halt_st.halt_id}, source={halt_st.source})"
        if (d / _QUARANTINE_FILENAME).exists():
            frozen, detail = IncidentQuarantineRegistry(state_dir=d).is_evidence_frozen()
            if frozen:
                return detail or "Incident evidence preservation freeze active"
    return None
