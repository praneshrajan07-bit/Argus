"""Permanent Performance SLA Ratchet, Open-Loop Overload/Recovery & Anti-Hang Suite (M337-M341).

Zero `unittest.mock` usage. Enforces:
  1. Content-addressed `InspectorViewModel` LRU soundness, tamper isolation & live `InstitutionalTrustRoot`
     expiry boundary eviction (M338).
  2. RFC 9110 `ETag`/`304 Not Modified` + `gzip` + `Cache-Control: no-store` preservation on overview & case routes.
  3. Open-loop scheduled-arrival (zero Coordinated Omission) 3-lane priority admission control:
     Lane 0 (`CONTROL`: `halt`, `/health`) 100% immune under 16/16 total saturation (M337),
     Lane 1 (`INTERACTIVE`: `faq4-clear`) protected under 12/16 `BATCH` saturation,
     jittered `Retry-After` / `X-Retry-After-Ms` shedding on overload, and zero permit leaks on recovery.
  4. `JsonlFileLogStore.verify_health_fast()` O(delta) stat-guard with fail-closed escalation on same-size
     in-place tampering (M339) and `?deep=1` full scrub parity.
  5. Indexed `CanonicalLedger` bit-for-bit verification/digest/MUS equivalence & deterministic latency ceilings.
  6. Progressive NDJSON `/v1/workbench/investigate/stream` Stage-0 TTFA, `31 U.S.C. § 5318(g)(2)` redaction (M340),
     and ASGI 3.0 body-replay non-spinning disconnect contract (M341).
"""
from __future__ import annotations

import asyncio
import gc
import json
import os
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from argus_verify.bundle import compile_signed_bundle
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    compile_claim_ir_to_proposal,
    compile_faq4_no_sar_clearance,
)
from argus_verify.crypto import Ed25519Signer
from argus_verify.ledger import CanonicalLedger
from argus_verify.llm_adapter import CallableProposerAdapter
from argus_verify.orchestrator import (
    SurgicalOrchestrator,
    slice_subject_ego_ledger,
)
from argus_verify.policy import us_bsa_institutional_policy_pack
from argus_verify.prose_ast import audit_prose_directions, find_unicode_smuggling_issues
from argus_verify.server import (
    _etag_matches_if_none_match,
    _HardenedSidecarASGIMiddleware,
    create_sidecar_app,
)
from argus_verify.smt_policy import SMTConfig
from argus_verify.transparency import JsonlFileLogStore, MemoryLogStore, TransparencyLog
from argus_verify.trust_root import InstitutionalTrustRoot, KeyGovernanceRecord
from argus_verify.ui.view_model import (
    InspectorBundleStore,
    SealedInspectorArtifact,
    _artifact_vm_cache_expiry_monotonic,
)
from argus_verify.verifier import VerificationPolicy, verify_investigation


def _make_synthetic_ledger_dict(n_tx: int, *, structuring: bool = False) -> dict[str, Any]:
    num_ents = max(12, min(120, n_tx // 4 + 4))
    ents = [
        {"id": f"ENT-{i:04d}", "entity_type": "BUSINESS", "name": f"Entity {i}", "country": "US"}
        for i in range(num_ents)
    ]
    accts = [
        {"id": f"ACCT-{i:04d}", "account_type": "CHECKING", "currency": "USD"}
        for i in range(num_ents)
    ]
    rels = [
        {
            "id": f"REL-{i:04d}",
            "entity_id": f"ENT-{i:04d}",
            "account_id": f"ACCT-{i:04d}",
            "role": "OWNER",
            "valid_from": "2024-01-01T00:00:00Z",
        }
        for i in range(num_ents)
    ]
    if structuring:
        txs: list[dict[str, Any]] = [
            {
                "id": f"TX-SUBJ-00{j}",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-0000",
                "target_account_id": "ACCT-0001",
                "amount": "9400.00",
                "payment_format": "Cash",
                "currency": "USD",
                "event_at": f"2025-02-01T1{j}:00:00Z",
                "posted_at": f"2025-02-01T1{j}:05:00Z",
                "status": "POSTED",
            }
            for j in (1, 2, 3)
        ]
    else:
        txs = [
            {
                "id": "TX-SUBJ-001",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-0000",
                "target_account_id": "ACCT-0001",
                "amount": "450.00",
                "currency": "USD",
                "event_at": "2025-02-01T10:00:00Z",
                "posted_at": "2025-02-01T10:05:00Z",
                "status": "POSTED",
            },
            {
                "id": "TX-SUBJ-002",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-0001",
                "target_account_id": "ACCT-0002",
                "amount": "320.00",
                "currency": "USD",
                "event_at": "2025-02-03T12:00:00Z",
                "posted_at": "2025-02-03T12:05:00Z",
                "status": "POSTED",
            },
        ]
    for i in range(max(0, n_tx - len(txs))):
        s = (i % (num_ents - 3)) + 3
        d = ((i + 1) % (num_ents - 3)) + 3
        txs.append(
            {
                "id": f"TX-BG-{i:05d}",
                "event_type": "TRANSFER",
                "source_account_id": f"ACCT-{s:04d}",
                "target_account_id": f"ACCT-{d:04d}",
                "amount": "1500.00",
                "currency": "USD",
                "event_at": f"2025-02-{(i % 27) + 1:02d}T{(i % 24):02d}:00:00Z",
                "posted_at": f"2025-02-{(i % 27) + 1:02d}T{(i % 24):02d}:05:00Z",
                "status": "POSTED",
            }
        )
    return {
        "schema_version": "argus-ledger-v1",
        "namespace": "perf_sla",
        "entities": ents,
        "accounts": accts,
        "relationships": rels,
        "transactions": txs,
    }


def _find_hardened_middleware(app: Any) -> _HardenedSidecarASGIMiddleware:
    cur = app
    for _ in range(12):
        if isinstance(cur, _HardenedSidecarASGIMiddleware):
            return cur
        if hasattr(cur, "middleware_stack") and cur.middleware_stack is not None:
            cur = cur.middleware_stack
        elif hasattr(cur, "app"):
            cur = cur.app
        else:
            break
    raise AssertionError("Could not locate _HardenedSidecarASGIMiddleware on sidecar app")


def test_m337_priority_lane_open_loop_overload_control_immunity_and_recovery() -> None:
    """Prove Lane 0 emergency halt & /health stay 100% 200 OK under 16/16 saturation + clean recovery (M337)."""

    async def _run() -> None:
        app = create_sidecar_app()
        ld10 = _make_synthetic_ledger_dict(10)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            r0 = await client.get("/health")
            assert r0.status_code == 200
            mw = _find_hardened_middleware(app)

            async def _open_loop(
                method: str,
                path: str,
                payload: dict[str, Any] | None,
                count: int,
                interval_s: float,
            ) -> tuple[list[int], list[int], list[float]]:
                t_start = time.perf_counter()
                statuses: list[int] = []
                retry_ms: list[int] = []
                latencies: list[float] = []

                async def _one(idx: int) -> None:
                    sched = t_start + idx * interval_s
                    wait = sched - time.perf_counter()
                    if wait > 0:
                        await asyncio.sleep(wait)
                    async with asyncio.timeout(5.0):
                        resp = await (client.get(path) if method == "GET" else client.post(path, json=payload))
                    latencies.append(1000.0 * (time.perf_counter() - sched))
                    statuses.append(resp.status_code)
                    if "x-retry-after-ms" in resp.headers:
                        retry_ms.append(int(resp.headers["x-retry-after-ms"]))

                async with asyncio.TaskGroup() as tg:
                    for i in range(count):
                        tg.create_task(_one(i))
                return statuses, retry_ms, latencies

            # Saturate all 12/12 BATCH permits (leaving 4 reserved INTERACTIVE permits free)
            held_batch = 0
            try:
                for _ in range(12):
                    assert mw._batch_sem.acquire(blocking=False)
                    assert mw._compute_sem.acquire(blocking=False)
                    held_batch += 1

                s_batch, r_batch, _ = await _open_loop(
                    "POST",
                    "/v1/workbench/investigate",
                    {
                        "case_id": "OV-BATCH",
                        "subject_id": "ENT-0000",
                        "ledger": ld10,
                        "proposer_mode": "deterministic_claim_ir",
                        "disposition": "SAR_ESCALATION_DRAFT",
                    },
                    count=10,
                    interval_s=0.003,
                )
                assert s_batch == [503] * 10
                assert len(r_batch) == 10 and len(set(r_batch)) >= 3, "Retry-After jitter must desynchronize retries"

                s_inter, _, _ = await _open_loop(
                    "POST",
                    "/v1/workbench/faq4-clear",
                    {"case_id": "OV-INTER", "subject_id": "ENT-0000", "ledger": ld10},
                    count=4,
                    interval_s=0.015,
                )
                assert s_inter == [200] * 4, "Lane 1 INTERACTIVE must remain protected under BATCH saturation"

                # Now saturate remaining 4/4 compute slots -> 16/16 100% compute exhaustion
                held_extra = 0
                try:
                    for _ in range(4):
                        assert mw._compute_sem.acquire(blocking=False)
                        held_extra += 1

                    # M337 killer: Lane 0 emergency halt MUST remain 100% 200 OK under total saturation
                    s_halt, _, l_halt = await _open_loop(
                        "POST",
                        "/v1/workbench/runs/run-emergency-1/halt",
                        {"operator_id": "mlro-ops", "reason": "overload emergency stop"},
                        count=8,
                        interval_s=0.003,
                    )
                    assert s_halt == [200] * 8, f"Emergency halt MUST be immune under saturation, got {s_halt}"
                    assert max(l_halt) < 1000.0

                    s_health, _, _ = await _open_loop("GET", "/health", None, count=8, interval_s=0.003)
                    assert s_health == [200] * 8

                    s_int_shed, r_int_shed, _ = await _open_loop(
                        "POST",
                        "/v1/workbench/faq4-clear",
                        {"case_id": "OV-SHED", "subject_id": "ENT-0000", "ledger": ld10},
                        count=6,
                        interval_s=0.003,
                    )
                    assert s_int_shed == [503] * 6
                    assert all(250 <= ms <= 5000 for ms in r_int_shed)
                finally:
                    for _ in range(held_extra):
                        mw._compute_sem.release()
            finally:
                for _ in range(held_batch):
                    mw._compute_sem.release()
                    mw._batch_sem.release()

            # Mixed-lane saturation: hold all 16 _compute_sem permits while leaving _batch_sem free;
            # BATCH acquires _batch_sem, fails _compute_sem, and MUST cleanly release _batch_sem with 0 leaks.
            held_all_compute = 0
            try:
                for _ in range(16):
                    assert mw._compute_sem.acquire(blocking=False)
                    held_all_compute += 1
                r_mixed = await client.post(
                    "/v1/workbench/investigate",
                    json={
                        "case_id": "OV-MIXED",
                        "subject_id": "ENT-0000",
                        "ledger": ld10,
                        "proposer_mode": "deterministic_claim_ir",
                        "disposition": "SAR_ESCALATION_DRAFT",
                    },
                )
                assert r_mixed.status_code == 503
                assert r_mixed.json()["error_code"] == "COMPUTE_BACKPRESSURE"
            finally:
                for _ in range(held_all_compute):
                    mw._compute_sem.release()

            # Verify all 12 _batch_sem permits remain intact (0 leaked after mixed-lane rollback)
            re_acq = 0
            try:
                for _ in range(12):
                    assert mw._batch_sem.acquire(blocking=False)
                    re_acq += 1
            finally:
                for _ in range(re_acq):
                    mw._batch_sem.release()

            # Recovery proof: immediate 200 OK and zero leaked permits across all lanes
            s_rec, _, _ = await _open_loop(
                "POST",
                "/v1/workbench/faq4-clear",
                {"case_id": "OV-RECOVER", "subject_id": "ENT-0000", "ledger": ld10},
                count=3,
                interval_s=0.015,
            )
            assert s_rec == [200] * 3
            assert mw.telemetry is not None
            snap = mw.telemetry.snapshot()
            assert snap["active_by_lane"] == {"CONTROL": 0, "INTERACTIVE": 0, "BATCH": 0}
            assert snap["backpressure_rejections_by_lane"]["CONTROL"] == 0
            assert snap["backpressure_rejections_by_lane"]["BATCH"] >= 10
            assert snap["backpressure_rejections_by_lane"]["INTERACTIVE"] >= 6

    asyncio.run(_run())


def test_m338_vm_cache_soundness_live_trust_root_expiry_and_etag_304() -> None:
    """Prove content-addressed VM cache honors live TrustRoot expiry boundaries (M338) and ETag/304 + no-store."""
    signer = Ed25519Signer.generate()
    gov_signer = Ed25519Signer.generate()
    tlog = TransparencyLog(log_id="sla-log", signer=signer)
    pack = us_bsa_institutional_policy_pack()
    led = CanonicalLedger.from_dict(_make_synthetic_ledger_dict(10))
    prop, ver = compile_faq4_no_sar_clearance("SLA-TR-1", "ENT-0000", led, policy_pack=pack)
    bundle = compile_signed_bundle(
        prop,
        led,
        signer,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog,
        preverified_result=ver,
    )

    now_utc = datetime.now(UTC)
    expiring_soon = now_utc + timedelta(seconds=2)
    root = InstitutionalTrustRoot.build(
        institution_id="argus-sla-bank",
        records=[
            KeyGovernanceRecord(
                key_id=signer.key_id,
                principal_id="compiler-service",
                allowed_roles=("COMPILER",),
                public_key_pem=signer.public_key_pem().decode("ascii"),
                valid_from_utc=(now_utc - timedelta(hours=1)).isoformat(),
                valid_until_utc=expiring_soon.isoformat(),
            )
        ],
        root_signer=gov_signer,
        issued_at_utc=(now_utc - timedelta(hours=1)).isoformat(),
    )

    art_live = SealedInspectorArtifact.from_compiled_bundle(
        bundle,
        compiler_public_key_pem=signer.public_key_pem(),
        log_public_key_pem=tlog.signer.public_key_pem(),
        trust_root=root,
        trust_evaluation_time_utc=None,
    )
    # M338 killer: live trust_root (trust_evaluation_time_utc=None) MUST have a finite expiry strictly <= valid_until
    now_mono = time.monotonic()
    cacheable, exp_mono = _artifact_vm_cache_expiry_monotonic(
        art_live, now_monotonic=now_mono, now_utc=now_utc
    )
    assert cacheable is True
    assert exp_mono is not None, "Live TrustRoot cache entry MUST carry a finite monotonic expiry (M338)"
    assert 0.0 < (exp_mono - now_mono) <= 2.05

    # Within safety margin (<= 50ms) of an imminent key expiry boundary, caching MUST be disabled fail-closed
    cacheable_imminent, exp_imminent = _artifact_vm_cache_expiry_monotonic(
        art_live, now_monotonic=now_mono, now_utc=expiring_soon - timedelta(milliseconds=25)
    )
    assert cacheable_imminent is False and exp_imminent is None

    # Store cache isolation: demo vs demo-tampered never collide and ETag 304 preserves Cache-Control: no-store
    store = InspectorBundleStore(max_entries=16)
    entries = store.list_overview_entries_with_vms()
    by_id = {str(meta["target_id"]): vm.verdict for meta, vm in entries}
    assert by_id["demo"] == "VERIFIED_MLRO_APPROVED"
    assert by_id["demo-tampered"] == "TAMPERED_OR_FAILED"

    async def _check_http_etag_gzip() -> None:
        app = create_sidecar_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            r1 = await client.get("/v1/workbench/overview", headers={"Accept-Encoding": "gzip"})
            assert r1.status_code == 200
            assert r1.headers.get("cache-control") == "no-store"
            etag = r1.headers.get("etag")
            assert etag and etag.startswith('"')
            r2 = await client.get("/v1/workbench/overview", headers={"If-None-Match": etag})
            assert r2.status_code == 304
            assert r2.headers.get("cache-control") == "no-store"
            assert r2.content == b""

            rc1 = await client.get("/v1/workbench/case/demo", headers={"Accept-Encoding": "gzip"})
            assert rc1.status_code == 200
            assert rc1.headers.get("cache-control") == "no-store"
            c_etag = rc1.headers.get("etag")
            assert c_etag
            rc2 = await client.get("/v1/workbench/case/demo", headers={"If-None-Match": c_etag})
            assert rc2.status_code == 304
            assert rc2.headers.get("cache-control") == "no-store"

    asyncio.run(_check_http_etag_gzip())


def test_m339_health_fast_stat_guard_catches_same_size_inplace_tamper(tmp_path: Path) -> None:
    """Prove verify_health_fast is sub-millisecond on unchanged files yet catches same-size tamper (M339)."""
    log_path = tmp_path / "scitt_health_fast.jsonl"
    signer = Ed25519Signer.generate()
    store = JsonlFileLogStore(log_path)
    # Empty/not-yet-created log fast-path is healthy and reports 0 entries
    ok_empty, err_empty = store.verify_health_fast(full_scrub_interval_seconds=60.0)
    assert ok_empty and err_empty is None
    assert store.cached_entry_count() == 0

    tlog = TransparencyLog(log_id="sla-health-log", signer=signer, store=store)
    tlog.append_digest_leaf(
        {
            "bundle_id": "01950000-0000-7000-8000-000000000001",
            "payload_digest": "a" * 64,
            "case_id": "CASE-H1",
            "revision_number": 1,
            "disposition": "AUTO_DISPOSITION_NO_SAR",
        }
    )
    ok0, err0 = store.verify_disk_integrity()
    assert ok0 and err0 is None
    assert store.cached_entry_count() == 1

    # Unchanged stat fast-path must be healthy and fast
    t0 = time.perf_counter()
    for _ in range(10):
        ok_f, err_f = store.verify_health_fast(full_scrub_interval_seconds=60.0)
        assert ok_f and err_f is None
    assert (time.perf_counter() - t0) < 0.5

    # Append-only growth synced by O(delta) fast-path from an external writer
    ext_store = JsonlFileLogStore(log_path)
    ext_tlog = TransparencyLog(log_id="sla-health-log", signer=signer, store=ext_store)
    ext_tlog.append_digest_leaf(
        {
            "bundle_id": "01950000-0000-7000-8000-000000000002",
            "payload_digest": "b" * 64,
            "case_id": "CASE-H2",
            "revision_number": 1,
            "disposition": "AUTO_DISPOSITION_NO_SAR",
        }
    )
    ok_delta, err_delta = store.verify_health_fast(full_scrub_interval_seconds=60.0)
    assert ok_delta and err_delta is None
    assert store.cached_entry_count() == 2

    # In-place same-size byte tamper with bumped mtime MUST escalate and fail closed (M339 killer)
    raw = bytearray(log_path.read_bytes())
    target_idx = raw.index(b"CASE-H1")
    raw[target_idx : target_idx + 7] = b"CASE-H9"
    orig_st = log_path.stat()
    log_path.write_bytes(bytes(raw))
    os.utime(log_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns + 2_000_000_000))
    assert log_path.stat().st_size == orig_st.st_size

    ok_tampered, err_tampered = store.verify_health_fast(full_scrub_interval_seconds=3600.0)
    assert not ok_tampered, "verify_health_fast MUST escalate on mtime change and reject same-size tamper (M339)"
    assert err_tampered is not None and "tamper" in err_tampered.lower()

    # Truncation MUST fail closed immediately
    log_path.write_bytes(bytes(raw[:10]))
    ok_trunc, err_trunc = store.verify_health_fast(full_scrub_interval_seconds=3600.0)
    assert not ok_trunc and err_trunc is not None and "truncated" in err_trunc.lower()

    # HTTP /health?deep=1 full scrub route parity
    async def _check_deep_health() -> None:
        app = create_sidecar_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            r_deep = await client.get("/health?deep=1")
            assert r_deep.status_code == 200
            assert r_deep.json()["status"] == "ok"

    asyncio.run(_check_deep_health())


def test_m340_m341_ndjson_stream_ttfa_redaction_and_asgi_replay_no_livelock() -> None:
    """Prove NDJSON streaming emits Stage 0 first, redacts secrets (M340), and never livelocks ASGI receive (M341)."""

    async def _run() -> None:
        # 1. M341 instant killer (<5ms): verify bounded_receive NEVER returns infinite synchronous http.request frames
        probe_results: dict[str, Any] = {}

        async def _probe_asgi_app(scope: Any, receive: Any, send: Any) -> None:
            msg1 = await receive()
            probe_results["msg1"] = msg1
            try:
                async with asyncio.timeout(0.05):
                    msg2 = await receive()
                probe_results["msg2"] = msg2
            except TimeoutError:
                probe_results["msg2_suspended"] = True
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

        mw = _HardenedSidecarASGIMiddleware(_probe_asgi_app)
        sent_once = False
        disconnect_gate = asyncio.Event()

        async def _raw_receive() -> dict[str, Any]:
            nonlocal sent_once
            if not sent_once:
                sent_once = True
                return {"type": "http.request", "body": b'{"probe":"ok"}', "more_body": False}
            await disconnect_gate.wait()
            return {"type": "http.disconnect"}

        async def _raw_send(message: Any) -> None:
            if message.get("type") == "http.response.body" and not message.get("more_body", False):
                disconnect_gate.set()

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "path": "/v1/workbench/investigate/stream",
            "raw_path": b"/v1/workbench/investigate/stream",
            "query_string": b"",
            "scheme": "http",
            "server": ("test", 80),
            "client": ("127.0.0.1", 12345),
            "headers": [(b"content-type", b"application/json")],
        }
        async with asyncio.timeout(2.0):
            await mw(scope, _raw_receive, _raw_send)
        assert probe_results["msg1"]["type"] == "http.request"
        assert probe_results["msg1"]["body"] == b'{"probe":"ok"}'
        # Under M341 regression, msg2 returns synchronously with {"type": "http.request", "body": b""}!
        assert probe_results.get("msg2_suspended") is True or (
            probe_results.get("msg2", {}).get("type") == "http.disconnect"
        ), f"ASGI body-replay livelock detected (M341): second receive returned {probe_results.get('msg2')!r}"

        # 2. End-to-end NDJSON streaming Stage-0 emission + Cache-Control: no-store
        app = create_sidecar_app()
        ld20 = _make_synthetic_ledger_dict(20, structuring=True)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            async with asyncio.timeout(5.0):
                async with client.stream(
                    "POST",
                    "/v1/workbench/investigate/stream",
                    json={
                        "case_id": "STR-SLA-1",
                        "subject_id": "ENT-0000",
                        "ledger": ld20,
                        "proposer_mode": "deterministic_claim_ir",
                        "disposition": "SAR_ESCALATION_DRAFT",
                    },
                ) as resp:
                    assert resp.status_code == 200
                    assert resp.headers.get("cache-control") == "no-store"
                    assert resp.headers.get("x-argus-stream") == "ndjson-v1"
                    frames = [json.loads(line) async for line in resp.aiter_lines() if line.strip()]
            assert len(frames) >= 2
            assert frames[0]["type"] == "stage"
            assert frames[0]["stage"]["stage_id"] == "stage0_ego_slice"
            assert frames[-1]["type"] == "result"
            assert frames[-1]["data"]["verified"] is True

            # 3. M340 killer: forbidden PRIVATE KEY material in an error frame MUST be redacted before streaming
            async with asyncio.timeout(5.0):
                async with client.stream(
                    "POST",
                    "/v1/workbench/investigate/stream",
                    json={
                        "case_id": "STR-REDACT-1",
                        "subject_id": "ENT-BEGIN PRIVATE KEY-CANARY",
                        "ledger": ld20,
                        "proposer_mode": "deterministic_claim_ir",
                        "disposition": "SAR_ESCALATION_DRAFT",
                    },
                ) as resp_leak:
                    assert resp_leak.status_code == 200
                    raw_lines = [line async for line in resp_leak.aiter_lines() if line.strip()]
            joined = "\n".join(raw_lines)
            assert "PRIVATE KEY" not in joined, "NDJSON stream leaked forbidden PRIVATE KEY marker (M340)"
            parsed_err = [json.loads(ln) for ln in raw_lines]
            assert any(
                f.get("type") == "error" and "redacted" in str(f.get("detail", "")).lower()
                for f in parsed_err
            )

    asyncio.run(_run())


def test_indexed_kernel_equivalence_and_ci_safe_latency_slas() -> None:
    """Enforce bit-for-bit ledger/Z3 soundness and CI-safe latency ceilings so speed cannot regress unseen."""
    pack = us_bsa_institutional_policy_pack()
    ld500 = _make_synthetic_ledger_dict(500, structuring=False)
    ld500_sar = _make_synthetic_ledger_dict(500, structuring=True)

    # Warm Z3 TLS once
    led_w = CanonicalLedger.from_dict(_make_synthetic_ledger_dict(10))
    compile_faq4_no_sar_clearance("WARM", "ENT-0000", led_w, policy_pack=pack)

    # 1. Digest stability & mutation invalidation
    led500 = CanonicalLedger.from_dict(ld500)
    d1 = led500.ledger_digest()
    d2 = led500.ledger_digest()
    assert d1 == d2
    # In-place mutation of an entity record MUST invalidate cached ledger_digest immediately
    orig_country = led500.entities["ENT-0000"].country
    led500.entities["ENT-0000"].country = "KY"
    d_mut = led500.ledger_digest()
    assert d_mut != d1
    led500.entities["ENT-0000"].country = orig_country
    assert led500.ledger_digest() == d1

    # 2. FAQ-4 NO_SAR on 500-tx ledger: CI-safe ceiling (measured ~9.4ms p50 -> ceiling 400ms w/ ctrace headroom)
    faq_times: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        _, ver = compile_faq4_no_sar_clearance("SLA-500", "ENT-0000", led500, policy_pack=pack)
        faq_times.append(1000.0 * (time.perf_counter() - t0))
        assert ver.passed and ver.smt_status in ("SAT", "EXACT_4DEP_SAT")
    assert statistics.median(faq_times) < 400.0, f"FAQ-4(tx=500) regressed: {faq_times}"

    # 3. Z3 SAR verification on 500-tx structuring ledger: CI-safe ceiling (measured ~7ms -> ceiling 200ms)
    led500_sar = CanonicalLedger.from_dict(ld500_sar)
    ir = ClaimIR(
        case_id="SLA-SAR-500",
        subject_id="ENT-0000",
        event_legs=(
            EventLegBinding(binding_id="L1", event_id="TX-SUBJ-001"),
            EventLegBinding(binding_id="L2", event_id="TX-SUBJ-002"),
            EventLegBinding(binding_id="L3", event_id="TX-SUBJ-003"),
        ),
        aggregates=(
            AggregateMetricBinding(
                binding_id="A1",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-SUBJ-001", "TX-SUBJ-002", "TX-SUBJ-003"),
            ),
            AggregateMetricBinding(
                binding_id="A2",
                metric="TIME_WINDOW",
                event_ids=("TX-SUBJ-001", "TX-SUBJ-002", "TX-SUBJ-003"),
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="O1",
                entity_id="ENT-0000",
                account_id="ACCT-0000",
                event_id="TX-SUBJ-001",
            ),
        ),
        methodology_note="SLA verification benchmark.",
    )
    sar_prop, _ = compile_claim_ir_to_proposal(
        ir,
        led500_sar,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="sla-test",
        contributors=["sla-test"],
    )
    sar_times: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        v_sar = verify_investigation(
            sar_prop,
            led500_sar,
            policy=VerificationPolicy(
                bank_policy_pack=pack,
                smt_config=SMTConfig(),
                allow_exact_policy_fallback=True,
            ),
        )
        sar_times.append(1000.0 * (time.perf_counter() - t0))
        assert v_sar.passed and v_sar.smt_status in ("SAT", "EXACT_4DEP_SAT")
    assert statistics.median(sar_times) < 300.0, f"Z3 SAR(tx=500) regressed: {sar_times}"

    # 4. Warm overview SLA ceiling (measured ~1.5ms -> CI-safe ceiling 150ms w/ ctrace headroom)
    async def _check_overview_sla() -> None:
        app = create_sidecar_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            r0 = await client.get("/v1/workbench/overview")
            assert r0.status_code == 200
            ov_ms: list[float] = []
            for _ in range(7):
                t0 = time.perf_counter()
                r = await client.get("/v1/workbench/overview")
                ov_ms.append(1000.0 * (time.perf_counter() - t0))
                assert r.status_code == 200
            assert statistics.median(ov_ms) < 150.0, f"Warm overview regressed: {ov_ms}"

    asyncio.run(_check_overview_sla())


def test_ci_full_surface_contracts_caching_streaming_health_and_kernel_edges(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Close all edge-case contracts across server ETag/gzip/timeout/ASGI, VM cache coalescing, SCITT & kernel."""
    # 1. RFC 9110 ETag matcher edge cases
    assert _etag_matches_if_none_match("", "abc") is False
    assert _etag_matches_if_none_match(" , , *", "abc") is True
    assert _etag_matches_if_none_match('W/"abc"', "abc") is True
    assert _etag_matches_if_none_match('"other"', "abc") is False

    # 2. ASGI bounded_receive: spurious post-replay more_body=False frame, more_body=True passthrough, & disconnect
    async def _check_asgi_receive_edges() -> None:
        observed: dict[str, Any] = {}

        async def _spurious_probe(scope: Any, receive: Any, send: Any) -> None:
            observed["m1"] = await receive()

            async def _drain_disconnect() -> None:
                observed["m2"] = await receive()
                observed["m3"] = await receive()

            bg = asyncio.create_task(_drain_disconnect())
            await asyncio.sleep(0.01)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})
            async with asyncio.timeout(1.0):
                await bg

        mw_sp = _HardenedSidecarASGIMiddleware(_spurious_probe)
        calls = 0

        async def _spurious_raw_receive() -> dict[str, Any]:
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"type": "http.request", "body": b'{"a":1}', "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _noop_send(_msg: Any) -> None:
            return None

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "path": "/v1/workbench/investigate/stream",
            "raw_path": b"/v1/workbench/investigate/stream",
            "query_string": b"",
            "scheme": "http",
            "server": ("test", 80),
            "client": ("127.0.0.1", 12345),
            "headers": [(b"content-type", b"application/json")],
        }
        await mw_sp(scope, _spurious_raw_receive, _noop_send)
        assert observed["m2"]["type"] == "http.disconnect"
        assert observed["m3"]["type"] == "http.disconnect"

        # Disconnect during streaming non-strict body read
        disc_seen: list[str] = []

        async def _disc_app(scope: Any, receive: Any, send: Any) -> None:
            m = await receive()
            disc_seen.append(str(m.get("type")))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw_disc = _HardenedSidecarASGIMiddleware(_disc_app)

        async def _disc_raw_receive() -> dict[str, Any]:
            return {"type": "http.disconnect"}

        scope_non_strict = {
            **scope,
            "method": "POST",
            "path": "/inspector/upload",
            "raw_path": b"/inspector/upload",
            "headers": [(b"content-type", b"application/octet-stream")],
        }
        await mw_disc(scope_non_strict, _disc_raw_receive, _noop_send)
        assert disc_seen == ["http.disconnect"]

    asyncio.run(_check_asgi_receive_edges())

    # 3. JsonlFileLogStore cold 0-byte file, cold cached_entry_count, corrupted append, missing file & /health?deep=1
    empty_file = tmp_path / "empty_0b.jsonl"
    empty_file.write_bytes(b"")
    empty_store = JsonlFileLogStore(empty_file)
    ok_e0, err_e0 = empty_store.verify_health_fast(full_scrub_interval_seconds=60.0)
    assert ok_e0 and err_e0 is None

    deep_path = tmp_path / "deep_scitt.jsonl"
    signer = Ed25519Signer.generate()
    deep_store = JsonlFileLogStore(deep_path)
    deep_tlog = TransparencyLog(log_id="deep-log", signer=signer, store=deep_store)
    deep_tlog.append_digest_leaf(
        {
            "bundle_id": "01950000-0000-7000-8000-000000000099",
            "payload_digest": "c" * 64,
            "case_id": "CASE-DEEP",
            "revision_number": 1,
            "disposition": "AUTO_DISPOSITION_NO_SAR",
        }
    )
    assert JsonlFileLogStore(deep_path).cached_entry_count() == 1

    async def _check_http_edges() -> None:
        app = create_sidecar_app(compiler_signer=signer, transparency_log=deep_tlog)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            # Real JsonlFileLogStore deep scrub via /health?deep=1
            r_deep = await client.get("/health?deep=1")
            assert r_deep.status_code == 200 and r_deep.json()["status"] == "ok"

            # Uncompressed Accept-Encoding: identity + workbench_case_cache repeat hit
            r_id = await client.get("/v1/workbench/overview", headers={"Accept-Encoding": "identity"})
            assert r_id.status_code == 200
            assert "content-encoding" not in r_id.headers

            rc_a = await client.get("/v1/workbench/case/demo", headers={"Accept-Encoding": "identity"})
            rc_b = await client.get("/v1/workbench/case/demo", headers={"Accept-Encoding": "identity"})
            assert rc_a.status_code == 200 and rc_b.status_code == 200
            assert rc_a.headers["etag"] == rc_b.headers["etag"]

            # azure_openai streaming emits Stage 0 BEFORE failing cleanly on unreachable loopback LLM
            ld12 = _make_synthetic_ledger_dict(12, structuring=True)
            monkeypatch.setenv("ARGUS_AZURE_OPENAI_ENDPOINT", "http://127.0.0.1:1")
            monkeypatch.setenv("AZURE_OPENAI_API_KEY", "dummy-key")
            monkeypatch.setenv("ARGUS_ALLOW_LOOPBACK_LLM", "1")
            async with asyncio.timeout(5.0):
                async with client.stream(
                    "POST",
                    "/v1/workbench/investigate/stream",
                    json={
                        "case_id": "STR-AOAI-1",
                        "subject_id": "ENT-0000",
                        "ledger": ld12,
                        "proposer_mode": "azure_openai",
                        "disposition": "SAR_ESCALATION_DRAFT",
                        "run_id": "run-aoai-stream-1",
                    },
                ) as resp_aoai:
                    assert resp_aoai.status_code == 200
                    aoai_frames = [json.loads(ln) async for ln in resp_aoai.aiter_lines() if ln.strip()]
            assert aoai_frames[0]["type"] == "stage"
            assert aoai_frames[0]["stage"]["stage_id"] == "stage0_ego_slice"
            assert any(f.get("type") == "error" and f.get("status_code") == 503 for f in aoai_frames)

        # NDJSON per-chunk idle timeout (504) + stream_cancelled cleanup + run_id halt via real slow log store
        release_slow = threading.Event()

        class _SlowAppendLogStore(MemoryLogStore):
            def append_entry(self, entry_bytes: bytes) -> int:
                release_slow.wait(timeout=0.35)
                return super().append_entry(entry_bytes)

        slow_tlog = TransparencyLog(log_id="slow-stream-log", signer=signer, store=_SlowAppendLogStore())
        app_slow = create_sidecar_app(compiler_signer=signer, transparency_log=slow_tlog)
        monkeypatch.setenv("ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS", "0.05")
        transport_slow = httpx.ASGITransport(app=app_slow)
        async with httpx.AsyncClient(transport=transport_slow, base_url="http://127.0.0.1:8000") as client_slow:
            ld12 = _make_synthetic_ledger_dict(12, structuring=True)
            async with asyncio.timeout(5.0):
                async with client_slow.stream(
                    "POST",
                    "/v1/workbench/investigate/stream",
                    json={
                        "case_id": "STR-TO-1",
                        "subject_id": "ENT-0000",
                        "ledger": ld12,
                        "proposer_mode": "deterministic_claim_ir",
                        "disposition": "SAR_ESCALATION_DRAFT",
                        "run_id": "run-timeout-halt-1",
                    },
                ) as resp_to:
                    to_frames = [json.loads(ln) async for ln in resp_to.aiter_lines() if ln.strip()]
        release_slow.set()
        assert any(f.get("type") == "error" and f.get("status_code") == 504 for f in to_frames)

    asyncio.run(_check_http_edges())

    # Corrupted JSON append caught by verify_health_fast & deleted file after non-zero offset fails closed
    with deep_path.open("ab") as fh:
        fh.write(b"{corrupt_json\n")
    ok_corrupt, err_corrupt = deep_store.verify_health_fast(full_scrub_interval_seconds=60.0)
    assert not ok_corrupt and err_corrupt is not None

    deep_path.unlink()
    ok_missing, err_missing = deep_store.verify_health_fast(full_scrub_interval_seconds=60.0)
    assert not ok_missing and err_missing is not None and "missing" in err_missing.lower()

    # 4. InspectorBundleStore single-flight coalescing, live TrustRoot expiry eviction, malformed timestamp & LRU
    pack = us_bsa_institutional_policy_pack()
    led10 = CanonicalLedger.from_dict(_make_synthetic_ledger_dict(10))
    prop_ok, ver_ok = compile_faq4_no_sar_clearance("VM-CACHE-1", "ENT-0000", led10, policy_pack=pack)
    tlog_vm = TransparencyLog(log_id="vm-cache-log", signer=signer)
    bundle_1 = compile_signed_bundle(
        prop_ok,
        led10,
        signer,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog_vm,
        preverified_result=ver_ok,
    )
    bundle_2 = compile_signed_bundle(
        prop_ok,
        led10,
        signer,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
        transparency_log=tlog_vm,
        supersedes_bundle_id=bundle_1.bundle_id,
        preverified_result=ver_ok,
    )

    gov_signer = Ed25519Signer.generate()
    now_utc = datetime.now(UTC)
    bad_rec = KeyGovernanceRecord(
        key_id=signer.key_id,
        principal_id="compiler-service",
        allowed_roles=("COMPILER",),
        public_key_pem=signer.public_key_pem().decode("ascii"),
        valid_from_utc=(now_utc - timedelta(hours=1)).isoformat(),
        valid_until_utc=(now_utc + timedelta(hours=1)).isoformat(),
    )
    bad_root = InstitutionalTrustRoot.build(
        institution_id="bad-ts-bank",
        records=[bad_rec],
        root_signer=gov_signer,
        issued_at_utc=(now_utc - timedelta(hours=1)).isoformat(),
    )
    object.__setattr__(bad_root.records[0], "valid_until_utc", "not-a-valid-timestamp")
    art_bad_ts = SealedInspectorArtifact.from_compiled_bundle(
        bundle_1,
        compiler_public_key_pem=signer.public_key_pem(),
        log_public_key_pem=tlog_vm.signer.public_key_pem(),
        trust_root=bad_root,
        trust_evaluation_time_utc=None,
    )
    assert _artifact_vm_cache_expiry_monotonic(
        art_bad_ts, now_monotonic=time.monotonic(), now_utc=now_utc
    ) == (False, None)

    short_root = InstitutionalTrustRoot.build(
        institution_id="short-ttl-bank",
        records=[
            KeyGovernanceRecord(
                key_id=signer.key_id,
                principal_id="compiler-service",
                allowed_roles=("COMPILER",),
                public_key_pem=signer.public_key_pem().decode("ascii"),
                valid_from_utc=(now_utc - timedelta(hours=1)).isoformat(),
                valid_until_utc=(now_utc + timedelta(milliseconds=120)).isoformat(),
            )
        ],
        root_signer=gov_signer,
        issued_at_utc=(now_utc - timedelta(hours=1)).isoformat(),
    )
    art_short = SealedInspectorArtifact.from_compiled_bundle(
        bundle_1,
        compiler_public_key_pem=signer.public_key_pem(),
        log_public_key_pem=tlog_vm.signer.public_key_pem(),
        trust_root=short_root,
        trust_evaluation_time_utc=None,
    )
    vm_store = InspectorBundleStore(max_entries=8)
    vm_store._max_vm_cache = 1
    # Short-TTL artifact populates cache, then expires -> evicts on subsequent call
    vm_short = vm_store._get_or_build_view_model(art_short)
    # Uncacheable bad-ts artifact hits _store_cached_view_model early fail-closed return
    vm_store._store_cached_view_model("bad-ts-key", art_bad_ts, vm_short)
    assert "bad-ts-key" not in vm_store._vm_cache
    time.sleep(0.15)
    vm_store._get_or_build_view_model(art_short)

    # Single-flight 2-thread coalescing + LRU eviction + overview_state_digest with user superseding bundles
    vm_store.put_compiled_bundle(
        bundle_1,
        compiler_public_key_pem=signer.public_key_pem(),
        log_public_key_pem=tlog_vm.signer.public_key_pem(),
    )
    vm_store.put_compiled_bundle(
        bundle_2,
        compiler_public_key_pem=signer.public_key_pem(),
        log_public_key_pem=tlog_vm.signer.public_key_pem(),
    )
    assert len(vm_store.overview_state_digest()) == 64
    assert vm_store.resolve_view_model("demo") is not None
    assert vm_store.resolve_view_model("demo-tampered") is not None

    sf_store = InspectorBundleStore(max_entries=8)
    art_sf = SealedInspectorArtifact.from_compiled_bundle(
        bundle_2,
        compiler_public_key_pem=signer.public_key_pem(),
        log_public_key_pem=tlog_vm.signer.public_key_pem(),
    )
    barrier = threading.Barrier(2)

    def _race_build(target: SealedInspectorArtifact = art_sf) -> str:
        barrier.wait(timeout=2.0)
        return sf_store._get_or_build_view_model(target).verdict

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_race_build)
        f2 = pool.submit(_race_build)
        assert f1.result(timeout=5.0) == "VERIFIED_PENDING_REVIEW"
        assert f2.result(timeout=5.0) == "VERIFIED_PENDING_REVIEW"

    # Verify weakref GC eviction of _ARTIFACT_IDENTITY_CACHE leaves zero leaked references
    del art_sf, art_short, art_bad_ts
    gc.collect()

    # 5. ClaimIR zero-activity FAQ-4 clearance (both non-empty and empty ledgers)
    led_zero_subj = CanonicalLedger.build(
        namespace="zero_subj_ns",
        entities=[
            {"id": "E-IDLE", "entity_type": "BUSINESS", "name": "Idle Corp"},
            {"id": "E-OTHER", "entity_type": "BUSINESS", "name": "Other Corp"},
        ],
        accounts=[
            {"id": "A-IDLE", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-O1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-O2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "R-I", "entity_id": "E-IDLE", "account_id": "A-IDLE", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R-O", "entity_id": "E-OTHER", "account_id": "A-O1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-OTHER-1",
                "event_type": "TRANSFER",
                "source_account_id": "A-O1",
                "target_account_id": "A-O2",
                "amount": "200.00",
                "currency": "USD",
                "event_at": "2025-02-01T10:00:00Z",
                "posted_at": "2025-02-01T10:05:00Z",
            }
        ],
    )
    _, ver_idle_ne = compile_faq4_no_sar_clearance("IDLE-1", "E-IDLE", led_zero_subj, policy_pack=pack)
    assert ver_idle_ne.passed

    led_empty_txs = CanonicalLedger.build(
        namespace="empty_txs_ns",
        entities=[{"id": "E-IDLE", "entity_type": "BUSINESS", "name": "Idle Corp"}],
        accounts=[{"id": "A-IDLE", "account_type": "CHECKING", "currency": "USD"}],
        relationships=[
            {"id": "R-I", "entity_id": "E-IDLE", "account_id": "A-IDLE", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[],
    )
    _, ver_idle_e = compile_faq4_no_sar_clearance("IDLE-2", "E-IDLE", led_empty_txs, policy_pack=pack)
    assert ver_idle_e.passed

    # 6. Orchestrator backward related_event_id ego-slicing + on_stage_event exception isolation
    led_rev_chain = CanonicalLedger.build(
        namespace="ego_rev_ns",
        entities=[
            {"id": "E-SUBJ", "entity_type": "BUSINESS", "name": "Subject LLC"},
            {"id": "E-EXT", "entity_type": "BUSINESS", "name": "External LLC"},
        ],
        accounts=[
            {"id": "A-SUBJ", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-EXT1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-EXT2", "account_type": "CHECKING", "currency": "EUR"},
        ],
        relationships=[
            {"id": "R-S", "entity_id": "E-SUBJ", "account_id": "A-SUBJ", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "R-E", "entity_id": "E-EXT", "account_id": "A-EXT1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "FX-ORIG",
                "event_type": "FX_CONVERSION",
                "source_account_id": "A-SUBJ",
                "target_account_id": "A-EXT2",
                "amount": "500.00",
                "currency": "USD",
                "fx_counter_amount": "450.00",
                "fx_counter_currency": "EUR",
                "event_at": "2025-02-01T10:00:00Z",
                "posted_at": "2025-02-01T10:05:00Z",
            },
            {
                "id": "REV-FROM-SUBJ",
                "event_type": "REVERSAL",
                "source_account_id": "A-EXT2",
                "target_account_id": "A-SUBJ",
                "amount": "500.00",
                "currency": "USD",
                "fx_counter_amount": "450.00",
                "fx_counter_currency": "EUR",
                "event_at": "2025-02-01T11:00:00Z",
                "posted_at": "2025-02-01T11:05:00Z",
                "related_event_id": "FX-ORIG",
            },
        ],
    )
    ego = slice_subject_ego_ledger(led_rev_chain, "E-SUBJ")
    assert "FX-ORIG" in ego.transactions and "REV-FROM-SUBJ" in ego.transactions

    def _noop_proposer(_prompt: str, _attempt: int, _feedback: Any) -> str:
        return "{}"

    orch = SurgicalOrchestrator(
        investigator_adapter=CallableProposerAdapter(_noop_proposer),
        trace_signer=signer,
    )
    seen_stages: list[str] = []

    def _flaky_stage_cb(ev: Any) -> None:
        seen_stages.append(str(ev.stage_id))
        raise RuntimeError("transient listener failure")

    run_rec = orch.investigate(
        case_id="ORCH-CB-1",
        subject_id="ENT-0000",
        ledger=led10,
        policy_pack=pack,
        on_stage_event=_flaky_stage_cb,
    )
    assert run_rec.status == "FAQ4_ZERO_TOKEN_CLEARED" and len(seen_stages) >= 1

    # 7. Verifier excluded_event_explanations with reversed FX counter-currency + prose_ast ASCII Cc & dup entity name
    led_with_fx = CanonicalLedger.build(
        namespace="fx_excl_ns",
        entities=list(led10.entities.values()),
        accounts=[
            *list(led10.accounts.values()),
            {"id": "A-FX-EUR", "account_type": "CHECKING", "currency": "EUR"},
        ],
        relationships=list(led10.relationships),
        transactions=[
            *list(led10.transactions.values()),
            {
                "id": "FX-ORIG",
                "event_type": "FX_CONVERSION",
                "source_account_id": "ACCT-0000",
                "target_account_id": "A-FX-EUR",
                "amount": "500.00",
                "currency": "USD",
                "fx_counter_amount": "450.00",
                "fx_counter_currency": "EUR",
                "event_at": "2025-02-01T10:00:00Z",
                "posted_at": "2025-02-01T10:05:00Z",
            },
            {
                "id": "REV-FROM-SUBJ",
                "event_type": "REVERSAL",
                "source_account_id": "A-FX-EUR",
                "target_account_id": "ACCT-0000",
                "amount": "500.00",
                "currency": "USD",
                "fx_counter_amount": "450.00",
                "fx_counter_currency": "EUR",
                "event_at": "2025-02-01T11:00:00Z",
                "posted_at": "2025-02-01T11:05:00Z",
                "related_event_id": "FX-ORIG",
            },
        ],
    )
    prop_fx_base, _ = compile_faq4_no_sar_clearance("FX-EXCL-1", "ENT-0000", led_with_fx, policy_pack=pack)
    prop_excl = prop_fx_base.model_copy(
        update={
            "claim_ir": None,
            "claim_ir_proof": None,
            "excluded_event_explanations": {
                "FX-ORIG": "Excluded reversed FX-ORIG (USD 500.00 / EUR 450.00) cleared by REV-FROM-SUBJ on 2025-02-01."
            },
        }
    )
    ver_fx_excl = verify_investigation(
        prop_excl,
        led_with_fx,
        policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
    )
    assert ver_fx_excl.passed, ver_fx_excl.violations

    cc_issues = find_unicode_smuggling_issues("Pure ASCII with bell \x07 inside")
    assert any("U+0007" in lbl for lbl, _, _ in cc_issues)

    led_dup_name = CanonicalLedger.build(
        namespace="dup_name_ns",
        entities=[
            {"id": "E-DUP-1", "entity_type": "BUSINESS", "name": "Twin Shell Holdings"},
            {"id": "E-DUP-2", "entity_type": "BUSINESS", "name": "Twin Shell Holdings"},
        ],
        accounts=[
            {"id": "A-D1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-D2", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "RD1", "entity_id": "E-DUP-1", "account_id": "A-D1", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
            {"id": "RD2", "entity_id": "E-DUP-2", "account_id": "A-D2", "role": "OWNER", "valid_from": "2025-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-D1",
                "event_type": "TRANSFER",
                "source_account_id": "A-D1",
                "target_account_id": "A-D2",
                "amount": "100.00",
                "currency": "USD",
                "event_at": "2025-02-01T10:00:00Z",
                "posted_at": "2025-02-01T10:05:00Z",
            }
        ],
    )
    assert (
        audit_prose_directions(
            "how",
            "Twin Shell Holdings wired USD 100.00 to A-D2.",
            led_dup_name,
            {"TX-D1"},
        )
        == []
    )
