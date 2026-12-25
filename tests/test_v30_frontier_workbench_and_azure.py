"""Zero-Mock Verification Suite for ARGUS Frontier Azure AI, Managed Identity KMS & Workbench APIs.

Exercises real loopback `ThreadingHTTPServer` endpoints, real Ed25519 signing, real Z3/exact
verification, real `ClaimIR` compilation, and real FastAPI `TestClient` calls with zero `unittest.mock`.
"""
from __future__ import annotations

import base64
import http.server
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fastapi.testclient import TestClient

import argus_verify
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
)
from argus_verify.crypto import Ed25519Signer
from argus_verify.kms import (
    AzureKeyVaultSigner,
    KMSError,
    fetch_azure_managed_identity_token,
    resolve_signer_from_uri,
)
from argus_verify.ledger import CanonicalLedger
from argus_verify.llm_adapter import (
    AzureOpenAIAdapter,
    LLMAdapterConfigError,
    LLMAdapterValidationError,
    propose_with_repair,
)
from argus_verify.proposer import ClaimIRSubmission
from argus_verify.server import create_sidecar_app


def _structuring_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="workbench_structuring",
        entities=[
            {"id": "ENT-SUBJ", "entity_type": "BUSINESS", "name": "Apex Harbor Logistics LLC", "country": "US"},
            {"id": "ENT-CP", "entity_type": "BUSINESS", "name": "Boreal Offshore Holdings Ltd", "country": "KY"},
        ],
        accounts=[
            {"id": "ACCT-S1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-C1", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-1",
                "entity_id": "ENT-SUBJ",
                "account_id": "ACCT-S1",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
            {
                "id": "REL-2",
                "entity_id": "ENT-CP",
                "account_id": "ACCT-C1",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        transactions=[
            {
                "id": f"TX-WB-0{i}",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-S1",
                "target_account_id": "ACCT-C1",
                "amount": "9400.00",
                "currency": "USD",
                "event_at": f"2026-07-10T1{i}:00:00Z",
                "posted_at": f"2026-07-10T1{i}:00:05Z",
                "payment_format": "Cash",
            }
            for i in (1, 2, 3)
        ],
    )


def _benign_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="workbench_benign",
        entities=[
            {"id": "ENT-CLEAN", "entity_type": "PERSON", "name": "Jordan Patel", "country": "US"},
            {"id": "ENT-MERCH", "entity_type": "BUSINESS", "name": "Northside Bakery Inc", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-CL-1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-MR-1", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-C1",
                "entity_id": "ENT-CLEAN",
                "account_id": "ACCT-CL-1",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
            {
                "id": "REL-C2",
                "entity_id": "ENT-MERCH",
                "account_id": "ACCT-MR-1",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        transactions=[
            {
                "id": "TX-COFFEE-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-CL-1",
                "target_account_id": "ACCT-MR-1",
                "amount": "18.50",
                "currency": "USD",
                "event_at": "2026-07-10T09:00:00Z",
                "posted_at": "2026-07-10T09:00:02Z",
                "payment_format": "ACH",
            }
        ],
    )


@contextmanager
def _loopback_http_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
) -> Iterator[str]:
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_azure_openai_adapter_claim_ir_apikey_and_managed_identity_loopback() -> None:
    """Prove AzureOpenAIAdapter supports api-key & Managed Identity Bearer tokens, strict ClaimIR JSON schema & secret scrubbing."""
    assert argus_verify.AzureOpenAIAdapter is AzureOpenAIAdapter
    led = _structuring_ledger()
    ir = ClaimIR(
        case_id="CASE-AOAI-01",
        subject_id="ENT-SUBJ",
        event_legs=tuple(EventLegBinding(binding_id=f"L{i}", event_id=f"TX-WB-0{i}") for i in (1, 2, 3)),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-USD",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-WB-01", "TX-WB-02", "TX-WB-03"),
                claim_id="CLM-USD",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                entity_id="ENT-SUBJ",
                account_id="ACCT-S1",
                event_id="TX-WB-01",
                claim_id="CLM-OWN",
            ),
        ),
        methodology_note="Azure AI Foundry gpt-4.1-mini ClaimIR synthesis.",
    )
    sub = ClaimIRSubmission(
        claim_ir=ir,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=("STRUCTURING",),
    )
    content_json = json.dumps(sub.model_dump(mode="json"))
    seen_requests: list[dict[str, Any]] = []
    malformed_mode = {"bad": False}

    class _AoaiHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            cl = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(cl)
            seen_requests.append({
                "path": self.path,
                "api_key": self.headers.get("api-key"),
                "auth": self.headers.get("Authorization"),
                "body": json.loads(raw.decode("utf-8")),
            })
            resp_obj: dict[str, Any] = {"bad": True} if malformed_mode["bad"] else {
                "choices": [{"message": {"content": content_json}}]
            }
            out = json.dumps(resp_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _loopback_http_server(_AoaiHandler) as url:
        # 1. API-key mode + ClaimIR json_schema structured outputs
        adapter_key = AzureOpenAIAdapter(
            endpoint=url,
            deployment="gpt-4.1-mini",
            api_key="az-super-secret-key-9999",
            allow_loopback_http=True,
            use_claim_ir_json_schema=True,
        )
        assert "az-super-secret-key-9999" not in repr(adapter_key)
        run = propose_with_repair(
            adapter_key,
            led,
            case_id="CASE-AOAI-01",
            subject_id="ENT-SUBJ",
            ingestion_mode="claim_ir",
        )
        assert run.succeeded and run.proposal is not None
        assert run.proposal.proposer_model == "azure_openai:gpt-4.1-mini"
        assert "/openai/deployments/gpt-4.1-mini/chat/completions?api-version=2025-01-01-preview" in seen_requests[0]["path"]
        assert seen_requests[0]["api_key"] == "az-super-secret-key-9999"
        assert seen_requests[0]["body"]["response_format"]["type"] == "json_schema"

        # 2. Managed Identity token_provider Bearer mode
        adapter_mi = AzureOpenAIAdapter(
            endpoint=url,
            deployment="gpt-4.1",
            token_provider=lambda: "mi-bearer-token-1234",
            allow_loopback_http=True,
        )
        prop_mi = adapter_mi.propose_claim_ir(case_id="CASE-AOAI-01", subject_id="ENT-SUBJ", ledger=led)
        assert prop_mi.case_id == "CASE-AOAI-01"
        assert seen_requests[1]["auth"] == "Bearer mi-bearer-token-1234"
        assert seen_requests[1]["api_key"] is None

        # 3. Direct bearer_token mode
        adapter_bt = AzureOpenAIAdapter(
            endpoint=url,
            deployment="gpt-4.1-mini",
            bearer_token="direct-bearer-5678",
            allow_loopback_http=True,
        )
        assert adapter_bt.propose_claim_ir(case_id="CASE-AOAI-01", subject_id="ENT-SUBJ", ledger=led).case_id == "CASE-AOAI-01"
        assert seen_requests[2]["auth"] == "Bearer direct-bearer-5678"

        # 4. Malformed response envelope fails closed
        malformed_mode["bad"] = True
        with pytest.raises(LLMAdapterValidationError, match="Malformed Azure OpenAI"):
            adapter_key.propose_claim_ir(case_id="CASE-AOAI-01", subject_id="ENT-SUBJ", ledger=led)

    # 5. Config fail-closed guards
    with pytest.raises(LLMAdapterConfigError):
        AzureOpenAIAdapter(endpoint="", deployment="gpt-4.1-mini")
    with pytest.raises(LLMAdapterConfigError):
        AzureOpenAIAdapter(endpoint="https://argus.openai.azure.com", deployment="")
    with pytest.raises(LLMAdapterConfigError):
        AzureOpenAIAdapter(endpoint="https://argus.openai.azure.com", deployment="gpt-4.1-mini", api_version="")
    with pytest.raises(LLMAdapterConfigError):
        AzureOpenAIAdapter(
            endpoint="https://argus.openai.azure.com",
            deployment="gpt-4.1-mini",
            token_provider=lambda: "   ",
        )._resolve_auth_headers()
    with pytest.raises(LLMAdapterConfigError):
        AzureOpenAIAdapter(
            endpoint="https://argus.openai.azure.com",
            deployment="gpt-4.1-mini",
            api_key="",
        )._resolve_auth_headers()


def test_azure_managed_identity_token_sidecar_and_azkv_uri(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove loopback Container Apps Managed Identity token exchange & zero-secret azkv:// resolution."""
    assert argus_verify.fetch_azure_managed_identity_token is fetch_azure_managed_identity_token
    real_signer = Ed25519Signer.generate()
    seen_mi_headers: list[str] = []

    class _MiHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hdr = self.headers.get("X-IDENTITY-HEADER", "")
            seen_mi_headers.append(hdr)
            if hdr != "secret-aca-mi-header":
                self.send_response(403)
                self.end_headers()
                return
            out = json.dumps({"access_token": "aca-vault-token-xyz"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    class _KvHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            assert self.headers.get("Authorization") == "Bearer aca-vault-token-xyz"
            cl = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(cl).decode("utf-8"))
            raw_val = str(body["value"])
            padded = raw_val + "=" * ((4 - len(raw_val) % 4) % 4)
            msg = base64.urlsafe_b64decode(padded.encode("ascii"))
            sig = real_signer.sign_bytes(msg)
            out = json.dumps({"value": base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _loopback_http_server(_MiHandler) as mi_url, _loopback_http_server(_KvHandler) as kv_url:
        tok = fetch_azure_managed_identity_token(
            "https://vault.azure.net",
            client_id="00000000-0000-0000-0000-000000000001",
            identity_endpoint=f"{mi_url}/msi/token",
            identity_header="secret-aca-mi-header",
        )
        assert tok == "aca-vault-token-xyz"

        # Wire automatically via resolve_signer_from_uri("azkv://...") with zero ARGUS_AZKV_TOKEN!
        monkeypatch.delenv("ARGUS_AZKV_TOKEN", raising=False)
        monkeypatch.delenv("AZURE_KEYVAULT_TOKEN", raising=False)
        monkeypatch.setenv("IDENTITY_ENDPOINT", f"{mi_url}/msi/token")
        monkeypatch.setenv("IDENTITY_HEADER", "secret-aca-mi-header")
        kv_netloc = kv_url.removeprefix("http://")
        resolved = resolve_signer_from_uri(
            f"azkv://{kv_netloc}/argus-key/v1?scheme=http",
            public_key_pem=real_signer.public_key_pem(),
            allow_insecure_loopback_http=True,
        )
        assert isinstance(resolved, AzureKeyVaultSigner)
        sig_b64 = resolved.sign_digest(b"argus.bundle.payload.v1", "a" * 64)
        assert len(sig_b64) > 20

        # Non-200 from MI sidecar fails closed
        with pytest.raises(KMSError, match="HTTP 403"):
            fetch_azure_managed_identity_token(
                identity_endpoint=f"{mi_url}/msi/token",
                identity_header="wrong-header",
            )

    # SSRF & config fail-closed guards
    with pytest.raises(KMSError, match="non-loopback"):
        fetch_azure_managed_identity_token(
            identity_endpoint="http://169.254.169.254/metadata/identity/oauth2/token",
            identity_header="hdr",
        )
    with pytest.raises(KMSError, match="unavailable"):
        fetch_azure_managed_identity_token(identity_endpoint="", identity_header="")
    with pytest.raises(KMSError, match="control character"):
        fetch_azure_managed_identity_token(identity_endpoint="http://127.0.0.1:8080/tok", identity_header="bad\r\nhdr")


def test_workbench_overview_graph_faq4_and_live_investigation_routes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove /v1/workbench/{overview,case,faq4-clear,investigate} end-to-end with zero salt leakage."""
    monkeypatch.delenv("ARGUS_AZURE_OPENAI_ENDPOINT", raising=False)
    monkeypatch.delenv("AZURE_OPENAI_ENDPOINT", raising=False)
    app = create_sidecar_app()
    client = TestClient(app)

    # 1. Overview exposes showcase cases, Canary summary, and cloud capability flags (0 salts)
    r_ov = client.get("/v1/workbench/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert ov["canary"]["total_cases"] >= 80
    assert ov["canary"]["false_positives"] == 0 and ov["canary"]["false_negatives"] == 0
    slugs = {c["target_id"] for c in ov["cases"]}
    assert {"demo", "demo-hole-open", "demo-tampered"}.issubset(slugs)
    assert "salt_hex" not in r_ov.text and "BEGIN PRIVATE KEY" not in r_ov.text

    # 2. Case endpoint returns synchronized ViewModel + Interactive Graph Forensics payload
    for slug, expected_verdict in (
        ("demo", "VERIFIED_MLRO_APPROVED"),
        ("demo-hole-open", "MLRO_HOLE_OPEN"),
        ("demo-tampered", "TAMPERED_OR_FAILED"),
    ):
        r_case = client.get(f"/v1/workbench/case/{slug}")
        assert r_case.status_code == 200
        data = r_case.json()
        assert data["view_model"]["verdict"] == expected_verdict
        assert data["view_model"]["panel_crypto_cose"]["case_id"]
        assert isinstance(data["view_model"]["panel_narrative_tour"]["sections"], list)
        all_spans = data["view_model"]["panel_narrative_tour"]["all_spans"]
        if all_spans:
            assert isinstance(all_spans[0]["linked_tx_ids"], list)
            assert isinstance(all_spans[0]["span_start"], int)
        assert data["view_model"]["webcrypto_envelope"]["payload_digest"]
        assert isinstance(data["graph"]["nodes"], list) and len(data["graph"]["nodes"]) >= 2
        assert isinstance(data["graph"]["edges"], list) and len(data["graph"]["edges"]) >= 1
        assert isinstance(data["graph"]["timeline"], list) and len(data["graph"]["timeline"]) >= 1
        assert "salt_hex" not in r_case.text

    assert client.get("/v1/workbench/case/nonexistent-id-xyz").status_code == 404

    # 3. FinCEN FAQ-4 zero-token deterministic clearance: clean clears, structuring refutes (409)!
    benign = _benign_ledger()
    r_clear = client.post(
        "/v1/workbench/faq4-clear",
        json={"case_id": "CASE-FAQ4-BENIGN", "subject_id": "ENT-CLEAN", "ledger": benign.to_dict()},
    )
    assert r_clear.status_code == 200
    clear_data = r_clear.json()
    assert clear_data["cleared"] is True and clear_data["tokens_used"] == 0
    assert client.get(clear_data["workbench_case_url"]).status_code == 200

    structuring = _structuring_ledger()
    r_refute = client.post(
        "/v1/workbench/faq4-clear",
        json={"case_id": "CASE-FAQ4-STRUCT", "subject_id": "ENT-SUBJ", "ledger": structuring.to_dict()},
    )
    assert r_refute.status_code == 409

    # 4. Live Investigation Studio: deterministic ClaimIR -> Z3 -> Seal -> Interactive Case
    r_inv = client.post(
        "/v1/workbench/investigate",
        json={
            "case_id": "CASE-STUDIO-01",
            "subject_id": "ENT-SUBJ",
            "ledger": structuring.to_dict(),
            "proposer_mode": "deterministic_claim_ir",
            "disposition": "SAR_ESCALATION_DRAFT",
        },
    )
    assert r_inv.status_code == 200
    inv_data = r_inv.json()
    assert inv_data["verified"] is True
    assert client.get(inv_data["workbench_case_url"]).status_code == 200

    # Defensive SAR on benign $18.50 coffee is caught fail-closed (verified=False, UNGROUNDED_DEFENSIVE_SAR)
    r_def = client.post(
        "/v1/workbench/investigate",
        json={
            "case_id": "CASE-DEFENSIVE-01",
            "subject_id": "ENT-CLEAN",
            "ledger": benign.to_dict(),
            "proposer_mode": "deterministic_claim_ir",
            "disposition": "SAR_ESCALATION_DRAFT",
        },
    )
    assert r_def.status_code == 200
    def_data = r_def.json()
    assert def_data["verified"] is False
    assert any(v["code"] == "UNGROUNDED_DEFENSIVE_SAR" for v in def_data["violations"])

    # Azure OpenAI mode without configured endpoint returns structured 503
    r_aoai_503 = client.post(
        "/v1/workbench/investigate",
        json={
            "case_id": "CASE-AOAI-503",
            "subject_id": "ENT-SUBJ",
            "ledger": structuring.to_dict(),
            "proposer_mode": "azure_openai",
        },
    )
    assert r_aoai_503.status_code == 503

    # Live Azure OpenAI + Managed Identity end-to-end loopback test (zero mocks)
    ir_live = ClaimIR(
        case_id="CASE-STUDIO-AOAI",
        subject_id="ENT-SUBJ",
        event_legs=tuple(EventLegBinding(binding_id=f"L{i}", event_id=f"TX-WB-0{i}") for i in (1, 2, 3)),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-USD",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-WB-01", "TX-WB-02", "TX-WB-03"),
                claim_id="CLM-USD",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                entity_id="ENT-SUBJ",
                account_id="ACCT-S1",
                event_id="TX-WB-01",
                claim_id="CLM-OWN",
            ),
        ),
        methodology_note="Loopback Azure OpenAI gpt-4.1-mini live ClaimIR synthesis.",
    )
    sub_live = ClaimIRSubmission(
        claim_ir=ir_live,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=("STRUCTURING",),
    )
    live_json = json.dumps(sub_live.model_dump(mode="json"))

    class _StudioMiHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            out = json.dumps({"access_token": "studio-mi-token"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    class _StudioAoaiHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            assert self.headers.get("Authorization") == "Bearer studio-mi-token"
            cl = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(cl)
            out = json.dumps({"choices": [{"message": {"content": live_json}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _loopback_http_server(_StudioMiHandler) as mi_url, _loopback_http_server(_StudioAoaiHandler) as aoai_url:
        monkeypatch.setenv("ARGUS_AZURE_OPENAI_ENDPOINT", aoai_url)
        monkeypatch.delenv("AZURE_OPENAI_API_KEY", raising=False)
        monkeypatch.setenv("IDENTITY_ENDPOINT", f"{mi_url}/msi/token")
        monkeypatch.setenv("IDENTITY_HEADER", "studio-mi-hdr")
        monkeypatch.setenv("ARGUS_ALLOW_LOOPBACK_LLM", "true")
        r_aoai_ok = client.post(
            "/v1/workbench/investigate",
            json={
                "case_id": "CASE-STUDIO-AOAI",
                "subject_id": "ENT-SUBJ",
                "ledger": structuring.to_dict(),
                "proposer_mode": "azure_openai",
                "disposition": "SAR_ESCALATION_DRAFT",
            },
        )
        assert r_aoai_ok.status_code == 200, r_aoai_ok.text
        aoai_data = r_aoai_ok.json()
        assert aoai_data["verified"] is True
        assert client.get(aoai_data["workbench_case_url"]).status_code == 200
