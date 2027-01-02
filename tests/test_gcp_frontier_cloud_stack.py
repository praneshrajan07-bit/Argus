"""Zero-Mock Verification Suite for ARGUS $300 Google Cloud Frontier-to-Transcendence Stack (ADR-029).

Zero `unittest.mock` usage: exercises real loopback `ThreadingHTTPServer` endpoints emulating
Google Cloud Metadata Server, Google Cloud KMS (`EC_SIGN_ED25519` + NIST FIPS 204
`PQ_SIGN_ML_DSA_65_EXTERNAL_MU`), Vertex AI Gemini `:generateContent`, and Cloud Storage WORM
(`ifGenerationMatch=0`), plus real native FIPS 204 ML-DSA-65 + Ed25519 cryptography, real Z3/exact
verification, real FastAPI `TestClient`, real Terraform FinOps & WIF auditing, and real GCP
3 a.m. operator control-plane logic (`M500`–`M503`).
"""
from __future__ import annotations

import base64
import http.server
import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

import argus_verify
from argus_verify.capabilities import (
    assess_vault_kek_portability,
    is_non_loopback_runtime,
    validate_runtime_environment_config,
)
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
)
from argus_verify.crypto import (
    HYBRID_PQC_PROTOCOL_PREFIX,
    Ed25519Signer,
    is_mldsa65_available,
    verify_ed25519_signature,
    verify_hybrid_ed25519_mldsa65_signature,
)
from argus_verify.kms import (
    GoogleCloudKMSSigner,
    KMSError,
    SplitCustodyHybridSigner,
    _mldsa65_raw_public_to_pem,
    compute_mldsa65_external_mu,
    fetch_gcp_metadata_token,
    resolve_signer_from_uri,
)
from argus_verify.ledger import CanonicalLedger
from argus_verify.llm_adapter import (
    LLMAdapterConfigError,
    LLMAdapterValidationError,
    VertexAIGeminiAdapter,
    propose_with_repair,
)
from argus_verify.proposer import ClaimIRSubmission
from argus_verify.server import (
    _discover_platform_allowed_hosts,
    create_sidecar_app,
    mirror_bundle_to_gcs_worm,
)
from argus_verify.ui.showcase import (
    build_firebase_hosting_config,
    export_static_inspector_bundle,
    public_site_config,
)
from scripts.ops_control import (
    _normalize_cloud_run_revisions,
    audit_gcp_wif_provider,
    estimate_monthly_gcp_cost_usd,
    select_current_serving_revision,
    select_verified_lkg_revision,
)
from scripts.ops_control import main as ops_control_main
from scripts.pre_commit_guard import check_files_hygiene
from scripts.verify_deployment import (
    audit_gcp_release_workflow_policy,
    audit_gcp_terraform_finops_and_sovereignty_policy,
)
from scripts.verify_deployment import main as verify_deploy_cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent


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


def _structuring_ledger() -> CanonicalLedger:
    return CanonicalLedger.build(
        namespace="gcp_vertex_structuring",
        entities=[
            {"id": "ENT-SUBJ", "entity_type": "BUSINESS", "name": "Pacific Freight Holdings LLC", "country": "US"},
            {"id": "ENT-CP", "entity_type": "BUSINESS", "name": "Strait Offshore Ltd", "country": "KY"},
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
                "id": f"TX-GCP-0{i}",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-S1",
                "target_account_id": "ACCT-C1",
                "amount": "9400.00",
                "currency": "USD",
                "event_at": f"2026-08-10T1{i}:00:00Z",
                "posted_at": f"2026-08-10T1{i}:00:05Z",
                "payment_format": "Cash",
            }
            for i in (1, 2, 3)
        ],
    )


def _valid_claim_ir_json(case_id: str = "CASE-VAI-01") -> str:
    ir = ClaimIR(
        case_id=case_id,
        subject_id="ENT-SUBJ",
        event_legs=tuple(EventLegBinding(binding_id=f"L{i}", event_id=f"TX-GCP-0{i}") for i in (1, 2, 3)),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-USD",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-GCP-01", "TX-GCP-02", "TX-GCP-03"),
                claim_id="CLM-USD",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-1",
                entity_id="ENT-SUBJ",
                account_id="ACCT-S1",
                event_id="TX-GCP-01",
                claim_id="CLM-OWN",
            ),
        ),
        methodology_note="Vertex AI Gemini ClaimIR synthesis grounded in cash transfers.",
    )
    sub = ClaimIRSubmission(
        claim_ir=ir,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=("STRUCTURING",),
    )
    return json.dumps(sub.model_dump(mode="json"))


def test_gcp_metadata_token_enforces_flavor_host_scope_and_no_redirects() -> None:
    """Prove fetch_gcp_metadata_token requires Metadata-Flavor: Google, allowlisted scopes & loopback/metadata host (kills M501)."""
    assert argus_verify.fetch_gcp_metadata_token is fetch_gcp_metadata_token
    mode = {"behavior": "ok"}
    seen_headers: list[dict[str, str | None]] = []

    class _MetaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            flavor = self.headers.get("Metadata-Flavor")
            seen_headers.append({"path": self.path, "flavor": flavor})
            if flavor != "Google":
                self.send_response(403)
                self.end_headers()
                return
            beh = mode["behavior"]
            if beh == "redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/stolen")
                self.end_headers()
                return
            if beh == "500":
                self.send_response(500)
                self.end_headers()
                return
            if beh == "bad_json":
                body = b"not-json"
            elif beh == "missing_tok":
                body = b'{"token_type":"Bearer"}'
            elif beh == "oversized":
                body = b"x" * (600 * 1024)
            elif beh == "bad_exp":
                body = b'{"access_token":"gcp-meta-tok-badexp","expires_in":"invalid","token_type":"Bearer"}'
            else:
                body = b'{"access_token":"gcp-meta-tok-987654","expires_in":3599,"token_type":"Bearer"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _loopback_http_server(_MetaHandler) as url:
        tok = fetch_gcp_metadata_token(
            "https://www.googleapis.com/auth/cloudkms",
            metadata_endpoint=url,
        )
        assert tok == "gcp-meta-tok-987654"
        assert seen_headers[0]["flavor"] == "Google"
        assert "/computeMetadata/v1/instance/service-accounts/default/token" in str(seen_headers[0]["path"])

        mode["behavior"] = "redirect"
        with pytest.raises(KMSError, match="redirect"):
            fetch_gcp_metadata_token(metadata_endpoint=url)

        mode["behavior"] = "500"
        with pytest.raises(KMSError, match="HTTP 500"):
            fetch_gcp_metadata_token(metadata_endpoint=url)

        mode["behavior"] = "bad_json"
        with pytest.raises(KMSError, match="Malformed JSON"):
            fetch_gcp_metadata_token(metadata_endpoint=url)

        mode["behavior"] = "missing_tok"
        with pytest.raises(KMSError, match="access_token"):
            fetch_gcp_metadata_token(metadata_endpoint=url)

        mode["behavior"] = "oversized"
        with pytest.raises(KMSError, match="MAX_KMS_RESPONSE_BYTES"):
            fetch_gcp_metadata_token(metadata_endpoint=url)

        # Caching path (both valid numeric expires_in and malformed expires_in fallback)
        mode["behavior"] = "ok"
        hits_before = len(seen_headers)
        assert fetch_gcp_metadata_token(metadata_endpoint=url, use_cache=True) == "gcp-meta-tok-987654"
        assert fetch_gcp_metadata_token(metadata_endpoint=url, use_cache=True) == "gcp-meta-tok-987654"
        assert len(seen_headers) == hits_before + 1

        mode["behavior"] = "bad_exp"
        assert (
            fetch_gcp_metadata_token(
                "https://www.googleapis.com/auth/devstorage.read_write",
                metadata_endpoint=url,
                use_cache=True,
            )
            == "gcp-meta-tok-badexp"
        )

    # Unreachable closed loopback port raises KMSError transport error
    with pytest.raises(KMSError, match="transport error"):
        fetch_gcp_metadata_token(metadata_endpoint=url, timeout_s=0.5)

    # Host & scope fail-closed guards
    with pytest.raises(KMSError, match="untrusted GCP metadata endpoint"):
        fetch_gcp_metadata_token(metadata_endpoint="http://evil.example.com")
    with pytest.raises(KMSError, match="untrusted GCP metadata endpoint"):
        fetch_gcp_metadata_token(metadata_endpoint="https://metadata.google.internal")
    with pytest.raises(KMSError, match="Unsupported GCP metadata OAuth2 scope"):
        fetch_gcp_metadata_token("https://www.googleapis.com/auth/admin.directory.user")


def test_google_cloud_kms_ed25519_and_fips204_mldsa65_split_custody_loopback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Prove GoogleCloudKMSSigner supports EC_SIGN_ED25519, PQ_SIGN_ML_DSA_65_EXTERNAL_MU, split:// URI & self-verification (kills M502)."""
    assert argus_verify.GoogleCloudKMSSigner is GoogleCloudKMSSigner
    assert argus_verify.compute_mldsa65_external_mu is compute_mldsa65_external_mu

    ed_local = Ed25519Signer.generate()
    ed_pub_pem = ed_local.public_key_pem()

    has_pq = is_mldsa65_available()
    pq_priv: Any = None
    pq_pub_pem: bytes | None = None
    pq_raw_pub: bytes | None = None
    if has_pq:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        pq_priv = MLDSA65PrivateKey.generate()
        pq_pub = pq_priv.public_key()
        pq_pub_pem = pq_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pq_raw_pub = pq_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        # Verify raw NIST_PQC -> SPKI PEM round-trip matches OpenSSL byte-for-byte
        assert _mldsa65_raw_public_to_pem(pq_raw_pub) == pq_pub_pem

    ed_res = "projects/argus-test/locations/us-central1/keyRings/ring1/cryptoKeys/ed-key/cryptoKeyVersions/1"
    pq_res = "projects/argus-test/locations/us-central1/keyRings/ring1/cryptoKeys/pq-key/cryptoKeyVersions/1"
    tamper_sig = {"ed": False, "pq": False, "pub_mode": "pem", "missing_sig": False}
    seen_mu_payloads: list[dict[str, Any]] = []
    # Track expected (transcript, context) for externalMu verification on the loopback emulator
    pending_sign_inputs: dict[bytes, tuple[bytes, bytes]] = {}

    class _GcpKmsHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("Authorization") != "Bearer gcp-kms-live-tok":
                self.send_response(401)
                self.end_headers()
                return
            if self.path == f"/v1/{ed_res}/publicKey":
                pm = tamper_sig["pub_mode"]
                if pm == "data_pem":
                    body = json.dumps({"publicKey": {"data": base64.b64encode(ed_pub_pem).decode("ascii")}}).encode("utf-8")
                elif pm == "data_der":
                    ed_der_b = serialization.load_pem_public_key(ed_pub_pem).public_bytes(
                        encoding=serialization.Encoding.DER,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    body = json.dumps({"publicKey": {"data": base64.b64encode(ed_der_b).decode("ascii")}}).encode("utf-8")
                elif pm == "missing":
                    body = b"{}"
                else:
                    body = json.dumps({"pem": ed_pub_pem.decode("ascii"), "algorithm": "EC_SIGN_ED25519"}).encode("utf-8")
            elif self.path == f"/v1/{pq_res}/publicKey?publicKeyFormat=NIST_PQC" and pq_raw_pub is not None:
                body = json.dumps({
                    "publicKey": {"data": base64.b64encode(pq_raw_pub).decode("ascii")},
                    "algorithm": "PQ_SIGN_ML_DSA_65_EXTERNAL_MU",
                }).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            if self.headers.get("Authorization") != "Bearer gcp-kms-live-tok":
                self.send_response(401)
                self.end_headers()
                return
            cl = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(cl).decode("utf-8"))
            if self.path == f"/v1/{ed_res}:asymmetricSign":
                if tamper_sig["missing_sig"]:
                    out = b"{}"
                else:
                    msg = base64.b64decode(req["data"])
                    sig = bytearray(ed_local.sign_bytes(msg))
                    if tamper_sig["ed"]:
                        sig[0] ^= 0xFF
                    out = json.dumps({"signature": base64.b64encode(bytes(sig)).decode("ascii")}).encode("utf-8")
            elif self.path == f"/v1/{pq_res}:asymmetricSign" and pq_priv is not None:
                seen_mu_payloads.append(req)
                if "digest" in req and "externalMu" in req["digest"]:
                    mu_bytes = base64.b64decode(req["digest"]["externalMu"])
                    assert len(mu_bytes) == 64
                    assert mu_bytes in pending_sign_inputs, "Cloud KMS externalMu must match FIPS 204 mu"
                    orig_msg, orig_ctx = pending_sign_inputs[mu_bytes]
                    sig = bytearray(pq_priv.sign(orig_msg, context=orig_ctx))
                else:
                    raw_msg = base64.b64decode(req["data"])
                    sig = bytearray(pq_priv.sign(raw_msg, context=b""))
                if tamper_sig["pq"]:
                    sig[0] ^= 0xFF
                out = json.dumps({"signature": base64.b64encode(bytes(sig)).decode("ascii")}).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _loopback_http_server(_GcpKmsHandler) as base_url:
        # 1. Classical Ed25519 via auto-fetched /publicKey PEM + sign_digest
        gcp_ed = GoogleCloudKMSSigner(
            key_version_name=ed_res,
            key_spec="ED25519",
            token_provider=lambda: "gcp-kms-live-tok",
            endpoint_url=base_url,
            allow_insecure_loopback_http=True,
        )
        assert "gcp-kms-live-tok" not in repr(gcp_ed)
        assert gcp_ed.key_version_name == ed_res
        assert gcp_ed.algorithm == "Ed25519"
        digest_hex = "a" * 64
        sig_b64 = gcp_ed.sign_digest(b"argus.bundle.sig.v1", digest_hex)
        ok_ed, err_ed = verify_ed25519_signature(ed_pub_pem, b"argus.bundle.sig.v1", digest_hex, sig_b64)
        assert ok_ed is True and err_ed is None

        # Tampered Ed25519 signature MUST fail closed at self-verification
        tamper_sig["ed"] = True
        with pytest.raises(KMSError, match="self-verification failed"):
            gcp_ed.sign_digest(b"argus.bundle.sig.v1", digest_hex)
        tamper_sig["ed"] = False

        # Wrong method for key spec fails closed
        with pytest.raises(KMSError, match="ML_DSA_65"):
            gcp_ed.sign_mldsa65_bytes(b"hello")

        # Exercise /publicKey fallback formats (publicKey.data PEM/DER/missing) & missing signature & empty token
        tamper_sig["pub_mode"] = "data_pem"
        assert GoogleCloudKMSSigner(
            key_version_name=ed_res,
            bearer_token="gcp-kms-live-tok",
            endpoint_url=base_url,
            allow_insecure_loopback_http=True,
        ).public_key_pem() == ed_pub_pem
        tamper_sig["pub_mode"] = "data_der"
        assert GoogleCloudKMSSigner(
            key_version_name=ed_res,
            bearer_token="gcp-kms-live-tok",
            endpoint_url=base_url,
            allow_insecure_loopback_http=True,
        ).key_id == gcp_ed.key_id
        tamper_sig["pub_mode"] = "missing"
        with pytest.raises(KMSError, match="missing usable"):
            GoogleCloudKMSSigner(
                key_version_name=ed_res,
                bearer_token="gcp-kms-live-tok",
                endpoint_url=base_url,
                allow_insecure_loopback_http=True,
            )
        tamper_sig["pub_mode"] = "pem"
        tamper_sig["missing_sig"] = True
        with pytest.raises(KMSError, match="missing 'signature'"):
            gcp_ed.sign_bytes(b"missing-sig")
        tamper_sig["missing_sig"] = False
        with pytest.raises(KMSError, match="empty bearer token"):
            GoogleCloudKMSSigner(
                key_version_name=ed_res,
                token_provider=lambda: "   ",
                endpoint_url=base_url,
                public_key_pem=ed_pub_pem,
                allow_insecure_loopback_http=True,
            ).sign_bytes(b"empty-tok")

        # gcpkms:// URI with ?pub= file AND keyless metadata server token fallback
        pub_file = tmp_path / "ed_pub.pem"
        pub_file.write_bytes(ed_pub_pem)
        monkeypatch.delenv("ARGUS_GCP_KMS_TOKEN", raising=False)
        monkeypatch.delenv("GCP_ACCESS_TOKEN", raising=False)

        class _KmsMetaHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                b = b'{"access_token":"gcp-kms-live-tok","expires_in":3600}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        with _loopback_http_server(_KmsMetaHandler) as meta_url:
            monkeypatch.setenv("ARGUS_GCP_METADATA_ENDPOINT", meta_url)
            uri_meta = f"gcpkms://{ed_res}?key_spec=ED25519&endpoint={quote(base_url, safe='')}&pub={quote(str(pub_file), safe='')}"
            meta_signer = resolve_signer_from_uri(uri_meta, allow_insecure_loopback_http=True)
            assert isinstance(meta_signer, GoogleCloudKMSSigner)
            assert len(meta_signer.sign_bytes(b"keyless-meta-sign")) == 64

        if has_pq and pq_pub_pem is not None:
            # 2. Native FIPS 204 ML-DSA-65 External-Mu + SplitCustodyHybridSigner + split:// URI resolution
            monkeypatch.setenv("ARGUS_GCP_KMS_TOKEN", "gcp-kms-live-tok")
            ed_uri = f"gcpkms://{ed_res}?key_spec=ED25519&endpoint={quote(base_url, safe='')}"
            pq_uri = f"gcpkms://{pq_res}?key_spec=ML_DSA_65&endpoint={quote(base_url, safe='')}"
            split_uri = f"split://?ed25519={quote(ed_uri, safe='')}&mldsa65={quote(pq_uri, safe='')}"

            resolved = resolve_signer_from_uri(split_uri, allow_insecure_loopback_http=True)
            assert isinstance(resolved, SplitCustodyHybridSigner)
            assert resolved.key_id.startswith("hybrid-ed25519-mldsa65:")

            # Pre-register expected hybrid transcript mu so loopback KMS emulator verifies exact FIPS 204 mu!
            from argus_verify.crypto import _ed25519_pub_and_spki_der, _hybrid_signing_input, _mldsa65_pub_and_spki_der

            _, ed_der = _ed25519_pub_and_spki_der(ed_pub_pem)
            _, pq_der = _mldsa65_pub_and_spki_der(pq_pub_pem)
            transcript = _hybrid_signing_input(b"argus.bundle.sig.v1", digest_hex, ed_der, pq_der)
            expected_mu = compute_mldsa65_external_mu(pq_pub_pem, transcript, context=HYBRID_PQC_PROTOCOL_PREFIX)
            pending_sign_inputs[expected_mu] = (transcript, HYBRID_PQC_PROTOCOL_PREFIX)

            hyb_env = resolved.sign_digest(b"argus.bundle.sig.v1", digest_hex)
            ok_h, err_h = verify_hybrid_ed25519_mldsa65_signature(
                hyb_env,
                b"argus.bundle.sig.v1",
                digest_hex,
                ed25519_public_key_pem=ed_pub_pem,
                mldsa65_public_key_pem=pq_pub_pem,
                expected_key_id=resolved.key_id,
            )
            assert ok_h is True and err_h is None
            assert "externalMu" in seen_mu_payloads[-1]["digest"]

            # COSE raw ML-DSA-65 signing with empty context also works
            cose_msg = b"cose-sig-structure-bytes"
            cose_mu = compute_mldsa65_external_mu(pq_pub_pem, cose_msg, context=b"")
            pending_sign_inputs[cose_mu] = (cose_msg, b"")
            cose_sig = resolved.sign_mldsa65_bytes(cose_msg, context=b"")
            assert len(cose_sig) == 3309

            # Tampered ML-DSA-65 signature MUST fail closed at self-verification (kills M502!)
            tamper_sig["pq"] = True
            with pytest.raises(KMSError, match="ML-DSA-65.*self-verification failed"):
                resolved.sign_mldsa65_bytes(cose_msg, context=b"")
            tamper_sig["pq"] = False

            # Pure PQ_SIGN_ML_DSA_65 (use_external_mu=False) works with empty context and refuses non-empty context
            pq_raw_signer = GoogleCloudKMSSigner(
                key_version_name=pq_res,
                key_spec="ML_DSA_65",
                use_external_mu=False,
                bearer_token="gcp-kms-live-tok",
                endpoint_url=base_url,
                public_key_pem=pq_pub_pem,
                allow_insecure_loopback_http=True,
            )
            assert len(pq_raw_signer.sign_mldsa65_bytes(cose_msg, context=b"")) == 3309
            with pytest.raises(KMSError, match="use_external_mu=True"):
                pq_raw_signer.sign_mldsa65_bytes(cose_msg, context=HYBRID_PQC_PROTOCOL_PREFIX)
            with pytest.raises(KMSError, match="SplitCustodyHybridSigner"):
                pq_raw_signer.sign_digest(b"argus.bundle.sig.v1", digest_hex)
            with pytest.raises(KMSError, match="ED25519"):
                pq_raw_signer.sign_bytes(b"hello")
            with pytest.raises(KMSError, match="255 bytes"):
                compute_mldsa65_external_mu(pq_pub_pem, b"m", context=b"x" * 256)

    # Validation & SSRF guards
    with pytest.raises(KMSError, match="full resource name"):
        GoogleCloudKMSSigner(key_version_name="projects/p/bad", bearer_token="t")
    with pytest.raises(KMSError, match="Malformed GCP KMS key version name"):
        GoogleCloudKMSSigner(
            key_version_name="projects/p/locations/l/wrongSeg/r/cryptoKeys/k/cryptoKeyVersions/1",
            bearer_token="t",
        )
    with pytest.raises(KMSError, match="Forbidden control or query character"):
        GoogleCloudKMSSigner(
            key_version_name="projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1?x=1",
            bearer_token="t",
        )
    with pytest.raises(KMSError, match="bearer_token or token_provider"):
        GoogleCloudKMSSigner(key_version_name=ed_res)
    with pytest.raises(KMSError, match="1952"):
        _mldsa65_raw_public_to_pem(b"short")
    ssrf_signer = GoogleCloudKMSSigner(
        key_version_name=ed_res,
        bearer_token="t",
        endpoint_url="https://169.254.169.254",
        public_key_pem=ed_pub_pem,
    )
    with pytest.raises(KMSError, match="IMDS SSRF"):
        ssrf_signer.sign_bytes(b"block-imds")


def test_vertex_ai_gemini_adapter_and_sidecar_workbench_cloud_run_integration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove VertexAIGeminiAdapter, Cloud Run K_REVISION/Host/GCS WORM mirroring & Workbench vertex_gemini CaMeL loop."""
    assert argus_verify.VertexAIGeminiAdapter is VertexAIGeminiAdapter
    led = _structuring_ledger()
    content_json = _valid_claim_ir_json("CASE-VAI-01")
    seen_reqs: list[dict[str, Any]] = []
    malformed = {"mode": "ok"}

    class _VertexHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            cl = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(cl).decode("utf-8"))
            seen_reqs.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
            mm = malformed["mode"]
            if mm == "empty_cands":
                resp_obj: dict[str, Any] = {"candidates": []}
            elif mm == "empty_parts":
                resp_obj = {"candidates": [{"content": {"role": "model", "parts": []}}]}
            elif mm == "thought_only":
                resp_obj = {"candidates": [{"content": {"role": "model", "parts": [{"text": content_json, "thought": True}]}}]}
            elif mm == "no_text":
                resp_obj = {"candidates": [{"content": {"role": "model", "parts": [{"inlineData": {}}]}}]}
            else:
                resp_obj = {
                    "candidates": [
                        {
                            "content": {
                                "role": "model",
                                "parts": [
                                    {"text": "internal thought", "thought": True},
                                    {"text": content_json},
                                ],
                            }
                        }
                    ],
                    "usageMetadata": {
                        "promptTokenCount": 900,
                        "candidatesTokenCount": 320,
                        "thoughtsTokenCount": 140,
                        "cachedContentTokenCount": 200,
                    },
                }
            out = json.dumps(resp_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _loopback_http_server(_VertexHandler) as vertex_url:
        adapter = VertexAIGeminiAdapter(
            project_id="argus-verify-prod",
            location="us-central1",
            model="gemini-2.5-flash",
            token_provider=lambda: "vertex-oauth2-secret-9999",
            endpoint_base_url=vertex_url,
            allow_loopback_http=True,
        )
        assert "vertex-oauth2-secret-9999" not in repr(adapter)
        run = propose_with_repair(
            adapter,
            led,
            case_id="CASE-VAI-01",
            subject_id="ENT-SUBJ",
            ingestion_mode="claim_ir",
        )
        assert run.succeeded and run.proposal is not None
        assert run.proposal.proposer_model == "vertex_gemini:gemini-2.5-flash"
        assert "/v1/projects/argus-verify-prod/locations/us-central1/publishers/google/models/gemini-2.5-flash:generateContent" in seen_reqs[0]["path"]
        assert seen_reqs[0]["auth"] == "Bearer vertex-oauth2-secret-9999"
        assert adapter.usage_history[-1].reasoning_tokens == 140
        assert adapter.usage_history[-1].cached_prompt_tokens == 200
        assert Decimal(adapter.usage_history[-1].estimated_cost_usd) > 0

        # Direct bearer_token mode
        adapter_bt = VertexAIGeminiAdapter(
            project_id="argus-verify-prod",
            location="us-central1",
            model="gemini-2.5-pro",
            bearer_token="vertex-direct-tok",
            endpoint_base_url=vertex_url,
            allow_loopback_http=True,
        )
        assert adapter_bt.propose_claim_ir(case_id="CASE-VAI-01", subject_id="ENT-SUBJ", ledger=led).case_id == "CASE-VAI-01"

        # Verify default global endpoint host omits region prefix & sets Gemini 3 thinkingConfig=LOW
        adapter_global = VertexAIGeminiAdapter(
            project_id="argus-verify-prod",
            location="global",
            model="gemini-3-flash-preview",
            bearer_token="vertex-direct-tok",
            endpoint_base_url=vertex_url,
            allow_loopback_http=True,
            use_claim_ir_json_schema=True,
        )
        assert adapter_global.propose_claim_ir(case_id="CASE-VAI-01", subject_id="ENT-SUBJ", ledger=led).case_id == "CASE-VAI-01"
        last_gen_cfg = seen_reqs[-1]["body"]["generationConfig"]
        assert last_gen_cfg["thinkingConfig"] == {"thinkingLevel": "LOW"}
        assert "responseJsonSchema" in last_gen_cfg

        adapter_global_url = VertexAIGeminiAdapter(
            project_id="argus-verify-prod",
            location="global",
            model="gemini-3-flash-preview",
            bearer_token="vertex-direct-tok",
            thinking_level="OFF",
        )
        assert "https://aiplatform.googleapis.com/v1/projects/argus-verify-prod/locations/global/" in repr(adapter_global_url)
        assert adapter_global_url._thinking_level is None

        with pytest.raises(LLMAdapterConfigError, match="thinking_level"):
            VertexAIGeminiAdapter(
                project_id="argus-verify-prod",
                location="global",
                model="gemini-3-flash-preview",
                bearer_token="t",
                thinking_level="EXTREME",
            )

        # Malformed responses, thought-only fallback, _invoke_raw & empty token_provider
        malformed["mode"] = "thought_only"
        assert adapter._invoke_raw("raw-prompt", attempt=1, feedback=None) == content_json
        for bad_mode in ("empty_cands", "empty_parts", "no_text"):
            malformed["mode"] = bad_mode
            with pytest.raises(LLMAdapterValidationError, match="Malformed Vertex AI Gemini"):
                adapter.propose_claim_ir(case_id="CASE-VAI-01", subject_id="ENT-SUBJ", ledger=led)
        malformed["mode"] = "ok"

        with pytest.raises(LLMAdapterConfigError, match="empty bearer token"):
            VertexAIGeminiAdapter(
                project_id="argus-verify-prod",
                location="us-central1",
                model="gemini-2.5-flash",
                token_provider=lambda: "   ",
            )._resolve_auth_headers()

        monkeypatch.setenv("VERTEX_AI_ACCESS_TOKEN", "env-tok-123")
        env_hdrs, _ = VertexAIGeminiAdapter(
            project_id="argus-verify-prod",
            location="us-central1",
            model="gemini-2.5-flash",
        )._resolve_auth_headers()
        assert env_hdrs["Authorization"] == "Bearer env-tok-123"

        # Sidecar Cloud Run K_REVISION, GCP overview capabilities, and live vertex_gemini workbench investigation
        monkeypatch.setenv("K_SERVICE", "argus-verify-api")
        monkeypatch.setenv("K_REVISION", "argus-verify-api-r123-deadbeef")
        monkeypatch.setenv("ARGUS_DEPLOYMENT_PROFILE", "gcp-frontier-300usd")
        monkeypatch.setenv("ARGUS_VERTEX_PROJECT_ID", "argus-verify-prod")
        monkeypatch.setenv("ARGUS_VERTEX_LOCATION", "us-central1")
        monkeypatch.setenv("ARGUS_VERTEX_MODEL", "gemini-2.5-flash")
        monkeypatch.setenv("ARGUS_VERTEX_BASE_URL", vertex_url)
        monkeypatch.setenv("VERTEX_AI_ACCESS_TOKEN", "vertex-sidecar-tok")
        monkeypatch.setenv("ARGUS_ALLOW_LOOPBACK_LLM", "1")
        monkeypatch.setenv("ARGUS_GCS_WORM_BUCKET", "argus-worm-bundles-test")
        monkeypatch.setenv("ARGUS_CLOUD_RUN_SERVICE_HOST", "argus-verify-api-abc-uc.a.run.app")
        monkeypatch.setenv("ARGUS_CLOUD_RUN_SERVICE_URL", "https://cand---argus-verify-api-abc-uc.a.run.app")

        hosts = _discover_platform_allowed_hosts()
        assert "argus-verify-api-abc-uc.a.run.app" in hosts
        assert "cand---argus-verify-api-abc-uc.a.run.app" in hosts

        app = create_sidecar_app(api_token="gcp-sidecar-test-tok")
        client = TestClient(app)
        hdrs = {"Authorization": "Bearer gcp-sidecar-test-tok"}

        h = client.get("/health").json()
        assert h["revision"] == "argus-verify-api-r123-deadbeef"

        # Cloud Run revision-tag Host header passes strictly for allowlisted .run.app services; foreign hosts fail 403
        tagged_ok = client.get(
            "/v1/public-key",
            headers={"Host": "dark-shadow---argus-verify-api-abc-uc.a.run.app", **hdrs},
        )
        assert tagged_ok.status_code == 200
        foreign_run = client.get(
            "/v1/public-key",
            headers={"Host": "dark-shadow---evil-attacker.run.app", **hdrs},
        )
        assert foreign_run.status_code == 403
        foreign_host = client.get(
            "/v1/public-key",
            headers={"Host": "evil.example.com", **hdrs},
        )
        assert foreign_host.status_code == 403

        ov = client.get("/v1/workbench/overview", headers=hdrs).json()
        assert ov["deployment_profile"] == "gcp-frontier-300usd"
        cc = ov["cloud_capabilities"]
        assert cc["cloud_provider"] == "gcp"
        assert cc["vertex_gemini_configured"] is True
        assert cc["vertex_gemini_model"] == "gemini-2.5-flash"
        assert cc["gcp_worm_bucket_configured"] is True
        assert cc["persistent_storage_active"] is True

        # URL-encoded split:// gcpkms:// URI (as generated by Terraform urlencode) reports GCP KMS accurately
        monkeypatch.setenv(
            "ARGUS_SIGNING_KMS_URI",
            "split://?ed25519=gcpkms%3A%2F%2Fprojects%2Fp%2Flocations%2Fus-central1%2FkeyRings%2Fr%2FcryptoKeys%2Fk%2FcryptoKeyVersions%2F1",
        )
        cc_kms = client.get("/v1/workbench/overview", headers=hdrs).json()["cloud_capabilities"]
        assert cc_kms["gcp_kms_configured"] is True
        assert cc_kms["azure_key_vault_configured"] is False
        monkeypatch.delenv("ARGUS_SIGNING_KMS_URI", raising=False)

        inv_resp = client.post(
            "/v1/workbench/investigate",
            headers=hdrs,
            json={
                "case_id": "CASE-VAI-01",
                "subject_id": "ENT-SUBJ",
                "ledger": led.to_dict(),
                "proposer_mode": "vertex_gemini",
                "disposition": "SAR_ESCALATION_DRAFT",
            },
        )
        assert inv_resp.status_code == 200, inv_resp.text
        inv = inv_resp.json()
        assert inv["verified"] is True
        assert inv["proposer_mode"] == "vertex_gemini"

        # Sidecar vertex_gemini keyless metadata server fallback (no VERTEX_AI_ACCESS_TOKEN)
        class _SidecarMetaHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                b = b'{"access_token":"meta-vertex-tok-1","expires_in":3600}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        monkeypatch.delenv("VERTEX_AI_ACCESS_TOKEN", raising=False)
        with _loopback_http_server(_SidecarMetaHandler) as sm_url:
            monkeypatch.setenv("ARGUS_GCP_METADATA_ENDPOINT", sm_url)
            inv_meta = client.post(
                "/v1/workbench/investigate",
                headers=hdrs,
                json={
                    "case_id": "CASE-VAI-01",
                    "subject_id": "ENT-SUBJ",
                    "ledger": led.to_dict(),
                    "proposer_mode": "vertex_gemini",
                    "disposition": "SAR_ESCALATION_DRAFT",
                },
            )
            assert inv_meta.status_code == 200 and inv_meta.json()["verified"] is True

        # Sidecar vertex_gemini fails 503 when base URL violates SSRF or project is missing
        monkeypatch.setenv("ARGUS_VERTEX_BASE_URL", "http://169.254.169.254")
        bad_url_resp = client.post(
            "/v1/workbench/investigate",
            headers=hdrs,
            json={
                "case_id": "CASE-VAI-01",
                "subject_id": "ENT-SUBJ",
                "ledger": led.to_dict(),
                "proposer_mode": "vertex_gemini",
                "disposition": "SAR_ESCALATION_DRAFT",
            },
        )
        assert bad_url_resp.status_code == 503
        monkeypatch.delenv("ARGUS_VERTEX_BASE_URL", raising=False)
        monkeypatch.delenv("ARGUS_VERTEX_PROJECT_ID", raising=False)
        monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
        no_proj_resp = client.post(
            "/v1/workbench/investigate",
            headers=hdrs,
            json={
                "case_id": "CASE-VAI-01",
                "subject_id": "ENT-SUBJ",
                "ledger": led.to_dict(),
                "proposer_mode": "vertex_gemini",
                "disposition": "SAR_ESCALATION_DRAFT",
            },
        )
        assert no_proj_resp.status_code == 503

        # Overview cloud_provider reports 'azure' and 'local' cleanly when GCP signals are absent
        monkeypatch.delenv("K_SERVICE", raising=False)
        monkeypatch.setenv("ARGUS_DEPLOYMENT_PROFILE", "frontier-100usd")
        monkeypatch.setenv("CONTAINER_APP_NAME", "argus-az-test")
        assert client.get("/v1/workbench/overview", headers=hdrs).json()["cloud_capabilities"]["cloud_provider"] == "azure"
        monkeypatch.delenv("CONTAINER_APP_NAME", raising=False)
        monkeypatch.delenv("ARGUS_AZURE_KEYVAULT_URL", raising=False)
        monkeypatch.delenv("ARGUS_AZURE_OPENAI_ENDPOINT", raising=False)
        monkeypatch.delenv("AZURE_OPENAI_ENDPOINT", raising=False)
        assert client.get("/v1/workbench/overview", headers=hdrs).json()["cloud_capabilities"]["cloud_provider"] == "local"

    # Config fail-closed guards
    with pytest.raises(LLMAdapterConfigError):
        VertexAIGeminiAdapter(project_id="", location="us-central1", model="gemini-2.5-flash")
    with pytest.raises(LLMAdapterConfigError):
        VertexAIGeminiAdapter(project_id="p", location="", model="gemini-2.5-flash")
    with pytest.raises(LLMAdapterConfigError):
        VertexAIGeminiAdapter(project_id="p", location="us-central1", model="")
    monkeypatch.delenv("VERTEX_AI_ACCESS_TOKEN", raising=False)
    with pytest.raises(LLMAdapterConfigError, match="Missing Vertex AI OAuth2"):
        VertexAIGeminiAdapter(project_id="p", location="us-central1", model="gemini-2.5-flash")._resolve_auth_headers()


def test_gcs_worm_atomic_write_once_mirror_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove pure-stdlib GCS WORM mirror enforces ifGenerationMatch=0 and handles 200/412/500 cleanly."""
    stored: dict[str, bytes] = {}
    fail_500 = {"on": False}

    class _GcsHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.headers.get("Authorization") != "Bearer gcs-worm-tok":
                self.send_response(401)
                self.end_headers()
                return
            assert "ifGenerationMatch=0" in self.path
            cl = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(cl)
            if fail_500["on"]:
                self.send_response(500)
                self.end_headers()
                return
            if self.path in stored:
                self.send_response(412)
                self.end_headers()
                return
            stored[self.path] = raw
            out = b'{"name":"bundles/b1.zip","generation":"1"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    monkeypatch.setenv("ARGUS_KMS_ALLOW_LOOPBACK_HTTP", "1")
    with _loopback_http_server(_GcsHandler) as gcs_url:
        res1 = mirror_bundle_to_gcs_worm(
            bundle_id="bundle-worm-001",
            bundle_zip_bytes=b"PK\x03\x04test",
            bucket_name="argus-worm-test-123",
            access_token="gcs-worm-tok",
            api_base_url=gcs_url,
        )
        assert res1["archived"] is True and res1["already_immutable"] is False

        # Second write of identical bundle returns 412 -> idempotent WORM preservation
        res2 = mirror_bundle_to_gcs_worm(
            bundle_id="bundle-worm-001",
            bundle_zip_bytes=b"PK\x03\x04test",
            bucket_name="argus-worm-test-123",
            access_token="gcs-worm-tok",
            api_base_url=gcs_url,
        )
        assert res2["archived"] is True and res2["already_immutable"] is True and res2["status"] == 412

        fail_500["on"] = True
        with pytest.raises(RuntimeError, match="HTTP 500"):
            mirror_bundle_to_gcs_worm(
                bundle_id="bundle-worm-002",
                bundle_zip_bytes=b"PK\x03\x04test2",
                bucket_name="argus-worm-test-123",
                access_token="gcs-worm-tok",
                api_base_url=gcs_url,
            )

    skipped = mirror_bundle_to_gcs_worm(bundle_id="b", bundle_zip_bytes=b"x", bucket_name="")
    assert skipped["skipped"] is True
    with pytest.raises(ValueError, match="Invalid GCS bucket"):
        mirror_bundle_to_gcs_worm(bundle_id="b", bundle_zip_bytes=b"x", bucket_name="BAD_BUCKET!")
    with pytest.raises(ValueError, match="Invalid bundle_id"):
        mirror_bundle_to_gcs_worm(bundle_id="../escape", bundle_zip_bytes=b"x", bucket_name="valid-bucket-1")


def test_gcp_capabilities_firebase_config_and_precommit_tf_guard(tmp_path: Path) -> None:
    """Prove Cloud Run non-loopback fail-closed guard (kills M503), single-source firebase.json CSP3 & TF hygiene."""
    # 1. Cloud Run & GCP deployment profile fail-closed guards (kills M503)
    assert is_non_loopback_runtime({"ARGUS_DEPLOYMENT_PROFILE": "gcp-frontier-300usd"}) is True
    assert is_non_loopback_runtime({"ARGUS_DEPLOYMENT_PROFILE": "gcp-always-free"}) is True
    assert is_non_loopback_runtime({"K_SERVICE": "argus-verify-api"}) is True
    assert is_non_loopback_runtime({"K_REVISION": "argus-verify-api-00001"}) is True
    assert is_non_loopback_runtime({"CLOUD_RUN_JOB": "argus-nightly"}) is True
    cfg = validate_runtime_environment_config({"ARGUS_DEPLOYMENT_PROFILE": "gcp-frontier-300usd"})
    assert cfg["ARGUS_DEPLOYMENT_PROFILE"] == "gcp-frontier-300usd"
    kek_warn = assess_vault_kek_portability(durable_state_mounted=True, kek_custody_mode="LOCAL_KEYFILE_DEV_ONLY")
    assert "Google Secret Manager" in str(kek_warn["remediation_hint"])

    # 2. Single-source Firebase Hosting config matches public_site_config() CSP3 invariants
    assert argus_verify.build_firebase_hosting_config is build_firebase_hosting_config
    fb_cfg = build_firebase_hosting_config(".")
    hosting = fb_cfg["hosting"]
    assert hosting["public"] == "."
    wasm_sources = {
        blk["source"]
        for blk in hosting["headers"]
        if any("wasm-unsafe-eval" in h["value"] for h in blk["headers"] if h["key"] == "Content-Security-Policy")
    }
    assert wasm_sources == {"/", "/index.html", "/engine/**", "/engine/current.json"}
    assert any(r["source"] == "/inspector/demo/md" and r["destination"] == "/inspector/demo/index.md" for r in hosting["rewrites"])
    assert any(r["source"] == "/workbench" and r["destination"] == "/index.html" for r in hosting["rewrites"])

    # Export emits firebase.json alongside staticwebapp.config.json
    exported = export_static_inspector_bundle(tmp_path / "edge")
    assert "firebase.json" in exported["files"] and "staticwebapp.config.json" in exported["files"]
    assert json.loads((tmp_path / "edge" / "firebase.json").read_text(encoding="utf-8")) == fb_cfg
    assert public_site_config()["globalHeaders"]["X-Frame-Options"] == "DENY"

    # 3. Pre-commit guard blocks CRLF in .tf and leaked GCP Service Account JSON private keys
    bad_tf = tmp_path / "bad.tf"
    bad_tf.write_bytes(b'resource "a" "b" {}\r\n')
    assert any("CRLF_LINE_ENDINGS" in v for v in check_files_hygiene([bad_tf]))

    bad_sa = tmp_path / "leaked_sa.json"
    bad_sa.write_text('{"type": "service_' + 'account", "private_' + 'key": "fake-key-body"}\n', encoding="utf-8")
    assert any("SECRET_LEAK_GCP_SERVICE_ACCOUNT_KEY" in v for v in check_files_hygiene([bad_sa]))


def test_gcp_terraform_finops_policy_workflow_and_ops_control_audits() -> None:
    """Prove infra/gcp Terraform FinOps policy (kills M500), release workflow GCP CD audit & ops_control GCP commands."""
    gcp_dir = REPO_ROOT / "infra" / "gcp"
    tf_text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(gcp_dir.glob("*.tf")))
    assert audit_gcp_terraform_finops_and_sovereignty_policy(tf_text) == []
    assert verify_deploy_cli_main(["--audit-iac"]) == 0

    wf_text = (REPO_ROOT / ".github" / "workflows" / "release-and-deploy.yml").read_text(encoding="utf-8")
    assert audit_gcp_release_workflow_policy(wf_text) == []

    # Falsifiers (kills M500): every forbidden runaway GCP service MUST fail closed
    for forbidden in (
        'resource "google_container_cluster" "bad" {}',
        'resource "google_filestore_instance" "bad" {}',
        'resource "google_sql_database_instance" "bad" {}',
        'resource "google_redis_instance" "bad" {}',
        'resource "google_compute_router_nat" "bad" {}',
        'resource "google_vertex_ai_endpoint" "bad" {}',
    ):
        errs = audit_gcp_terraform_finops_and_sovereignty_policy(tf_text + "\n" + forbidden + "\n")
        assert any("GCP_TF_FORBIDDEN_PAID_SERVICE" in e for e in errs), forbidden

    assert any(
        "GCP_TF_FORBIDDEN_HSM" in e
        for e in audit_gcp_terraform_finops_and_sovereignty_policy(
            tf_text.replace('protection_level = "SOFTWARE"', 'protection_level = "HSM"', 1)
        )
    )
    assert any(
        "GCP_TF_FORBIDDEN_GPU" in e
        for e in audit_gcp_terraform_finops_and_sovereignty_policy(tf_text + '\naccelerator_type = "NVIDIA_L4"\n')
    )
    assert any(
        "GCP_TF_COMPUTE_BURN_RISK" in e
        for e in audit_gcp_terraform_finops_and_sovereignty_policy(
            tf_text.replace("max_instance_count = local.is_frontier ? 5 : 1", "max_instance_count = 20")
        )
    )
    assert any(
        "GCP_TF_BUDGET_OVER_300USD" in e
        for e in audit_gcp_terraform_finops_and_sovereignty_policy(
            tf_text.replace("default     = 275", "default     = 500")
        )
    )
    assert any(
        "GCP_TF_WIF_WEAK_CONDITION" in e
        for e in audit_gcp_terraform_finops_and_sovereignty_policy(
            tf_text.replace("assertion.environment", "assertion.ref")
        )
    )
    assert any(
        "GCP_TF_GCS_PUBLIC_PREVENTION_REQUIRED" in e
        for e in audit_gcp_terraform_finops_and_sovereignty_policy(
            tf_text.replace('public_access_prevention    = "enforced"', 'public_access_prevention = "inherited"')
        )
    )

    # Audit deploy.ps1 for zero argv secret exposure and finally cleanup
    ps1_text = (gcp_dir / "deploy.ps1").read_text(encoding="utf-8")
    assert "finally" in ps1_text and "Remove-Item" in ps1_text and "icacls.exe" in ps1_text

    # GCP WIF OIDC fail-closed audit
    good_wif = {
        "name": "projects/123/locations/global/workloadIdentityPools/github-actions-pool/providers/github-oidc",
        "state": "ACTIVE",
        "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"},
        "attributeCondition": (
            "assertion.repository == 'praneshrajan07-bit/Argus' && "
            "assertion.environment == 'production' && "
            "assertion.job_workflow_ref.startsWith('praneshrajan07-bit/Argus/.github/workflows/release-and-deploy.yml@')"
        ),
    }
    assert audit_gcp_wif_provider(good_wif)["passed"] is True
    assert audit_gcp_wif_provider({**good_wif, "attributeCondition": ""})["passed"] is False
    assert audit_gcp_wif_provider({**good_wif, "attributeCondition": "assertion.repository == 'praneshrajan07-bit/Argus'"})["passed"] is False
    assert audit_gcp_wif_provider({**good_wif, "oidc": {"issuerUri": "https://evil.example"}})["passed"] is False

    # GCP Cloud Run revision normalization & LKG selection even when active revision is Failed
    svc_mock = {
        "status": {
            "url": "https://argus-verify-api-xyz-uc.a.run.app",
            "traffic": [{"revisionName": "argus-verify-api-r2", "percent": 100}],
        }
    }
    revs_raw = [
        {
            "metadata": {"name": "argus-verify-api-r2", "creationTimestamp": "2027-01-02T10:00:00Z"},
            "spec": {"containers": [{"image": "us-central1-docker.pkg.dev/p/r/argus:r2"}]},
            "status": {"conditions": [{"type": "Ready", "status": "False", "reason": "HealthCheckContainerError"}]},
        },
        {
            "metadata": {"name": "argus-verify-api-r1", "creationTimestamp": "2027-01-01T10:00:00Z"},
            "spec": {"containers": [{"image": "us-central1-docker.pkg.dev/p/r/argus:r1"}]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        },
    ]
    norm = _normalize_cloud_run_revisions(svc_mock, revs_raw)
    cur = select_current_serving_revision(norm)
    assert cur is not None and cur.name == "argus-verify-api-r2"
    lkg = select_verified_lkg_revision(norm, exclude_revision=cur.name)
    assert lkg is not None and lkg.name == "argus-verify-api-r1"

    # Exact-Decimal $300 GCP cost forecast
    fc = estimate_monthly_gcp_cost_usd()
    assert fc["within_budget_ceiling"] is True
    assert Decimal(fc["estimated_monthly_total_usd"]) < Decimal("10.00")
    assert ops_control_main(["cost-forecast", "--cloud", "gcp"]) == 0
    assert re.fullmatch(r"\d+\.\d{4}", fc["estimated_monthly_total_usd"])
