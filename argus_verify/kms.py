"""Zero-Extra-Dependency Sovereign Cloud KMS, HSM & Split-Custody FIPS 204 Hybrid Signers (`argus_verify/kms.py`).

Eliminates raw PKCS#8 private key material from process RAM by delegating asymmetric signing to
external HSMs / Cloud KMS / isolated enclaves over hardened, socket-pinned pure-stdlib HTTPS
(zero `boto3`, zero `azure-identity`, zero `hvac` — strictly preserving 4-dep core purity).

Supported Sovereign Custody Topologies:
  1. `AWSKMSSigner`: Pure-stdlib AWS Signature Version 4 (`AWS4-HMAC-SHA256`) REST client for
     `TrentService.GetPublicKey` & `TrentService.Sign`, natively supporting AWS KMS FIPS 140-3
     Level 3 `ML_DSA_65` (`ML_DSA_SHAKE_256`, NIST FIPS 204) and `ED25519` key stores.
  2. `AzureKeyVaultSigner`: Pure-stdlib Azure Key Vault / Managed HSM REST v7.4 (`/sign`) client
     for `EdDSA` / `Ed25519` keys with bearer token callback / Managed Identity support.
  3. `GoogleCloudKMSSigner`: Pure-stdlib Google Cloud KMS REST v1 (`:asymmetricSign` & `/publicKey`)
     client natively supporting BOTH `EC_SIGN_ED25519` AND NIST FIPS 204 `PQ_SIGN_ML_DSA_65` /
     `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` with keyless Cloud Run Metadata Server OAuth2 (`fetch_gcp_metadata_token`).
  4. `HttpEnclaveSigner`: Generic socket-pinned HTTP/HTTPS signer for HashiCorp Vault Transit,
     AWS Nitro Enclaves, or internal bank HSM gateways (`ED25519` or `ML_DSA_65`).
  5. `SplitCustodyHybridSigner`: Pairs ANY independent classical `Ed25519` signer (e.g., Google
     Cloud KMS `EC_SIGN_ED25519`, Azure Key Vault, or local enclave) with ANY independent
     post-quantum `ML-DSA-65` signer (e.g., Google Cloud KMS `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`,
     AWS KMS `ML_DSA_65` HSM, or Enclave) over the Strongly Non-Separable
     `argus.hybrid.ed25519_mldsa65.v1` transcript — guaranteeing that neither classical host
     compromise nor single-key compromise alone can forge a valid `HybridSignatureEnvelope`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import parse_qs, quote, urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import loads_strict_json
from .crypto import (
    HYBRID_PQC_ALGORITHM,
    HYBRID_PQC_PROTOCOL_PREFIX,
    MLDSA65_SIGNATURE_BYTES,
    AnySigner,
    CryptoError,
    HybridSignatureEnvelope,
    Signer,
    _ed25519_pub_and_spki_der,
    _hybrid_signing_input,
    _mldsa65_pub_and_spki_der,
    _signing_input,
    _verify_mldsa65_component,
    compute_hybrid_key_id,
    compute_key_id,
    compute_mldsa65_key_id,
    is_mldsa65_available,
    load_any_signer_from_private_pem,
    verify_hybrid_ed25519_mldsa65_signature,
)

KMSKeySpec = Literal["ED25519", "ML_DSA_65"]
CustodyMode = Literal["LOCAL_MEMORY", "CLOUD_KMS_HSM", "ENCLAVE_ISOLATED", "SPLIT_CUSTODY_HYBRID"]

MAX_KMS_RESPONSE_BYTES: int = 256 * 1024
DEFAULT_KMS_TIMEOUT_S: float = 10.0

_IMDS_NET_V4 = ipaddress.ip_network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")
_NAT64_WELL_KNOWN_V6 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_V6 = ipaddress.ip_network("64:ff9b:1::/48")
_AWS_IMDS_V6 = ipaddress.ip_network("fd00:ec2::/32")


class KMSError(CryptoError):
    """Fail-closed error raised on KMS transport, SSRF, authentication, or cryptographic violations."""


def _is_forbidden_kms_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_or_loopback: bool,
) -> tuple[bool, str]:
    """Socket-level SSRF check blocking IMDS, link-local, transition IPv6, NAT64, and private IPs."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_forbidden_kms_ip(ip_obj.ipv4_mapped, allow_private_or_loopback=allow_private_or_loopback)
        if ip_obj in _AWS_IMDS_V6:
            return True, f"IPv6 cloud metadata address {ip_obj} is unconditionally blocked (IMDS SSRF guard)"
        if ip_obj.sixtofour is not None:
            blocked_6to4, reason_6to4 = _is_forbidden_kms_ip(
                ip_obj.sixtofour, allow_private_or_loopback=allow_private_or_loopback
            )
            if blocked_6to4:
                return True, f"IPv6 6to4 transition address {ip_obj} wraps forbidden IPv4: {reason_6to4}"
            if not allow_private_or_loopback:
                return True, f"IPv6 6to4 transition address {ip_obj} is forbidden for external KMS endpoints"
        if ip_obj.teredo is not None:
            for teredo_ip in ip_obj.teredo:
                blocked_ter, reason_ter = _is_forbidden_kms_ip(
                    teredo_ip, allow_private_or_loopback=allow_private_or_loopback
                )
                if blocked_ter:
                    return True, f"IPv6 Teredo tunnel address {ip_obj} wraps forbidden IPv4: {reason_ter}"
            if not allow_private_or_loopback:
                return True, f"IPv6 Teredo tunnel address {ip_obj} is forbidden for external KMS endpoints"
        if ip_obj in _NAT64_WELL_KNOWN_V6:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            blocked_n64, reason_n64 = _is_forbidden_kms_ip(
                embedded_v4, allow_private_or_loopback=allow_private_or_loopback
            )
            if blocked_n64:
                return True, f"RFC 6052 NAT64 address {ip_obj} wraps forbidden IPv4 {embedded_v4}: {reason_n64}"
            if not allow_private_or_loopback:
                return True, f"RFC 6052 NAT64 address {ip_obj} is forbidden for external KMS endpoints"
        if ip_obj in _NAT64_LOCAL_V6:
            return True, f"RFC 8215 local-use NAT64 address {ip_obj} is unconditionally blocked"
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_reserved:
        return True, f"Forbidden unspecified/multicast/reserved peer IP {ip_obj}"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _IMDS_NET_V4:
        return True, f"Cloud metadata/link-local IP {ip_obj} is unconditionally blocked (IMDS SSRF guard)"
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _LINK_LOCAL_V6:
        return True, f"IPv6 link-local IP {ip_obj} is unconditionally blocked"
    if not allow_private_or_loopback and (ip_obj.is_loopback or ip_obj.is_private):
        return True, f"Private/loopback KMS peer IP {ip_obj} blocked (set allow_private_network=True for VPC/local enclaves)"
    return False, ""


def _resolve_pinned_kms_ip(
    hostname: str,
    port: int,
    *,
    scheme: str,
    allow_private_network: bool,
    allow_insecure_loopback_http: bool,
) -> str:
    """Resolve KMS hostname once and pin peer IP fail-closed against SSRF & DNS rebinding."""
    if not hostname or any(ch in hostname for ch in ("\r", "\n", " ", "\t")):
        raise KMSError(f"Invalid KMS hostname: {hostname!r}")
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise KMSError(f"DNS resolution failed for KMS host {hostname!r}: {exc}") from None
    if not infos:
        raise KMSError(f"DNS returned zero addresses for KMS host {hostname!r}")

    chosen_ip: str | None = None
    for _, _, _, _, sockaddr in infos:
        raw_ip = str(sockaddr[0])
        ip_obj = ipaddress.ip_address(raw_ip)
        allow_ip = allow_private_network or (allow_insecure_loopback_http and ip_obj.is_loopback)
        blocked, reason = _is_forbidden_kms_ip(ip_obj, allow_private_or_loopback=allow_ip)
        if blocked:
            raise KMSError(reason)
        if scheme == "http":
            if not allow_insecure_loopback_http or not ip_obj.is_loopback:
                raise KMSError(
                    f"Plaintext http:// KMS transport rejected for {hostname!r} ({raw_ip}): "
                    "TLS https:// is mandatory (http:// permitted only for loopback with allow_insecure_loopback_http=True)"
                )
        if chosen_ip is None:
            chosen_ip = raw_ip
    assert chosen_ip is not None
    return chosen_ip


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated peer IP while preserving TLS SNI & hostname verification."""

    def __init__(
        self,
        pinned_ip: str,
        sni_hostname: str,
        port: int,
        *,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(sni_hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname
        self._ssl_ctx = context

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self._sni_hostname)
        except Exception:
            raw_sock.close()
            raise


def _kms_request_json(
    method: Literal["GET", "POST"],
    url: str,
    body_bytes: bytes | None,
    headers: Mapping[str, str],
    *,
    timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
    allow_private_network: bool = False,
    allow_insecure_loopback_http: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Execute a zero-redirect, socket-pinned, bounded-size JSON HTTP request to a KMS/HSM endpoint."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise KMSError(f"Unsupported KMS URL scheme {scheme!r} (must be https:// or loopback http://)")
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    pinned_ip = _resolve_pinned_kms_ip(
        hostname,
        port,
        scheme=scheme,
        allow_private_network=allow_private_network,
        allow_insecure_loopback_http=allow_insecure_loopback_http,
    )
    path_and_query = parsed.path or "/"
    if parsed.query:
        path_and_query = f"{path_and_query}?{parsed.query}"

    clean_headers: dict[str, str] = {}
    for k, v in headers.items():
        if any(ch in k or ch in v for ch in ("\r", "\n", "\x00")):
            raise KMSError(f"Control character forbidden in KMS HTTP header {k!r}")
        clean_headers[k] = v
    if "Host" not in clean_headers and "host" not in clean_headers:
        default_port = 443 if scheme == "https" else 80
        host_hdr_name = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
        clean_headers["Host"] = host_hdr_name if port == default_port else f"{host_hdr_name}:{port}"
    if body_bytes is not None:
        clean_headers["Content-Length"] = str(len(body_bytes))

    deadline = time.monotonic() + max(0.5, float(timeout_s))
    conn: http.client.HTTPConnection
    remaining_pre = max(0.05, deadline - time.monotonic())
    if scheme == "https":
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        conn = _PinnedHTTPSConnection(pinned_ip, hostname, port, timeout=remaining_pre, context=ctx)
    else:
        conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=remaining_pre)

    try:
        conn.request(method, path_and_query, body=body_bytes, headers=clean_headers)
        if time.monotonic() > deadline:
            raise KMSError(f"KMS request exceeded wall-clock deadline ({timeout_s}s)")
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, deadline - time.monotonic()))
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise KMSError(f"KMS endpoint attempted HTTP redirect ({resp.status}); redirects are forbidden")
        chunks: list[bytes] = []
        total = 0
        while True:
            rem_read = deadline - time.monotonic()
            if rem_read <= 0.0:
                raise KMSError(f"KMS request exceeded wall-clock deadline ({timeout_s}s)")
            if conn.sock is not None:
                conn.sock.settimeout(max(0.05, rem_read))
            chunk = resp.read(16384)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_KMS_RESPONSE_BYTES:
                raise KMSError(f"KMS response exceeded MAX_KMS_RESPONSE_BYTES ({MAX_KMS_RESPONSE_BYTES})")
            chunks.append(chunk)
        raw_resp = b"".join(chunks)
        if resp.status != 200:
            snippet = raw_resp[:300].decode("utf-8", errors="replace")
            raise KMSError(f"KMS endpoint returned HTTP {resp.status}: {snippet}")
    except KMSError:
        raise
    except OSError as exc:
        raise KMSError(f"KMS transport error: {type(exc).__name__}: {exc}") from None
    finally:
        conn.close()

    try:
        parsed_json = loads_strict_json(raw_resp, allow_floats=True)
    except Exception as exc:
        raise KMSError(f"Malformed JSON from KMS endpoint: {exc}") from None
    if not isinstance(parsed_json, dict):
        raise KMSError("KMS response JSON root must be an object")
    return parsed_json


def _kms_post_json(
    url: str,
    body_bytes: bytes,
    headers: Mapping[str, str],
    *,
    timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
    allow_private_network: bool = False,
    allow_insecure_loopback_http: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Execute a zero-redirect, socket-pinned, bounded-size JSON POST to a KMS/HSM endpoint."""
    return _kms_request_json(
        "POST",
        url,
        body_bytes,
        headers,
        timeout_s=timeout_s,
        allow_private_network=allow_private_network,
        allow_insecure_loopback_http=allow_insecure_loopback_http,
        ssl_context=ssl_context,
    )


def _kms_get_json(
    url: str,
    headers: Mapping[str, str],
    *,
    timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
    allow_private_network: bool = False,
    allow_insecure_loopback_http: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Execute a zero-redirect, socket-pinned, bounded-size JSON GET to a KMS/HSM endpoint."""
    return _kms_request_json(
        "GET",
        url,
        None,
        headers,
        timeout_s=timeout_s,
        allow_private_network=allow_private_network,
        allow_insecure_loopback_http=allow_insecure_loopback_http,
        ssl_context=ssl_context,
    )


# RFC 9881 / NIST FIPS 204 ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18) SubjectPublicKeyInfo ASN.1 DER prefix
_MLDSA65_SPKI_DER_PREFIX: bytes = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
_MLDSA65_RAW_PUBLIC_KEY_BYTES: int = 1952


def _mldsa65_raw_public_to_pem(raw_pub: bytes) -> bytes:
    """Wrap raw 1,952-byte FIPS 204 ML-DSA-65 public key bytes into standard SubjectPublicKeyInfo PEM."""
    if len(raw_pub) != _MLDSA65_RAW_PUBLIC_KEY_BYTES:
        raise KMSError(
            f"Invalid raw ML-DSA-65 public key length ({len(raw_pub)} bytes, expected {_MLDSA65_RAW_PUBLIC_KEY_BYTES})"
        )
    return _der_to_public_pem(_MLDSA65_SPKI_DER_PREFIX + raw_pub)


def compute_mldsa65_external_mu(
    mldsa65_public_key_pem: bytes,
    message: bytes,
    *,
    context: bytes = b"",
) -> bytes:
    """Compute NIST FIPS 204 Algorithm 2/7 External-Mu (64-byte SHAKE-256 representative) for ML-DSA-65.

    Computes:
      tr = SHAKE256(pk_raw, 64)
      M' = 0x00 || len(ctx) || ctx || M
      mu = SHAKE256(tr || M', 64)
    so Cloud KMS `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` produces signatures 100% bit-identical to
    pure FIPS 204 ML-DSA-65 with arbitrary domain-separation context (`len(ctx) <= 255`).
    """
    if len(context) > 255:
        raise KMSError(f"FIPS 204 ML-DSA-65 context exceeds 255 bytes ({len(context)})")
    raw_pub: bytes
    if is_mldsa65_available():
        ml_pub, spki_der = _mldsa65_pub_and_spki_der(mldsa65_public_key_pem)
        try:
            raw_pub = bytes(
                ml_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            )
        except Exception:
            if not spki_der.startswith(_MLDSA65_SPKI_DER_PREFIX):
                raise KMSError("Unexpected ML-DSA-65 SPKI DER header") from None
            raw_pub = spki_der[len(_MLDSA65_SPKI_DER_PREFIX) :]
    else:
        # Pure-stdlib DER extraction fallback when OpenSSL lacks ML-DSA-65 runtime verification
        lines = [
            ln.strip()
            for ln in mldsa65_public_key_pem.decode("ascii").splitlines()
            if ln.strip() and not ln.strip().startswith("-----")
        ]
        spki_der = base64.b64decode("".join(lines))
        if not spki_der.startswith(_MLDSA65_SPKI_DER_PREFIX):
            raise KMSError("Expected standard RFC 9881 ML-DSA-65 SubjectPublicKeyInfo PEM")
        raw_pub = spki_der[len(_MLDSA65_SPKI_DER_PREFIX) :]
    if len(raw_pub) != _MLDSA65_RAW_PUBLIC_KEY_BYTES:
        raise KMSError(f"Unexpected ML-DSA-65 raw public key length ({len(raw_pub)})")
    tr = hashlib.shake_256(raw_pub).digest(64)
    m_prime = b"\x00" + bytes([len(context)]) + context + message
    return hashlib.shake_256(tr + m_prime).digest(64)


def _der_to_public_pem(spki_der: bytes) -> bytes:
    b64 = base64.b64encode(spki_der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n").encode("ascii")


def _verify_ed25519_component_bytes(public_key_pem: bytes, sig_bytes: bytes, message: bytes) -> None:
    if len(sig_bytes) != 64:
        raise KMSError(f"KMS returned invalid Ed25519 signature length ({len(sig_bytes)}, expected 64)")
    pub = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(pub, Ed25519PublicKey):
        raise KMSError("Public key PEM is not an Ed25519 key")
    try:
        pub.verify(sig_bytes, message)
    except Exception as exc:
        raise KMSError(f"KMS Ed25519 self-verification failed (corrupt or mismatched key): {exc}") from None


def _verify_mldsa65_component_bytes(
    public_key_pem: bytes,
    sig_bytes: bytes,
    message: bytes,
    *,
    context: bytes = HYBRID_PQC_PROTOCOL_PREFIX,
) -> None:
    if len(sig_bytes) != MLDSA65_SIGNATURE_BYTES:
        raise KMSError(
            f"KMS returned invalid ML-DSA-65 signature length ({len(sig_bytes)}, expected {MLDSA65_SIGNATURE_BYTES})"
        )
    if not is_mldsa65_available():
        return
    ml_pub, _ = _mldsa65_pub_and_spki_der(public_key_pem)
    if context == HYBRID_PQC_PROTOCOL_PREFIX:
        ok = _verify_mldsa65_component(ml_pub, sig_bytes, message)
    else:
        try:
            ml_pub.verify(sig_bytes, message, context=context)
            ok = True
        except Exception:
            ok = False
    if not ok:
        raise KMSError("KMS ML-DSA-65 (FIPS 204) self-verification failed (corrupt or mismatched key)")


def compute_aws_sigv4_headers(
    *,
    method: str,
    url: str,
    service: str,
    region: str,
    access_key_id: str,
    secret_access_key: str,
    payload: bytes,
    target_amz: str,
    session_token: str | None = None,
    amz_date: str | None = None,
) -> dict[str, str]:
    """Compute pure-stdlib AWS Signature Version 4 (`AWS4-HMAC-SHA256`) headers for AWS KMS REST API."""
    if not access_key_id or not secret_access_key:
        raise KMSError("AWS SigV4 requires non-empty access_key_id and secret_access_key")
    parsed = urlparse(url)
    host = parsed.netloc
    canonical_uri = quote(parsed.path or "/", safe="/-_.~")
    canonical_query = ""
    if parsed.query:
        pairs = sorted(
            (quote(k, safe="-_.~"), quote(v, safe="-_.~"))
            for k, vals in parse_qs(parsed.query, keep_blank_values=True).items()
            for v in vals
        )
        canonical_query = "&".join(f"{k}={v}" for k, v in pairs)

    dt_str = amz_date or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt_str[:8]
    payload_hash = hashlib.sha256(payload).hexdigest()

    headers_to_sign: dict[str, str] = {
        "content-type": "application/x-amz-json-1.1",
        "host": host,
        "x-amz-date": dt_str,
        "x-amz-target": target_amz,
    }
    if session_token:
        headers_to_sign["x-amz-security-token"] = session_token

    sorted_keys = sorted(headers_to_sign)
    canonical_headers = "".join(f"{k}:{headers_to_sign[k].strip()}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_request = "\n".join([
        method.upper(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        dt_str,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    def _hmac_sha256(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    sig_hex = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out: dict[str, str] = {
        "Content-Type": "application/x-amz-json-1.1",
        "Host": host,
        "X-Amz-Date": dt_str,
        "X-Amz-Target": target_amz,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={sig_hex}"
        ),
    }
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    return out


class AWSKMSSigner:
    """Zero-dep AWS KMS signer supporting FIPS 140-3 Level 3 `ML_DSA_65` (`ML_DSA_SHAKE_256`) and `ED25519`."""

    custody_mode: CustodyMode = "CLOUD_KMS_HSM"

    def __init__(
        self,
        *,
        key_id: str,
        region: str = "us-east-1",
        key_spec: KMSKeySpec = "ML_DSA_65",
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        session_token: str | None = None,
        endpoint_url: str | None = None,
        public_key_pem: bytes | None = None,
        timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
        allow_private_network: bool = False,
        allow_insecure_loopback_http: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if not key_id or not key_id.strip():
            raise KMSError("AWSKMSSigner requires a non-empty key_id / Key ARN")
        self._kms_key_id = key_id.strip()
        self._region = region.strip()
        self._key_spec: KMSKeySpec = key_spec
        self._access_key_id = access_key_id if access_key_id is not None else os.environ.get("AWS_ACCESS_KEY_ID", "")
        self._secret_access_key = (
            secret_access_key if secret_access_key is not None else os.environ.get("AWS_SECRET_ACCESS_KEY", "")
        )
        self._session_token = session_token if session_token is not None else os.environ.get("AWS_SESSION_TOKEN")
        self._endpoint_url = (endpoint_url or f"https://kms.{self._region}.amazonaws.com/").strip()
        self._timeout_s = float(timeout_s)
        self._allow_private = bool(allow_private_network)
        self._allow_http_loopback = bool(allow_insecure_loopback_http)
        self._ssl_context = ssl_context

        self._public_pem: bytes = (
            bytes(public_key_pem) if public_key_pem is not None else self._fetch_public_key_pem()
        )
        if self._key_spec == "ED25519":
            self._argus_key_id = compute_key_id(self._public_pem)
            self._algorithm = "Ed25519"
        else:
            self._argus_key_id = compute_mldsa65_key_id(self._public_pem)
            self._algorithm = "ML-DSA-65"

    @property
    def key_id(self) -> str:
        return self._argus_key_id

    @property
    def kms_key_arn(self) -> str:
        return self._kms_key_id

    @property
    def algorithm(self) -> str:
        return self._algorithm

    def public_key_pem(self) -> bytes:
        return self._public_pem

    def _kms_call(self, target: str, body_obj: Mapping[str, Any]) -> dict[str, Any]:
        payload = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = compute_aws_sigv4_headers(
            method="POST",
            url=self._endpoint_url,
            service="kms",
            region=self._region,
            access_key_id=self._access_key_id,
            secret_access_key=self._secret_access_key,
            session_token=self._session_token,
            payload=payload,
            target_amz=target,
        )
        return _kms_post_json(
            self._endpoint_url,
            payload,
            headers,
            timeout_s=self._timeout_s,
            allow_private_network=self._allow_private,
            allow_insecure_loopback_http=self._allow_http_loopback,
            ssl_context=self._ssl_context,
        )

    def _fetch_public_key_pem(self) -> bytes:
        resp = self._kms_call("TrentService.GetPublicKey", {"KeyId": self._kms_key_id})
        raw_b64 = resp.get("PublicKey")
        if not isinstance(raw_b64, str) or not raw_b64:
            raise KMSError("AWS KMS GetPublicKey response missing 'PublicKey' DER base64")
        return _der_to_public_pem(base64.b64decode(raw_b64))

    def sign_bytes(self, data: bytes) -> bytes:
        """Sign raw message bytes in AWS KMS (ED25519 mode)."""
        if self._key_spec != "ED25519":
            raise KMSError("sign_bytes() is for ED25519 keys; use sign_mldsa65_bytes() for ML_DSA_65 keys")
        resp = self._kms_call(
            "TrentService.Sign",
            {
                "KeyId": self._kms_key_id,
                "Message": base64.b64encode(data).decode("ascii"),
                "MessageType": "RAW",
                "SigningAlgorithm": "EDDSA",
            },
        )
        sig_b64 = resp.get("Signature")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise KMSError("AWS KMS Sign response missing 'Signature'")
        sig_bytes = base64.b64decode(sig_b64)
        _verify_ed25519_component_bytes(self._public_pem, sig_bytes, data)
        return sig_bytes

    def sign_mldsa65_bytes(
        self,
        transcript: bytes,
        *,
        context: bytes = HYBRID_PQC_PROTOCOL_PREFIX,
    ) -> bytes:
        """Sign transcript in AWS KMS FIPS 140-3 Level 3 ML_DSA_65 (`ML_DSA_SHAKE_256`)."""
        if self._key_spec != "ML_DSA_65":
            raise KMSError("sign_mldsa65_bytes() requires key_spec='ML_DSA_65'")
        req_body: dict[str, Any] = {
            "KeyId": self._kms_key_id,
            "Message": base64.b64encode(transcript).decode("ascii"),
            "MessageType": "RAW",
            "SigningAlgorithm": "ML_DSA_SHAKE_256",
            "Context": base64.b64encode(context).decode("ascii"),
        }
        resp = self._kms_call("TrentService.Sign", req_body)
        sig_b64 = resp.get("Signature")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise KMSError("AWS KMS ML-DSA-65 Sign response missing 'Signature'")
        sig_bytes = base64.b64decode(sig_b64)
        _verify_mldsa65_component_bytes(self._public_pem, sig_bytes, transcript, context=context)
        return sig_bytes

    def sign_digest(self, domain: bytes, digest_hex: str) -> str:
        """Implement `Signer` protocol for ED25519 AWS KMS keys."""
        if self._key_spec != "ED25519":
            raise KMSError(
                "Standalone ML_DSA_65 AWSKMSSigner cannot sign classical Ed25519 digests; "
                "wrap inside SplitCustodyHybridSigner(ed25519_signer, aws_mldsa_signer)"
            )
        msg = _signing_input(domain, digest_hex)
        sig = self.sign_bytes(msg)
        return base64.urlsafe_b64encode(sig).decode("ascii")


def fetch_azure_managed_identity_token(
    resource: str = "https://vault.azure.net",
    *,
    client_id: str | None = None,
    identity_endpoint: str | None = None,
    identity_header: str | None = None,
    api_version: str = "2019-08-01",
    timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
) -> str:
    """Fetch a short-lived OAuth2 bearer token from Azure Container Apps Managed Identity sidecar.

    Restricts strictly to the local loopback `IDENTITY_ENDPOINT` sidecar (`127.0.0.1`/`localhost`)
    with `X-IDENTITY-HEADER`, zero redirects, and bounded JSON parsing (never opens general IMDS SSRF).
    """
    ep = (identity_endpoint if identity_endpoint is not None else os.environ.get("IDENTITY_ENDPOINT", "")).strip()
    hdr = (identity_header if identity_header is not None else os.environ.get("IDENTITY_HEADER", "")).strip()
    cid = (client_id if client_id is not None else os.environ.get("AZURE_CLIENT_ID", "")).strip()
    if not ep or not hdr:
        raise KMSError(
            "Azure Managed Identity sidecar is unavailable (requires IDENTITY_ENDPOINT and IDENTITY_HEADER)"
        )
    if any(ch in hdr for ch in ("\r", "\n", "\x00")):
        raise KMSError("Invalid control character in IDENTITY_HEADER")
    parsed = urlparse(ep)
    if parsed.scheme.lower() != "http" or (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1"):
        raise KMSError(
            f"Refusing non-loopback Azure IDENTITY_ENDPOINT {ep!r} (only local Container Apps sidecar permitted)"
        )
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    query = f"api-version={quote(api_version, safe='')}&resource={quote(resource, safe='')}"
    if cid:
        query += f"&client_id={quote(cid, safe='')}"
    path_and_query = f"{parsed.path or '/'}?{query}"
    conn = http.client.HTTPConnection(host, port=port, timeout=max(0.5, float(timeout_s)))
    try:
        conn.request("GET", path_and_query, headers={"X-IDENTITY-HEADER": hdr, "Accept": "application/json"})
        resp = conn.getresponse()
        raw = resp.read(MAX_KMS_RESPONSE_BYTES + 1)
        if len(raw) > MAX_KMS_RESPONSE_BYTES:
            raise KMSError("Azure Managed Identity token response exceeded MAX_KMS_RESPONSE_BYTES")
        if resp.status != 200:
            raise KMSError(f"Azure Managed Identity token request failed with HTTP {resp.status}")
    except KMSError:
        raise
    except OSError as exc:
        raise KMSError(f"Azure Managed Identity transport error: {type(exc).__name__}: {exc}") from None
    finally:
        conn.close()
    try:
        data = loads_strict_json(raw, allow_floats=True)
    except Exception as exc:
        raise KMSError(f"Malformed JSON from Azure Managed Identity endpoint: {exc}") from None
    tok = data.get("access_token") if isinstance(data, dict) else None
    if not isinstance(tok, str) or not tok.strip():
        raise KMSError("Azure Managed Identity response missing 'access_token'")
    return tok.strip()


class AzureKeyVaultSigner:
    """Zero-dep Azure Key Vault / Managed HSM REST v7.4 Ed25519 signer (zero private key bytes in RAM)."""

    algorithm: str = "Ed25519"
    custody_mode: CustodyMode = "CLOUD_KMS_HSM"

    def __init__(
        self,
        *,
        vault_url: str,
        key_name: str,
        key_version: str,
        public_key_pem: bytes,
        bearer_token: str | None = None,
        token_provider: Callable[[], str] | None = None,
        api_version: str = "7.4",
        timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
        allow_private_network: bool = False,
        allow_insecure_loopback_http: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if not vault_url.strip() or not key_name.strip() or not key_version.strip():
            raise KMSError("AzureKeyVaultSigner requires vault_url, key_name, and key_version")
        if bearer_token is None and token_provider is None:
            raise KMSError("AzureKeyVaultSigner requires either bearer_token or token_provider")
        self._vault_url = vault_url.strip().rstrip("/")
        self._key_name = key_name.strip()
        self._key_version = key_version.strip()
        self._api_version = api_version.strip()
        self._bearer_token = bearer_token
        self._token_provider = token_provider
        self._public_pem = bytes(public_key_pem)
        self._key_id = compute_key_id(self._public_pem)
        self._timeout_s = float(timeout_s)
        self._allow_private = bool(allow_private_network)
        self._allow_http_loopback = bool(allow_insecure_loopback_http)
        self._ssl_context = ssl_context

    @property
    def key_id(self) -> str:
        return self._key_id

    def public_key_pem(self) -> bytes:
        return self._public_pem

    def _get_token(self) -> str:
        tok = self._token_provider() if self._token_provider is not None else (self._bearer_token or "")
        if not tok.strip():
            raise KMSError("AzureKeyVaultSigner received empty bearer token")
        return tok.strip()

    def sign_bytes(self, data: bytes) -> bytes:
        """Sign raw PureEdDSA bytes via Azure Key Vault `/keys/{name}/{ver}/sign?api-version=7.4`."""
        sign_url = (
            f"{self._vault_url}/keys/{quote(self._key_name, safe='')}/"
            f"{quote(self._key_version, safe='')}/sign?api-version={quote(self._api_version, safe='')}"
        )
        val_b64url = base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
        payload = json.dumps({"alg": "EdDSA", "value": val_b64url}, separators=(",", ":")).encode("utf-8")
        resp = _kms_post_json(
            sign_url,
            payload,
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._get_token()}",
            },
            timeout_s=self._timeout_s,
            allow_private_network=self._allow_private,
            allow_insecure_loopback_http=self._allow_http_loopback,
            ssl_context=self._ssl_context,
        )
        raw_val = resp.get("value")
        if not isinstance(raw_val, str) or not raw_val:
            raise KMSError("Azure Key Vault /sign response missing 'value'")
        padded = raw_val + "=" * ((4 - len(raw_val) % 4) % 4)
        sig_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        _verify_ed25519_component_bytes(self._public_pem, sig_bytes, data)
        return sig_bytes

    def sign_digest(self, domain: bytes, digest_hex: str) -> str:
        msg = _signing_input(domain, digest_hex)
        sig = self.sign_bytes(msg)
        return base64.urlsafe_b64encode(sig).decode("ascii")


_ALLOWED_GCP_METADATA_SCOPES: frozenset[str] = frozenset({
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/cloudkms",
    "https://www.googleapis.com/auth/devstorage.read_write",
})
_GCP_METADATA_TOKEN_PATH: str = "/computeMetadata/v1/instance/service-accounts/default/token"
_GCP_KMS_KEY_VERSION_SEGMENTS: tuple[str, ...] = (
    "projects",
    "locations",
    "keyRings",
    "cryptoKeys",
    "cryptoKeyVersions",
)


_GCP_METADATA_TOKEN_CACHE_LOCK = threading.Lock()
_GCP_METADATA_TOKEN_CACHE: dict[tuple[str, str], tuple[str, float]] = {}


def fetch_gcp_metadata_token(
    scopes: str = "https://www.googleapis.com/auth/cloud-platform",
    *,
    metadata_endpoint: str | None = None,
    timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
    use_cache: bool | None = None,
) -> str:
    """Fetch a short-lived OAuth2 bearer token from Google Cloud Run / GCE Metadata Server.

    Restricts strictly to `metadata.google.internal` (or explicit loopback `127.0.0.1`/`localhost`
    for zero-mock testing), sends mandatory `Metadata-Flavor: Google`, refuses redirects, enforces
    allowlisted Google OAuth2 scopes, and bounds payload size without opening general IMDS SSRF.
    """
    clean_scopes = scopes.strip()
    if clean_scopes not in _ALLOWED_GCP_METADATA_SCOPES:
        raise KMSError(
            f"Unsupported GCP metadata OAuth2 scope {clean_scopes!r} "
            f"(allowed: {sorted(_ALLOWED_GCP_METADATA_SCOPES)})"
        )
    raw_ep = (
        metadata_endpoint
        if metadata_endpoint is not None
        else os.environ.get("ARGUS_GCP_METADATA_ENDPOINT", "http://metadata.google.internal")
    ).strip()
    parsed = urlparse(raw_ep)
    host = (parsed.hostname or "").lower()
    if parsed.scheme.lower() != "http" or host not in ("metadata.google.internal", "127.0.0.1", "localhost", "::1"):
        raise KMSError(
            f"Refusing untrusted GCP metadata endpoint {raw_ep!r} "
            "(only metadata.google.internal or loopback test endpoint permitted)"
        )
    cache_enabled = (host == "metadata.google.internal") if use_cache is None else bool(use_cache)
    cache_key = (raw_ep, clean_scopes)
    if cache_enabled:
        with _GCP_METADATA_TOKEN_CACHE_LOCK:
            cached = _GCP_METADATA_TOKEN_CACHE.get(cache_key)
            if cached is not None and cached[1] > time.monotonic():
                return cached[0]
    port = parsed.port or 80
    path_and_query = f"{_GCP_METADATA_TOKEN_PATH}?scopes={quote(clean_scopes, safe='')}"
    conn = http.client.HTTPConnection(host, port=port, timeout=max(0.5, float(timeout_s)))
    try:
        conn.request(
            "GET",
            path_and_query,
            headers={"Metadata-Flavor": "Google", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise KMSError(f"GCP Metadata Server attempted HTTP redirect ({resp.status}); redirects are forbidden")
        raw = resp.read(MAX_KMS_RESPONSE_BYTES + 1)
        if len(raw) > MAX_KMS_RESPONSE_BYTES:
            raise KMSError("GCP Metadata Server token response exceeded MAX_KMS_RESPONSE_BYTES")
        if resp.status != 200:
            raise KMSError(f"GCP Metadata Server token request failed with HTTP {resp.status}")
    except KMSError:
        raise
    except OSError as exc:
        raise KMSError(f"GCP Metadata Server transport error: {type(exc).__name__}: {exc}") from None
    finally:
        conn.close()
    try:
        data = loads_strict_json(raw, allow_floats=True)
    except Exception as exc:
        raise KMSError(f"Malformed JSON from GCP Metadata Server: {exc}") from None
    tok = data.get("access_token") if isinstance(data, dict) else None
    if not isinstance(tok, str) or not tok.strip():
        raise KMSError("GCP Metadata Server response missing 'access_token'")
    clean_tok = tok.strip()
    if cache_enabled:
        raw_exp = data.get("expires_in", 300) if isinstance(data, dict) else 300
        try:
            ttl_s = max(15.0, min(3300.0, float(raw_exp) - 60.0))
        except (TypeError, ValueError):
            ttl_s = 120.0
        with _GCP_METADATA_TOKEN_CACHE_LOCK:
            _GCP_METADATA_TOKEN_CACHE[cache_key] = (clean_tok, time.monotonic() + ttl_s)
    return clean_tok


def _validate_gcp_kms_key_version_name(key_version_name: str) -> str:
    cleaned = key_version_name.strip().strip("/")
    parts = cleaned.split("/")
    if len(parts) != 10:
        raise KMSError(
            "GoogleCloudKMSSigner requires full resource name "
            "'projects/<project>/locations/<loc>/keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<ver>'"
        )
    for idx, expected_label in enumerate(_GCP_KMS_KEY_VERSION_SEGMENTS):
        if parts[idx * 2] != expected_label or not parts[idx * 2 + 1]:
            raise KMSError(
                f"Malformed GCP KMS key version name {key_version_name!r} at segment {expected_label!r}"
            )
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", "?", "#", " ")):
        raise KMSError(f"Forbidden control or query character in GCP KMS resource name {key_version_name!r}")
    return cleaned


class GoogleCloudKMSSigner:
    """Zero-dep Google Cloud KMS REST v1 signer for `EC_SIGN_ED25519` and NIST FIPS 204 `PQ_SIGN_ML_DSA_65`."""

    custody_mode: CustodyMode = "CLOUD_KMS_HSM"

    def __init__(
        self,
        *,
        key_version_name: str,
        key_spec: KMSKeySpec = "ED25519",
        use_external_mu: bool = True,
        bearer_token: str | None = None,
        token_provider: Callable[[], str] | None = None,
        endpoint_url: str = "https://cloudkms.googleapis.com",
        public_key_pem: bytes | None = None,
        timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
        allow_private_network: bool = False,
        allow_insecure_loopback_http: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._key_version_name = _validate_gcp_kms_key_version_name(key_version_name)
        self._key_spec: KMSKeySpec = key_spec
        self._use_external_mu = bool(use_external_mu)
        if bearer_token is None and token_provider is None:
            raise KMSError("GoogleCloudKMSSigner requires either bearer_token or token_provider")
        self._bearer_token = bearer_token
        self._token_provider = token_provider
        self._endpoint_url = endpoint_url.strip().rstrip("/")
        self._timeout_s = float(timeout_s)
        self._allow_private = bool(allow_private_network)
        self._allow_http_loopback = bool(allow_insecure_loopback_http)
        self._ssl_context = ssl_context

        self._public_pem: bytes = (
            bytes(public_key_pem) if public_key_pem is not None else self._fetch_public_key_pem()
        )
        if self._key_spec == "ED25519":
            self._key_id = compute_key_id(self._public_pem)
            self._algorithm = "Ed25519"
        else:
            self._key_id = compute_mldsa65_key_id(self._public_pem)
            self._algorithm = "ML-DSA-65"

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def key_version_name(self) -> str:
        return self._key_version_name

    @property
    def algorithm(self) -> str:
        return self._algorithm

    def public_key_pem(self) -> bytes:
        return self._public_pem

    def __repr__(self) -> str:
        return (
            f"GoogleCloudKMSSigner(key_version_name={self._key_version_name!r}, "
            f"key_spec={self._key_spec!r}, key_id={self._key_id!r}, credentials='***')"
        )

    def _get_token(self) -> str:
        tok = self._token_provider() if self._token_provider is not None else (self._bearer_token or "")
        if not tok.strip():
            raise KMSError("GoogleCloudKMSSigner received empty bearer token")
        return tok.strip()

    def _fetch_public_key_pem(self) -> bytes:
        url = f"{self._endpoint_url}/v1/{self._key_version_name}/publicKey"
        if self._key_spec == "ML_DSA_65":
            url += "?publicKeyFormat=NIST_PQC"
        resp = _kms_get_json(
            url,
            {
                "Authorization": f"Bearer {self._get_token()}",
                "Accept": "application/json",
            },
            timeout_s=self._timeout_s,
            allow_private_network=self._allow_private,
            allow_insecure_loopback_http=self._allow_http_loopback,
            ssl_context=self._ssl_context,
        )
        pem_str = resp.get("pem")
        if isinstance(pem_str, str) and "BEGIN PUBLIC KEY" in pem_str:
            return pem_str.encode("ascii")
        pub_obj = resp.get("publicKey")
        if isinstance(pub_obj, Mapping) and isinstance(pub_obj.get("data"), str):
            raw_bytes = base64.b64decode(str(pub_obj["data"]))
            if self._key_spec == "ML_DSA_65" and len(raw_bytes) == _MLDSA65_RAW_PUBLIC_KEY_BYTES:
                return _mldsa65_raw_public_to_pem(raw_bytes)
            if raw_bytes.startswith(b"-----BEGIN PUBLIC KEY"):
                return raw_bytes
            return _der_to_public_pem(raw_bytes)
        raise KMSError("Google Cloud KMS /publicKey response missing usable 'pem' or 'publicKey.data'")

    def _asymmetric_sign(self, req_body: Mapping[str, Any]) -> bytes:
        sign_url = f"{self._endpoint_url}/v1/{self._key_version_name}:asymmetricSign"
        payload = json.dumps(req_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        resp = _kms_post_json(
            sign_url,
            payload,
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._get_token()}",
            },
            timeout_s=self._timeout_s,
            allow_private_network=self._allow_private,
            allow_insecure_loopback_http=self._allow_http_loopback,
            ssl_context=self._ssl_context,
        )
        sig_b64 = resp.get("signature")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise KMSError("Google Cloud KMS :asymmetricSign response missing 'signature'")
        return base64.b64decode(sig_b64)

    def sign_bytes(self, data: bytes) -> bytes:
        """Sign raw message bytes via Google Cloud KMS `EC_SIGN_ED25519`."""
        if self._key_spec != "ED25519":
            raise KMSError("sign_bytes() is for ED25519 keys; use sign_mldsa65_bytes() for ML_DSA_65 keys")
        sig_bytes = self._asymmetric_sign({"data": base64.b64encode(data).decode("ascii")})
        _verify_ed25519_component_bytes(self._public_pem, sig_bytes, data)
        return sig_bytes

    def sign_mldsa65_bytes(
        self,
        transcript: bytes,
        *,
        context: bytes = HYBRID_PQC_PROTOCOL_PREFIX,
    ) -> bytes:
        """Sign transcript via Google Cloud KMS NIST FIPS 204 `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` or `PQ_SIGN_ML_DSA_65`."""
        if self._key_spec != "ML_DSA_65":
            raise KMSError("sign_mldsa65_bytes() requires key_spec='ML_DSA_65'")
        if self._use_external_mu:
            mu = compute_mldsa65_external_mu(self._public_pem, transcript, context=context)
            req_body: dict[str, Any] = {
                "digest": {"externalMu": base64.b64encode(mu).decode("ascii")},
            }
        else:
            if context:
                raise KMSError(
                    "Non-empty FIPS 204 ML-DSA-65 context requires use_external_mu=True "
                    "(Google Cloud KMS PQ_SIGN_ML_DSA_65_EXTERNAL_MU)"
                )
            req_body = {"data": base64.b64encode(transcript).decode("ascii")}
        sig_bytes = self._asymmetric_sign(req_body)
        _verify_mldsa65_component_bytes(self._public_pem, sig_bytes, transcript, context=context)
        return sig_bytes

    def sign_digest(self, domain: bytes, digest_hex: str) -> str:
        """Implement `Signer` protocol for `EC_SIGN_ED25519` Google Cloud KMS keys."""
        if self._key_spec != "ED25519":
            raise KMSError(
                "Standalone ML_DSA_65 GoogleCloudKMSSigner cannot sign classical Ed25519 digests; "
                "wrap inside SplitCustodyHybridSigner(ed25519_signer, gcp_mldsa_signer)"
            )
        msg = _signing_input(domain, digest_hex)
        sig = self.sign_bytes(msg)
        return base64.urlsafe_b64encode(sig).decode("ascii")


class HttpEnclaveSigner:
    """Zero-dep socket-pinned Enclave / HashiCorp Vault Transit HTTP signer (`ED25519` or `ML_DSA_65`)."""

    custody_mode: CustodyMode = "ENCLAVE_ISOLATED"

    def __init__(
        self,
        *,
        endpoint_url: str,
        key_name: str,
        public_key_pem: bytes,
        key_spec: KMSKeySpec = "ED25519",
        auth_header_name: str = "Authorization",
        auth_header_value: str | None = None,
        timeout_s: float = DEFAULT_KMS_TIMEOUT_S,
        allow_private_network: bool = False,
        allow_insecure_loopback_http: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if not endpoint_url.strip() or not key_name.strip():
            raise KMSError("HttpEnclaveSigner requires endpoint_url and key_name")
        self._endpoint_url = endpoint_url.strip()
        self._key_name = key_name.strip()
        self._key_spec: KMSKeySpec = key_spec
        self._public_pem = bytes(public_key_pem)
        self._auth_header_name = auth_header_name
        self._auth_header_value = auth_header_value
        self._timeout_s = float(timeout_s)
        self._allow_private = bool(allow_private_network)
        self._allow_http_loopback = bool(allow_insecure_loopback_http)
        self._ssl_context = ssl_context

        if key_spec == "ED25519":
            self._key_id = compute_key_id(self._public_pem)
            self._algorithm = "Ed25519"
        else:
            self._key_id = compute_mldsa65_key_id(self._public_pem)
            self._algorithm = "ML-DSA-65"

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def algorithm(self) -> str:
        return self._algorithm

    def public_key_pem(self) -> bytes:
        return self._public_pem

    def _call_enclave(self, message: bytes, *, context: bytes | None = None) -> bytes:
        body: dict[str, Any] = {
            "key_name": self._key_name,
            "algorithm": self._algorithm,
            "message_b64": base64.b64encode(message).decode("ascii"),
        }
        if context is not None:
            body["context_b64"] = base64.b64encode(context).decode("ascii")
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._auth_header_value:
            headers[self._auth_header_name] = self._auth_header_value
        resp = _kms_post_json(
            self._endpoint_url,
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            headers,
            timeout_s=self._timeout_s,
            allow_private_network=self._allow_private,
            allow_insecure_loopback_http=self._allow_http_loopback,
            ssl_context=self._ssl_context,
        )
        sig_b64 = resp.get("signature_b64")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise KMSError("Enclave signer response missing 'signature_b64'")
        return base64.b64decode(sig_b64)

    def sign_bytes(self, data: bytes) -> bytes:
        if self._key_spec != "ED25519":
            raise KMSError("sign_bytes() requires key_spec='ED25519'")
        sig_bytes = self._call_enclave(data)
        _verify_ed25519_component_bytes(self._public_pem, sig_bytes, data)
        return sig_bytes

    def sign_mldsa65_bytes(
        self,
        transcript: bytes,
        *,
        context: bytes = HYBRID_PQC_PROTOCOL_PREFIX,
    ) -> bytes:
        if self._key_spec != "ML_DSA_65":
            raise KMSError("sign_mldsa65_bytes() requires key_spec='ML_DSA_65'")
        sig_bytes = self._call_enclave(transcript, context=context)
        _verify_mldsa65_component_bytes(self._public_pem, sig_bytes, transcript, context=context)
        return sig_bytes

    def sign_digest(self, domain: bytes, digest_hex: str) -> str:
        if self._key_spec != "ED25519":
            raise KMSError("Wrap ML_DSA_65 enclave signer inside SplitCustodyHybridSigner")
        msg = _signing_input(domain, digest_hex)
        sig = self.sign_bytes(msg)
        return base64.urlsafe_b64encode(sig).decode("ascii")


@runtime_checkable
class _RawBytesEd25519Signer(Signer, Protocol):
    def sign_bytes(self, data: bytes) -> bytes: ...


class SplitCustodyHybridSigner:
    """Split-Custody Strongly Non-Separable Hybrid `Ed25519 + FIPS 204 ML-DSA-65` Signer.

    Combines an independent classical `Ed25519` signer (e.g., Azure Key Vault, Enclave A, or local
    HSM) with an independent post-quantum `ML-DSA-65` signer (e.g., AWS KMS `ML_DSA_65` HSM or
    Enclave B). Neither provider alone holds enough key material to forge a bundle signature, and
    the output `HybridSignatureEnvelope` + 2-block SPKI PEM is 100% wire-compatible with offline
    auditors and browser W3C `SubtleCrypto` verification.
    """

    algorithm: str = HYBRID_PQC_ALGORITHM
    custody_mode: CustodyMode = "SPLIT_CUSTODY_HYBRID"

    def __init__(
        self,
        ed25519_signer: _RawBytesEd25519Signer,
        mldsa65_signer: AWSKMSSigner | GoogleCloudKMSSigner | HttpEnclaveSigner,
    ) -> None:
        if not hasattr(ed25519_signer, "sign_bytes") or not hasattr(ed25519_signer, "public_key_pem"):
            raise KMSError("ed25519_signer must implement sign_bytes() and public_key_pem()")
        if not hasattr(mldsa65_signer, "sign_mldsa65_bytes") or not hasattr(mldsa65_signer, "public_key_pem"):
            raise KMSError("mldsa65_signer must implement sign_mldsa65_bytes() and public_key_pem()")
        self._ed25519_signer: _RawBytesEd25519Signer = ed25519_signer
        self._mldsa65_signer = mldsa65_signer
        self._ed25519_public_pem = bytes(ed25519_signer.public_key_pem())
        self._mldsa65_public_pem = bytes(mldsa65_signer.public_key_pem())
        _, self._ed25519_spki_der = _ed25519_pub_and_spki_der(self._ed25519_public_pem)
        _, self._mldsa65_spki_der = _mldsa65_pub_and_spki_der(self._mldsa65_public_pem)
        self._ed25519_key_id = compute_key_id(self._ed25519_public_pem)
        self._mldsa65_key_id = compute_mldsa65_key_id(self._mldsa65_public_pem)
        self._key_id = compute_hybrid_key_id(self._ed25519_public_pem, self._mldsa65_public_pem)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def ed25519_key_id(self) -> str:
        return self._ed25519_key_id

    @property
    def mldsa65_key_id(self) -> str:
        return self._mldsa65_key_id

    @property
    def ed25519_signer(self) -> Signer:
        return self._ed25519_signer

    def public_key_pem(self) -> bytes:
        ed_pem = self._ed25519_public_pem
        ml_pem = self._mldsa65_public_pem
        if not ed_pem.endswith(b"\n"):
            ed_pem += b"\n"
        if not ml_pem.endswith(b"\n"):
            ml_pem += b"\n"
        return ed_pem + ml_pem

    def sign_mldsa65_bytes(self, message: bytes, *, context: bytes = b"") -> bytes:
        """Sign raw protocol bytes via the independent post-quantum ML-DSA-65 custody root (RFC 9964 COSE alg=-49)."""
        return self._mldsa65_signer.sign_mldsa65_bytes(message, context=context)

    def sign_digest(self, domain: bytes, digest_hex: str) -> HybridSignatureEnvelope:
        """Sign with both independent custody roots and self-verify fail-closed before emitting."""
        transcript = _hybrid_signing_input(
            domain,
            digest_hex,
            self._ed25519_spki_der,
            self._mldsa65_spki_der,
        )
        ed_sig = bytes(self._ed25519_signer.sign_bytes(transcript))
        ml_sig = bytes(
            self._mldsa65_signer.sign_mldsa65_bytes(transcript, context=HYBRID_PQC_PROTOCOL_PREFIX)
        )
        env = HybridSignatureEnvelope(
            algorithm=self.algorithm,
            key_id=self._key_id,
            domain=domain.decode("ascii"),
            signed_digest=digest_hex,
            ed25519_key_id=self._ed25519_key_id,
            ed25519_signature_b64=base64.urlsafe_b64encode(ed_sig).decode("ascii"),
            mldsa65_signature_b64=base64.urlsafe_b64encode(ml_sig).decode("ascii"),
            mldsa65_key_id=self._mldsa65_key_id,
        )
        if is_mldsa65_available():
            ok, err = verify_hybrid_ed25519_mldsa65_signature(
                env,
                domain,
                digest_hex,
                ed25519_public_key_pem=self._ed25519_public_pem,
                mldsa65_public_key_pem=self._mldsa65_public_pem,
                expected_key_id=self._key_id,
            )
            if not ok:
                raise KMSError(f"Split-custody hybrid self-verification failed fail-closed: {err}")
        return env


def resolve_signer_from_uri(
    uri_or_path: str | Path,
    *,
    public_key_pem: bytes | None = None,
    allow_private_network: bool = False,
    allow_insecure_loopback_http: bool = False,
) -> AnySigner:
    """Resolve a local PEM path or KMS/Enclave URI (`awskms://`, `azkv://`, `gcpkms://`, `enclave+https://`, `split://`) into a signer."""
    if isinstance(uri_or_path, Path):
        return load_any_signer_from_private_pem(uri_or_path.read_bytes())

    raw = uri_or_path.strip()
    if raw.startswith("awskms://"):
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        region = (qs.get("region", [os.environ.get("AWS_REGION", "us-east-1")])[0]).strip()
        spec_raw = (qs.get("key_spec", ["ED25519"])[0]).strip().upper()
        key_spec: KMSKeySpec = "ML_DSA_65" if spec_raw == "ML_DSA_65" else "ED25519"
        endpoint = qs.get("endpoint", [None])[0]
        key_id = (parsed.netloc + parsed.path).strip("/")
        return AWSKMSSigner(
            key_id=key_id,
            region=region,
            key_spec=key_spec,
            endpoint_url=endpoint,
            public_key_pem=public_key_pem,
            allow_private_network=allow_private_network,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )

    if raw.startswith("azkv://"):
        parsed = urlparse(raw)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2:
            raise KMSError("azkv:// URI must follow azkv://<vault-host>/<key-name>/<key-version>")
        qs = parse_qs(parsed.query)
        scheme = "http" if (qs.get("scheme", ["https"])[0].lower() == "http") else "https"
        vault_url = f"{scheme}://{parsed.netloc}"
        pub = public_key_pem
        if pub is None:
            pub_path = qs.get("pub", [None])[0]
            if not pub_path:
                raise KMSError("azkv:// URI requires public_key_pem or ?pub=<public.pem>")
            pub = Path(pub_path).read_bytes()
        token = os.environ.get("ARGUS_AZKV_TOKEN") or os.environ.get("AZURE_KEYVAULT_TOKEN") or ""
        token_provider: Callable[[], str] | None = None
        if not token.strip() and os.environ.get("IDENTITY_ENDPOINT") and os.environ.get("IDENTITY_HEADER"):
            def _mi_token() -> str:
                return fetch_azure_managed_identity_token("https://vault.azure.net")

            token_provider = _mi_token
        return AzureKeyVaultSigner(
            vault_url=vault_url,
            key_name=parts[0],
            key_version=parts[1],
            public_key_pem=pub,
            bearer_token=token if token.strip() else None,
            token_provider=token_provider,
            allow_private_network=allow_private_network,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )

    if raw.startswith("gcpkms://"):
        parsed = urlparse(raw)
        key_ver_name = (parsed.netloc + parsed.path).strip("/")
        qs = parse_qs(parsed.query)
        spec_raw = (qs.get("key_spec", ["ED25519"])[0]).strip().upper()
        key_spec = "ML_DSA_65" if spec_raw == "ML_DSA_65" else "ED25519"
        use_ext_mu = (qs.get("external_mu", ["1"])[0]).strip().lower() not in ("0", "false", "no")
        endpoint = (qs.get("endpoint", ["https://cloudkms.googleapis.com"])[0]).strip()
        pub = public_key_pem
        if pub is None:
            pub_path = qs.get("pub", [None])[0]
            if pub_path:
                pub = Path(pub_path).read_bytes()
        token = os.environ.get("ARGUS_GCP_KMS_TOKEN") or os.environ.get("GCP_ACCESS_TOKEN") or ""
        gcp_token_provider: Callable[[], str] | None = None
        if not token.strip():
            def _gcp_meta_tok() -> str:
                return fetch_gcp_metadata_token("https://www.googleapis.com/auth/cloudkms")

            gcp_token_provider = _gcp_meta_tok
        return GoogleCloudKMSSigner(
            key_version_name=key_ver_name,
            key_spec=key_spec,
            use_external_mu=use_ext_mu,
            bearer_token=token.strip() if token.strip() else None,
            token_provider=gcp_token_provider,
            endpoint_url=endpoint,
            public_key_pem=pub,
            allow_private_network=allow_private_network,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )

    if raw.startswith(("enclave+https://", "enclave+http://")):
        stripped = raw[len("enclave+") :]
        parsed = urlparse(stripped)
        qs = parse_qs(parsed.query)
        key_name = (qs.get("key", ["default"])[0]).strip()
        spec_raw = (qs.get("key_spec", ["ED25519"])[0]).strip().upper()
        key_spec = "ML_DSA_65" if spec_raw == "ML_DSA_65" else "ED25519"
        pub = public_key_pem
        if pub is None:
            pub_path = qs.get("pub", [None])[0]
            if not pub_path:
                raise KMSError("enclave+http(s):// URI requires public_key_pem or ?pub=<public.pem>")
            pub = Path(pub_path).read_bytes()
        clean_ep = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        tok = os.environ.get("ARGUS_ENCLAVE_TOKEN")
        return HttpEnclaveSigner(
            endpoint_url=clean_ep,
            key_name=key_name,
            public_key_pem=pub,
            key_spec=key_spec,
            auth_header_value=f"Bearer {tok}" if tok else None,
            allow_private_network=allow_private_network,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )

    if raw.startswith(("split://", "hybrid+split://")):
        parsed = urlparse(raw)
        qs = parse_qs(parsed.query)
        ed_uri = (qs.get("ed25519", [""])[0]).strip()
        pq_uri = (qs.get("mldsa65", [""])[0]).strip()
        if not ed_uri or not pq_uri:
            raise KMSError("split:// URI requires both ?ed25519=<uri>&mldsa65=<uri> parameters")
        ed_resolved = resolve_signer_from_uri(
            ed_uri,
            allow_private_network=allow_private_network,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )
        pq_resolved = resolve_signer_from_uri(
            pq_uri,
            allow_private_network=allow_private_network,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )
        if not isinstance(ed_resolved, _RawBytesEd25519Signer):
            raise KMSError(f"split:// ed25519 half must resolve to an Ed25519 raw-bytes Signer, got {type(ed_resolved).__name__}")
        if not isinstance(pq_resolved, (AWSKMSSigner, GoogleCloudKMSSigner, HttpEnclaveSigner)):
            raise KMSError(
                f"split:// mldsa65 half must resolve to an AWSKMSSigner, GoogleCloudKMSSigner, or HttpEnclaveSigner, got {type(pq_resolved).__name__}"
            )
        return SplitCustodyHybridSigner(ed25519_signer=ed_resolved, mldsa65_signer=pq_resolved)

    if raw.startswith("file://"):
        raw = raw[len("file://") :]
    return load_any_signer_from_private_pem(Path(raw).read_bytes())
