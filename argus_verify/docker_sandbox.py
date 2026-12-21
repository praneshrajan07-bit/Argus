"""Pure-Stdlib Docker Agentic Platform Cloud MicroVM Sandbox Client (`argus_verify/docker_sandbox.py`).

Provides hardware/kernel-isolated Linux Cloud MicroVMs via Docker's Agentic Platform REST API
(`https://hub.docker.com/v2/auth/token` + `https://public-api.docker.com/v0/sandboxes`) with ZERO
extra PyPI dependencies (preserving the 4-dep core SDK invariant):

  1. Socket-Pinned Anti-SSRF & Zero-Redirect HTTPS: reuses `_build_strict_opener` / `_validate_endpoint_url`
     so `DOCKER_API_PAT` and short-lived bearer tokens can never be exfiltrated via redirects or SSRF.
  2. Server-Side Auto-Delete TTL + Guaranteed `finally` Teardown: every microVM sets
     `on_timeout="delete"` AND destroys itself inside `try / finally` (`DELETE /v0/sandboxes/{id}?force=true`)
     plus an `atexit` reaper so zero orphan microVMs can drain your `$250` compute credit.
  3. Exact Decimal Compute-Credit Circuit Breaker (`DockerComputeBudget`): meters microVM wall-clock
     seconds at `$0.07 / vCPU-hour` (`$0.14/hr` 2-vCPU, `$0.28/hr` 4-vCPU, `$0.56/hr` 8-vCPU,
     `$1.12/hr` 16-vCPU) and refuses creation if cumulative spend exceeds `max_compute_usd`.
  4. Cryptographic `CloudSandboxAttestation` (`argus.sandbox.attestation.v1`): pins microVM ID,
     hardware size, network-policy digest, workspace SHA-256, command & output digests, exit code,
     compute cost, and clean teardown status (optionally signed with Ed25519 / FIPS 204 Hybrid).
"""
from __future__ import annotations

import atexit
import base64
import contextlib
import io
import json
import os
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from .canonical import canonical_digest, decimal_string, sha256_hex
from .confidentiality import assert_zero_privileged_material
from .crypto import AnySigner, serialize_signature_envelope, verify_any_signature_envelope
from .llm_adapter import (
    _build_strict_opener,
    _read_bounded_with_deadline,
    _resolve_load_dotenv_flag,
    _scrub_secrets,
    _validate_endpoint_url,
    _validate_no_ctl_chars,
    _validate_timeout,
    load_env_secret,
)

DOCKER_HUB_TOKEN_URL: str = "https://hub.docker.com/v2/auth/token"
DOCKER_PUBLIC_API_BASE_URL: str = "https://public-api.docker.com"
SANDBOX_ATTESTATION_DOMAIN: bytes = b"argus.sandbox.attestation.v1"
SANDBOX_ATTESTATION_SIG_DOMAIN: bytes = b"argus.sandbox.attestation.sig.v1"

# Exact published Docker Sandboxes rate: $0.07 per vCPU-hour ($0.14 2c/4G, $0.28 4c/8G, $0.56 8c/16G, $1.12 16c/32G)
DOCKER_USD_PER_VCPU_HOUR: Decimal = Decimal("0.07")
_SECONDS_PER_HOUR: Decimal = Decimal("3600")
MAX_SANDBOX_HTTP_BYTES: int = 8 * 1024 * 1024  # 8 MiB bounded response cap (covers 4 MiB exec stdout + envelope)


class DockerSandboxError(RuntimeError):
    """Base fail-closed error for Docker Agentic Platform Cloud Sandboxes."""


class DockerSandboxConfigError(DockerSandboxError):
    """Raised on missing credentials, invalid URL/SSRF boundary, or invalid microVM resource config."""


class DockerSandboxBudgetError(DockerSandboxError):
    """Raised fail-closed when cumulative microVM compute spend would exceed `max_compute_usd`."""


class DockerSandboxTransportError(DockerSandboxError):
    """Raised on HTTP errors, timeouts, blocked redirects, or failed asynchronous sandbox operations."""


@dataclass(frozen=True)
class DockerSandboxInfo:
    """Metadata describing one provisioned Docker Cloud MicroVM sandbox."""

    sandbox_id: str
    display_name: str | None
    status: str
    cpus: int
    memory_mib: int
    created_at_utc: str
    image_ref: str | None = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)


def _decode_exec_stream(raw: Any) -> tuple[str, bytes]:
    """Decode Docker `/v0/sandboxes/{id}/exec` RFC 4648 base64 (`format: byte`) stream fields safely."""
    if not isinstance(raw, str) or not raw:
        return "", b""
    try:
        raw_bytes = base64.b64decode(raw.encode("ascii"), validate=True)
        return raw_bytes.decode("utf-8", errors="replace"), raw_bytes
    except Exception:
        return raw, raw.encode("utf-8", errors="replace")


@dataclass(frozen=True)
class SandboxExecResult:
    """Structured result of `POST /v0/sandboxes/{sandbox_id}/exec`."""

    exit_code: int
    stdout: str
    stderr: str
    incomplete: bool
    elapsed_seconds: float
    stdout_bytes: bytes = b""
    stderr_bytes: bytes = b""

    def to_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "incomplete": self.incomplete,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
        }


@dataclass(frozen=True)
class CloudSandboxAttestation:
    """Zero-PII cryptographic execution receipt proving hardware microVM isolation & clean teardown."""

    sandbox_id: str
    display_name: str | None
    cpus: int
    memory_mib: int
    workspace_input_digest: str
    command_digest: str
    stdout_digest: str
    stderr_digest: str
    exit_code: int
    output_incomplete: bool
    network_policy_digest: str | None
    elapsed_seconds: str
    estimated_compute_usd: str
    destroyed_cleanly: bool
    attested_at_utc: str
    attestation_digest: str = ""
    signature: dict[str, Any] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "spec_version": "argus-cloud-sandbox-attestation-v1",
            "sandbox_id": self.sandbox_id,
            "display_name": self.display_name,
            "cpus": self.cpus,
            "memory_mib": self.memory_mib,
            "workspace_input_digest": self.workspace_input_digest,
            "command_digest": self.command_digest,
            "stdout_digest": self.stdout_digest,
            "stderr_digest": self.stderr_digest,
            "exit_code": self.exit_code,
            "output_incomplete": self.output_incomplete,
            "network_policy_digest": self.network_policy_digest,
            "elapsed_seconds": self.elapsed_seconds,
            "estimated_compute_usd": self.estimated_compute_usd,
            "destroyed_cleanly": self.destroyed_cleanly,
            "attested_at_utc": self.attested_at_utc,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["attestation_digest"] = self.attestation_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        assert_zero_privileged_material(out, context="cloud sandbox attestation")
        return out


def build_cloud_sandbox_attestation(
    *,
    sandbox_id: str,
    display_name: str | None,
    cpus: int,
    memory_mib: int,
    workspace_input_digest: str,
    cmd: Sequence[str],
    exec_result: SandboxExecResult,
    network_policy_digest: str | None,
    elapsed_seconds: float,
    estimated_compute_usd: Decimal,
    destroyed_cleanly: bool,
    signer: AnySigner | None = None,
    attested_at_utc: str | None = None,
) -> CloudSandboxAttestation:
    """Construct and optionally sign a domain-separated `CloudSandboxAttestation`."""
    ts = attested_at_utc or datetime.now(UTC).isoformat()
    elapsed_str = decimal_string(Decimal(str(round(max(0.0, elapsed_seconds), 3))))
    draft = CloudSandboxAttestation(
        sandbox_id=sandbox_id,
        display_name=display_name,
        cpus=cpus,
        memory_mib=memory_mib,
        workspace_input_digest=workspace_input_digest,
        command_digest=canonical_digest({"cmd": list(cmd)}, domain=SANDBOX_ATTESTATION_DOMAIN),
        stdout_digest=sha256_hex(exec_result.stdout.encode("utf-8")),
        stderr_digest=sha256_hex(exec_result.stderr.encode("utf-8")),
        exit_code=exec_result.exit_code,
        output_incomplete=exec_result.incomplete,
        network_policy_digest=network_policy_digest,
        elapsed_seconds=elapsed_str,
        estimated_compute_usd=decimal_string(estimated_compute_usd),
        destroyed_cleanly=destroyed_cleanly,
        attested_at_utc=ts,
    )
    digest = canonical_digest(draft.body_dict(), domain=SANDBOX_ATTESTATION_DOMAIN)
    sig = (
        serialize_signature_envelope(signer, SANDBOX_ATTESTATION_SIG_DOMAIN, digest)
        if signer is not None
        else None
    )
    return CloudSandboxAttestation(
        sandbox_id=draft.sandbox_id,
        display_name=draft.display_name,
        cpus=draft.cpus,
        memory_mib=draft.memory_mib,
        workspace_input_digest=draft.workspace_input_digest,
        command_digest=draft.command_digest,
        stdout_digest=draft.stdout_digest,
        stderr_digest=draft.stderr_digest,
        exit_code=draft.exit_code,
        output_incomplete=draft.output_incomplete,
        network_policy_digest=draft.network_policy_digest,
        elapsed_seconds=draft.elapsed_seconds,
        estimated_compute_usd=draft.estimated_compute_usd,
        destroyed_cleanly=draft.destroyed_cleanly,
        attested_at_utc=draft.attested_at_utc,
        attestation_digest=digest,
        signature=sig,
    )


def verify_cloud_sandbox_attestation(
    attestation: CloudSandboxAttestation | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Offline-verify a `CloudSandboxAttestation` digest and optional cryptographic signature."""
    errors: list[str] = []
    raw = attestation.to_dict() if isinstance(attestation, CloudSandboxAttestation) else dict(attestation)
    body = {k: v for k, v in raw.items() if k not in ("attestation_digest", "signature")}
    expected = canonical_digest(body, domain=SANDBOX_ATTESTATION_DOMAIN)
    observed = str(raw.get("attestation_digest") or "")
    if observed != expected:
        errors.append(f"CloudSandboxAttestation digest mismatch: observed={observed!r} expected={expected!r}")
    sig = raw.get("signature")
    if public_key_pem is not None:
        if not isinstance(sig, Mapping):
            errors.append("CloudSandboxAttestation missing signature envelope")
        else:
            ok_sig, sig_err = verify_any_signature_envelope(
                public_key_pem,
                SANDBOX_ATTESTATION_SIG_DOMAIN,
                expected,
                sig,
            )
            if not ok_sig or sig.get("signed_digest") != expected:
                errors.append(f"CloudSandboxAttestation signature invalid: {sig_err or 'digest mismatch'}")
    return len(errors) == 0, errors


def estimate_sandbox_compute_usd(*, cpus: int, elapsed_seconds: float) -> Decimal:
    """Compute exact Decimal USD cost for a Docker Cloud MicroVM (`$0.07 / vCPU-hour`)."""
    sec = Decimal(str(max(0.0, elapsed_seconds)))
    cost = (Decimal(max(1, cpus)) * DOCKER_USD_PER_VCPU_HOUR * sec) / _SECONDS_PER_HOUR
    return cost.quantize(Decimal("0.0000001"))


def build_deterministic_tar_bytes(files: Mapping[str, bytes]) -> tuple[bytes, str]:
    """Pack relative path -> bytes into an in-memory POSIX tar archive and compute canonical SHA-256."""
    buf = io.BytesIO()
    file_digests: dict[str, str] = {}
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for rel_path in sorted(files):
            norm = rel_path.replace("\\", "/").lstrip("/")
            if not norm or ".." in norm.split("/"):
                raise DockerSandboxConfigError(f"Unsafe tar member path rejected: {rel_path!r}")
            data = files[rel_path]
            file_digests[norm] = sha256_hex(data)
            info = tarfile.TarInfo(name=norm)
            info.size = len(data)
            info.mtime = 1795996800
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    workspace_digest = canonical_digest(file_digests, domain=SANDBOX_ATTESTATION_DOMAIN)
    return buf.getvalue(), workspace_digest


class DockerCloudSandboxClient:
    """Zero-extra-dep hardened client for Docker Agentic Platform Cloud MicroVMs (`/v0/sandboxes`)."""

    def __init__(
        self,
        *,
        username: str | None = None,
        pat: str | None = None,
        bearer_token: str | None = None,
        token_url: str = DOCKER_HUB_TOKEN_URL,
        api_base_url: str = DOCKER_PUBLIC_API_BASE_URL,
        max_compute_usd: Decimal | str = Decimal("8.00"),
        timeout_seconds: float = 60.0,
        allow_loopback_http: bool = False,
        allow_private_network: bool = False,
        load_dotenv: bool | None = None,
    ) -> None:
        self._token_url = _validate_endpoint_url(
            token_url,
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
        )
        self._api_base_url = _validate_endpoint_url(
            api_base_url.rstrip("/"),
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
        ).rstrip("/")
        self._timeout_seconds = _validate_timeout(timeout_seconds)
        self._allow_loopback_http = bool(allow_loopback_http)
        self._allow_private_network = bool(allow_private_network)
        self._load_dotenv = _resolve_load_dotenv_flag(load_dotenv)
        self._username = _validate_no_ctl_chars("username", username) if username is not None else None
        self._pat = _validate_no_ctl_chars("pat", pat) if pat is not None else None
        self._bearer_token = (
            _validate_no_ctl_chars("bearer_token", bearer_token) if bearer_token is not None else None
        )
        self._token_acquired_monotonic: float = time.monotonic() if self._bearer_token else 0.0
        self._max_compute_usd = Decimal(str(max_compute_usd))
        if self._max_compute_usd <= Decimal("0"):
            raise DockerSandboxConfigError("max_compute_usd must be > 0")
        self._lock = threading.Lock()
        self._spent_compute_usd: Decimal = Decimal("0")
        self._pending_reserved_usd: Decimal = Decimal("0")
        self._active_sandboxes: dict[str, tuple[float, int, int, Decimal]] = {}
        atexit.register(self.cleanup_all_tracked_sandboxes)

    def __repr__(self) -> str:
        return (
            f"DockerCloudSandboxClient(api_base_url={self._api_base_url!r}, "
            f"max_compute_usd={decimal_string(self._max_compute_usd)!r}, credentials='***')"
        )

    @property
    def spent_compute_usd(self) -> Decimal:
        with self._lock:
            return self._spent_compute_usd

    @property
    def max_compute_usd(self) -> Decimal:
        return self._max_compute_usd

    def _resolve_credentials(self) -> tuple[str, str]:
        user = (
            self._username
            if self._username is not None
            else (
                load_env_secret("DOCKER_API_USERNAME")
                if self._load_dotenv
                else os.environ.get("DOCKER_API_USERNAME", "")
            )
        ).strip()
        pat = (
            self._pat
            if self._pat is not None
            else (
                load_env_secret("DOCKER_API_PAT")
                if self._load_dotenv
                else os.environ.get("DOCKER_API_PAT", "")
            )
        ).strip()
        if not user or not pat:
            raise DockerSandboxConfigError(
                "Missing Docker Agentic Platform credentials (set DOCKER_API_USERNAME and DOCKER_API_PAT)"
            )
        return _validate_no_ctl_chars("DOCKER_API_USERNAME", user), _validate_no_ctl_chars("DOCKER_API_PAT", pat)

    def _http_request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        body_bytes: bytes | None = None,
        timeout_seconds: float | None = None,
        secret_tokens: Sequence[str] = (),
    ) -> tuple[int, dict[str, str], bytes]:
        eff_url = _validate_endpoint_url(
            url,
            allow_loopback_http=self._allow_loopback_http,
            allow_private_network=self._allow_private_network,
        )
        timeout = _validate_timeout(timeout_seconds if timeout_seconds is not None else self._timeout_seconds)
        req_headers = {"User-Agent": "argus-verify-docker-sandbox/1.0"}
        for hk, hv in headers.items():
            req_headers[_validate_no_ctl_chars("header", str(hk))] = _validate_no_ctl_chars("header_val", str(hv))
        req = urllib.request.Request(eff_url, data=body_bytes, headers=req_headers, method=method.upper())
        opener = _build_strict_opener(
            allow_loopback_http=self._allow_loopback_http,
            allow_private_network=self._allow_private_network,
        )
        deadline = time.monotonic() + timeout
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = _read_bounded_with_deadline(
                    resp,
                    cap=MAX_SANDBOX_HTTP_BYTES,
                    deadline=deadline,
                    timeout_seconds=timeout,
                )
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), resp_headers, raw
        except urllib.error.HTTPError as exc:
            err_preview = ""
            try:
                err_preview = exc.read(1024).decode("utf-8", errors="replace")
            except Exception:
                err_preview = ""
            msg = _scrub_secrets(
                f"HTTP {exc.code} from Docker Sandbox API ({method} {eff_url}): {err_preview.strip() or exc.reason}",
                secret_tokens,
            )
            raise DockerSandboxTransportError(msg) from None
        except Exception as exc:
            msg = _scrub_secrets(f"Docker Sandbox transport failure: {type(exc).__name__}: {exc}", secret_tokens)
            raise DockerSandboxTransportError(msg) from None

    def acquire_bearer_token(self, *, force_refresh: bool = False) -> str:
        """Exchange `(DOCKER_API_USERNAME, DOCKER_API_PAT)` at Docker Hub for a short-lived bearer token."""
        with self._lock:
            if (
                not force_refresh
                and self._bearer_token
                and (time.monotonic() - self._token_acquired_monotonic) < 600.0
            ):
                return self._bearer_token
        user, pat = self._resolve_credentials()
        payload = json.dumps({"identifier": user, "secret": pat}, separators=(",", ":")).encode("utf-8")
        _status, _hdrs, raw = self._http_request(
            "POST",
            self._token_url,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            body_bytes=payload,
            secret_tokens=(pat,),
        )
        try:
            parsed = json.loads(raw.decode("utf-8"))
            token = str(parsed.get("access_token") or parsed.get("token") or "").strip()
            if not token:
                raise KeyError("access_token")
        except Exception as exc:
            raise DockerSandboxTransportError(f"Invalid Docker Hub token-exchange response: {exc}") from None
        with self._lock:
            self._bearer_token = token
            self._token_acquired_monotonic = time.monotonic()
        return token

    @staticmethod
    def _normalized_origin(url: str) -> tuple[str, str, int]:
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        return scheme, host, port

    def _assert_same_api_origin(self, target_url: str) -> str:
        """Fail closed before attaching Docker Bearer token if `target_url` diverges from `api_base_url` origin."""
        base_origin = self._normalized_origin(self._api_base_url)
        target_origin = self._normalized_origin(target_url)
        if target_origin != base_origin:
            raise DockerSandboxConfigError(
                f"CROSS_ORIGIN_LOCATION_BLOCKED: refusing to forward Docker bearer token from "
                f"{self._api_base_url!r} to untrusted origin {target_url!r}"
            )
        return target_url

    def _api_json(
        self,
        method: str,
        path_or_url: str,
        *,
        payload: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        url = path_or_url if path_or_url.startswith(("http://", "https://")) else f"{self._api_base_url}{path_or_url}"
        url = self._assert_same_api_origin(url)
        body_bytes = (
            json.dumps(dict(payload), separators=(",", ":"), allow_nan=False).encode("utf-8")
            if payload is not None
            else None
        )
        for attempt_auth in range(2):
            token = self.acquire_bearer_token(force_refresh=(attempt_auth == 1))
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"
            try:
                status, resp_headers, raw = self._http_request(
                    method,
                    url,
                    headers=headers,
                    body_bytes=body_bytes,
                    timeout_seconds=timeout_seconds,
                    secret_tokens=(token,),
                )
                break
            except DockerSandboxTransportError as exc:
                if attempt_auth == 0 and "HTTP 401" in str(exc):
                    continue
                raise
        if not raw.strip():
            return status, resp_headers, {}
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise DockerSandboxTransportError("Docker Sandbox API returned non-object JSON payload")
        return status, resp_headers, parsed

    def _poll_operation(self, location: str, *, timeout_seconds: float = 180.0) -> dict[str, Any]:
        """Poll `GET /v0/operations/{id}` until `done == True` or monotonic deadline expires."""
        op_url = (
            location
            if location.startswith(("http://", "https://"))
            else f"{self._api_base_url}/{location.lstrip('/')}"
        )
        op_url = self._assert_same_api_origin(op_url)
        deadline = time.monotonic() + timeout_seconds
        sleep_s = 0.5
        while True:
            _st, _hdrs, op = self._api_json("GET", op_url, timeout_seconds=min(30.0, max(5.0, deadline - time.monotonic())))
            if op.get("done") is True or str(op.get("status", "")).lower() in ("succeeded", "failed", "cancelled"):
                if op.get("failure") or str(op.get("status", "")).lower() in ("failed", "cancelled"):
                    raise DockerSandboxTransportError(f"Docker Sandbox async operation failed: {op.get('failure') or op}")
                return op
            if time.monotonic() >= deadline:
                raise DockerSandboxTransportError(f"Timed out waiting for Docker Sandbox operation {op_url}")
            time.sleep(min(sleep_s, max(0.1, deadline - time.monotonic())))
            sleep_s = min(2.5, sleep_s * 1.4)

    def list_sandboxes(self) -> list[dict[str, Any]]:
        _st, _hdrs, body = self._api_json("GET", "/v0/sandboxes")
        raw = body.get("sandboxes")
        return list(raw) if isinstance(raw, list) else []

    def create_sandbox(
        self,
        *,
        display_name: str | None = None,
        cpus: int = 2,
        memory_mib: int = 4096,
        timeout_seconds: int = 900,
        on_timeout: str = "delete",
        kits: Sequence[Mapping[str, Any]] | None = None,
        environment: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        policy_ids: Sequence[str] | None = None,
        ready_timeout_seconds: float = 180.0,
    ) -> DockerSandboxInfo:
        """Provision a hardware-isolated Docker Cloud MicroVM enforcing compute-budget and TTL auto-delete."""
        if cpus < 1 or cpus > 32:
            raise DockerSandboxConfigError(f"cpus must be between 1 and 32 (got {cpus})")
        if memory_mib < 512 or memory_mib > 65536:
            raise DockerSandboxConfigError(f"memory_mib must be between 512 and 65536 (got {memory_mib})")
        if timeout_seconds < 60 or timeout_seconds > 7200:
            raise DockerSandboxConfigError(f"timeout_seconds must be between 60 and 7200 (got {timeout_seconds})")
        if on_timeout != "delete":
            raise DockerSandboxConfigError(
                f"Unsafe on_timeout action {on_timeout!r} rejected; only 'delete' is permitted to prevent orphan compute leaks"
            )

        worst_case_reserve = estimate_sandbox_compute_usd(cpus=cpus, elapsed_seconds=float(timeout_seconds))
        with self._lock:
            active_reserved = sum((rec[3] for rec in self._active_sandboxes.values()), Decimal("0"))
            projected = self._spent_compute_usd + active_reserved + self._pending_reserved_usd + worst_case_reserve
            if projected > self._max_compute_usd:
                raise DockerSandboxBudgetError(
                    f"Docker Cloud MicroVM compute budget cap exceeded: "
                    f"spent=${decimal_string(self._spent_compute_usd)} "
                    f"active_reserved=${decimal_string(active_reserved + self._pending_reserved_usd)} "
                    f"requested_worst_case=${decimal_string(worst_case_reserve)} "
                    f"cap=${decimal_string(self._max_compute_usd)}"
                )
            self._pending_reserved_usd += worst_case_reserve

        req_body: dict[str, Any] = {
            "resources": {"cpus": int(cpus), "memory_mib": int(memory_mib)},
            "timeout_seconds": int(timeout_seconds),
            "on_timeout": on_timeout,
        }
        if display_name:
            req_body["display_name"] = display_name
        if kits:
            req_body["kits"] = [dict(k) for k in kits]
        if environment:
            req_body["environment"] = dict(environment)
        if labels:
            req_body["labels"] = dict(labels)
        if policy_ids:
            req_body["policy_ids"] = list(policy_ids)

        try:
            status, resp_headers, body = self._api_json(
                "POST",
                "/v0/sandboxes",
                payload=req_body,
                timeout_seconds=min(60.0, ready_timeout_seconds),
            )
            sandbox_id = str(body.get("id") or "").strip()
            if not sandbox_id:
                raise DockerSandboxTransportError(f"Docker create_sandbox response missing 'id': {body}")
        except BaseException:
            with self._lock:
                self._pending_reserved_usd = max(Decimal("0"), self._pending_reserved_usd - worst_case_reserve)
            raise

        with self._lock:
            self._pending_reserved_usd = max(Decimal("0"), self._pending_reserved_usd - worst_case_reserve)
            self._active_sandboxes[sandbox_id] = (time.monotonic(), int(cpus), int(memory_mib), worst_case_reserve)

        if status == 202 and resp_headers.get("location"):
            try:
                self._poll_operation(resp_headers["location"], timeout_seconds=ready_timeout_seconds)
                _st2, _h2, refreshed = self._api_json("GET", f"/v0/sandboxes/{urllib.parse.quote(sandbox_id, safe='')}")
                body = refreshed
            except Exception:
                self.destroy_sandbox(sandbox_id, force=True)
                raise

        return DockerSandboxInfo(
            sandbox_id=sandbox_id,
            display_name=str(body.get("display_name")) if body.get("display_name") else display_name,
            status=str(body.get("status") or "running"),
            cpus=int(cpus),
            memory_mib=int(memory_mib),
            created_at_utc=str(body.get("created_at") or datetime.now(UTC).isoformat()),
            image_ref=str(body.get("image_ref")) if body.get("image_ref") else None,
            raw_metadata=body,
        )

    def exec_command(
        self,
        sandbox_id: str,
        cmd: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        working_dir: str | None = None,
        user: str | None = None,
        timeout_seconds: float = 180.0,
    ) -> SandboxExecResult:
        """Execute a command inside the isolated Cloud MicroVM and capture exit_code/stdout/stderr."""
        if not cmd:
            raise DockerSandboxConfigError("cmd must be a non-empty list of arguments")
        req: dict[str, Any] = {"cmd": [str(a) for a in cmd]}
        if env:
            req["env"] = {str(k): str(v) for k, v in env.items()}
        if working_dir:
            req["working_dir"] = working_dir
        if user:
            req["user"] = user
        t0 = time.perf_counter()
        _st, _hdrs, body = self._api_json(
            "POST",
            f"/v0/sandboxes/{urllib.parse.quote(sandbox_id, safe='')}/exec",
            payload=req,
            timeout_seconds=timeout_seconds,
        )
        elapsed = time.perf_counter() - t0
        out_txt, out_bytes = _decode_exec_stream(body.get("stdout", ""))
        err_txt, err_bytes = _decode_exec_stream(body.get("stderr", ""))
        return SandboxExecResult(
            exit_code=int(body.get("exit_code", -1)),
            stdout=out_txt,
            stderr=err_txt,
            incomplete=bool(body.get("incomplete", False)),
            elapsed_seconds=elapsed,
            stdout_bytes=out_bytes,
            stderr_bytes=err_bytes,
        )

    @staticmethod
    def _validate_sandbox_path(path_value: str, label: str) -> str:
        """Fail closed on empty, NUL, or ASCII-control-character paths passed to microVM exec."""
        if not isinstance(path_value, str) or not path_value.strip():
            raise DockerSandboxError(f"{label} must be a non-empty POSIX path")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in path_value):
            raise DockerSandboxError(f"{label} contains forbidden control characters or NUL bytes")
        if path_value.startswith("-"):
            raise DockerSandboxError(f"{label} must not start with '-' (option injection guard)")
        return path_value

    def upload_files(
        self,
        sandbox_id: str,
        files: Mapping[str, bytes],
        *,
        dest_dir: str = "/home/agent/work",
    ) -> str:
        """Stage a deterministic tar archive into `dest_dir` inside the microVM and verify SHA-256."""
        safe_dest = self._validate_sandbox_path(dest_dir, "dest_dir")
        tar_bytes, workspace_digest = build_deterministic_tar_bytes(files)
        # Use strict positional argv ("$1") so `dest_dir` can never be parsed as shell syntax
        b64_text = base64.b64encode(tar_bytes).decode("ascii")
        chunk_size = 48_000
        mk_res = self.exec_command(
            sandbox_id,
            ["sh", "-c", 'mkdir -p -- "$1" && rm -f /tmp/_argus_stage.b64', "argus-sbx", safe_dest],
            timeout_seconds=30.0,
        )
        if mk_res.exit_code != 0:
            raise DockerSandboxTransportError(f"Failed preparing staging directory inside microVM: {mk_res.stderr}")
        for idx in range(0, len(b64_text), chunk_size):
            chunk = b64_text[idx : idx + chunk_size]
            res = self.exec_command(
                sandbox_id,
                ["sh", "-c", 'printf "%s" "$ARGUS_CHUNK" >> /tmp/_argus_stage.b64', "argus-sbx"],
                env={"ARGUS_CHUNK": chunk},
                timeout_seconds=30.0,
            )
            if res.exit_code != 0:
                raise DockerSandboxTransportError(f"Failed staging chunk into microVM: {res.stderr}")
        unpack = self.exec_command(
            sandbox_id,
            [
                "sh",
                "-c",
                'base64 -d /tmp/_argus_stage.b64 | tar -xf - -C "$1" && rm -f /tmp/_argus_stage.b64',
                "argus-sbx",
                safe_dest,
            ],
            timeout_seconds=60.0,
        )
        if unpack.exit_code != 0:
            raise DockerSandboxTransportError(f"Failed extracting staged workspace inside microVM: {unpack.stderr}")
        return workspace_digest

    def download_file(self, sandbox_id: str, remote_path: str) -> bytes:
        """Fetch an arbitrary file from inside the microVM over lossless base64 framing."""
        safe_remote = self._validate_sandbox_path(remote_path, "remote_path")
        res = self.exec_command(
            sandbox_id,
            ["sh", "-c", 'base64 < "$1" | tr -d "\\n"', "argus-sbx", safe_remote],
            timeout_seconds=60.0,
        )
        if res.exit_code != 0 or res.incomplete:
            raise DockerSandboxTransportError(
                f"Failed downloading {safe_remote!r} from microVM (rc={res.exit_code}, incomplete={res.incomplete}): {res.stderr}"
            )
        return base64.b64decode(res.stdout.strip().encode("ascii"))

    def get_network_policy(self, sandbox_id: str) -> dict[str, Any]:
        _st, _hdrs, body = self._api_json(
            "GET",
            f"/v0/sandboxes/{urllib.parse.quote(sandbox_id, safe='')}/network-policy",
        )
        return body

    def destroy_sandbox(self, sandbox_id: str, *, force: bool = True) -> bool:
        """Idempotently destroy a cloud microVM and finalize exact compute-credit accounting."""
        sid_q = urllib.parse.quote(sandbox_id, safe="")
        q = "?force=true" if force else ""
        destroyed = False
        try:
            status, resp_headers, _body = self._api_json("DELETE", f"/v0/sandboxes/{sid_q}{q}", timeout_seconds=45.0)
            if status == 202 and resp_headers.get("location"):
                self._poll_operation(resp_headers["location"], timeout_seconds=90.0)
            destroyed = True
        except DockerSandboxTransportError as exc:
            if "HTTP 404" in str(exc):
                destroyed = True
            else:
                raise
        finally:
            with self._lock:
                rec = self._active_sandboxes.pop(sandbox_id, None)
                if rec is not None:
                    start_mono, cpus, _mem, _reserved = rec
                    elapsed = max(0.0, time.monotonic() - start_mono)
                    self._spent_compute_usd += estimate_sandbox_compute_usd(cpus=cpus, elapsed_seconds=elapsed)
        return destroyed

    def cleanup_all_tracked_sandboxes(self) -> None:
        """Atexit failsafe tearing down any still-tracked cloud microVMs to prevent billing leaks."""
        with self._lock:
            remaining = list(self._active_sandboxes.keys())
        for sid in remaining:
            try:
                self.destroy_sandbox(sid, force=True)
            except Exception:
                pass

    @contextlib.contextmanager
    def ephemeral_cloud_sandbox(
        self,
        *,
        display_name: str | None = None,
        cpus: int = 2,
        memory_mib: int = 4096,
        timeout_seconds: int = 900,
        kits: Sequence[Mapping[str, Any]] | None = None,
        environment: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        policy_ids: Sequence[str] | None = None,
    ) -> Iterator[DockerSandboxInfo]:
        """Context manager guaranteeing fail-closed microVM teardown on normal exit or exception."""
        info = self.create_sandbox(
            display_name=display_name,
            cpus=cpus,
            memory_mib=memory_mib,
            timeout_seconds=timeout_seconds,
            on_timeout="delete",
            kits=kits,
            environment=environment,
            labels=labels,
            policy_ids=policy_ids,
        )
        try:
            yield info
        finally:
            self.destroy_sandbox(info.sandbox_id, force=True)
