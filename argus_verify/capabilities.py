"""Principal Capability Matrix & ChaCha20-Poly1305 AEAD Vault Envelope Security (Stratum S0).

Zero extra third-party dependencies (stdlib + core `cryptography` only):
  1. `EndpointCapability` & `SidecarAccessPolicy`: replaces flat all-or-nothing bearer auth and
     unsafe unauthenticated cloud defaults with least-privilege role-scoped capabilities
     (Proposer vs. MLRO Reviewer Separation of Duties, Sovereign Examiner tipping-off gate,
     Vault Custodian administration, and true `PUBLIC_READ` showcase enforcement).
  2. `seal_vault_salts_envelope` & `open_vault_salts_envelope`: encrypts custodian salt files
     at rest using `ChaCha20-Poly1305` keyed via per-record `HKDF-SHA256` with `(bundle_id,
     field_merkle_root)` bound as AAD so stolen disk snapshots or storage backups expose zero
     cleartext `subject_id`, `disposition`, `classification`, or 256-bit salts.
"""
from __future__ import annotations

import base64
import enum
import hashlib
import hmac
import ipaddress
import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canonical import atomic_write_secret_bytes, canonical_json, loads_strict_json

VAULT_AEAD_ENVELOPE_VERSION: str = "argus-vault-aead-v1"
VAULT_AEAD_ALGORITHM: str = "ChaCha20-Poly1305+HKDF-SHA256"
VAULT_AEAD_DOMAIN: bytes = b"argus.vault.aead.v1"
VAULT_KEK_ENV_VAR: str = "ARGUS_VAULT_KEK_HEX"
_LOCAL_KEK_FILENAME: str = ".enclave_vault_kek"
_BEARER_HMAC_KEY: bytes = secrets.token_bytes(32)


class VaultCryptoError(ValueError):
    """Raised fail-closed on malformed, tampered, or undecryptable custodian vault envelopes."""


class CapabilityConfigError(ValueError):
    """Raised fail-closed when role-separated tokens collide or violate Separation of Duties."""


class RuntimeConfigError(ValueError):
    """Raised fail-closed at startup when operational environment settings are malformed or unsafe."""


_VALID_BOOL_ENV_TOKENS: frozenset[str] = frozenset({"0", "1", "true", "false", "yes", "no"})
_VALID_DEPLOYMENT_PROFILES: frozenset[str] = frozenset({
    "frontier-100usd",
    "always-free",
    "gcp-frontier-300usd",
    "gcp-always-free",
    "local-dev",
    "airgapped",
})
_LOOPBACK_BIND_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "testserver", ""})


def is_loopback_host(host: str | None) -> bool:
    """Return True iff `host` is empty, `localhost`, `testserver`, or a loopback IP address."""
    if host is None:
        return True
    cleaned = host.strip().lower().strip("[]")
    if cleaned in _LOOPBACK_BIND_HOSTS:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def is_non_loopback_runtime(environ: Mapping[str, str] | None = None) -> bool:
    """Return True when runtime environment indicates cloud or non-loopback network exposure.

    Enforces the invariant that a missing auth token or omitted showcase flag on a cloud or
    non-loopback bind (`0.0.0.0`, `frontier-100usd`, `always-free`, Kubernetes) NEVER silently
    grants `ALL_CAPABILITIES`.
    """
    env = os.environ if environ is None else environ
    if env.get("ARGUS_UNSAFE_ALLOW_UNAUTH_NONLOOPBACK", "").strip().lower() in ("1", "true", "yes"):
        return False
    profile = env.get("ARGUS_DEPLOYMENT_PROFILE", "").strip().lower()
    if profile in ("frontier-100usd", "always-free", "gcp-frontier-300usd", "gcp-always-free"):
        return True
    if (
        env.get("KUBERNETES_SERVICE_HOST", "").strip()
        or env.get("WEBSITE_SITE_NAME", "").strip()
        or env.get("K_SERVICE", "").strip()
        or env.get("K_REVISION", "").strip()
        or env.get("CLOUD_RUN_JOB", "").strip()
    ):
        return True
    bind_host = env.get("ARGUS_BIND_HOST", "").strip()
    if bind_host and not is_loopback_host(bind_host):
        return True
    return False


def validate_runtime_environment_config(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Validate operational environment variables fail-closed at startup before serving traffic."""
    env = os.environ if environ is None else environ
    checked: dict[str, Any] = {}

    for bool_var in (
        "ARGUS_PUBLIC_READONLY_SHOWCASE",
        "ARGUS_ALLOW_SIMULATED_CLOCK",
        "ARGUS_ALLOW_PRIVATE_LLM_NETWORK",
        "ARGUS_ALLOW_RAW_PRIVATE_KEY_OVER_HTTP",
        "ARGUS_LOAD_DOTENV",
        "ARGUS_UNSAFE_ALLOW_UNAUTH_NONLOOPBACK",
        "ARGUS_ALLOW_LOOPBACK_LLM",
        "ARGUS_ALLOW_NAT64_NETWORK",
        "ARGUS_KMS_ALLOW_LOOPBACK_HTTP",
    ):
        raw_b = env.get(bool_var)
        if raw_b is not None and raw_b.strip():
            norm_b = raw_b.strip().lower()
            if norm_b not in _VALID_BOOL_ENV_TOKENS:
                raise RuntimeConfigError(
                    f"Invalid boolean setting {bool_var}={raw_b!r}; expected one of 0/1/true/false/yes/no"
                )
            checked[bool_var] = norm_b in ("1", "true", "yes")

    raw_prof = env.get("ARGUS_DEPLOYMENT_PROFILE", "").strip().lower()
    if raw_prof:
        if raw_prof not in _VALID_DEPLOYMENT_PROFILES:
            raise RuntimeConfigError(
                f"Invalid ARGUS_DEPLOYMENT_PROFILE={raw_prof!r}; expected one of {sorted(_VALID_DEPLOYMENT_PROFILES)}"
            )
        checked["ARGUS_DEPLOYMENT_PROFILE"] = raw_prof

    raw_spend = env.get("ARGUS_MAX_DAILY_LLM_SPEND_USD", "").strip()
    if raw_spend:
        try:
            spend_dec = Decimal(raw_spend)
        except (InvalidOperation, ValueError) as exc:
            raise RuntimeConfigError(
                f"Invalid ARGUS_MAX_DAILY_LLM_SPEND_USD={raw_spend!r}: must be a finite Decimal"
            ) from exc
        if not spend_dec.is_finite() or spend_dec < Decimal("0") or spend_dec > Decimal("1000"):
            raise RuntimeConfigError(
                f"ARGUS_MAX_DAILY_LLM_SPEND_USD={raw_spend!r} out of safe bounds [0, 1000]"
            )
        checked["ARGUS_MAX_DAILY_LLM_SPEND_USD"] = str(spend_dec)

    for int_var, lo, hi in (
        ("ARGUS_MAX_CONCURRENT_COMPUTE", 1, 256),
        ("ARGUS_INSPECTOR_MAX_ENTRIES", 1, 4096),
    ):
        raw_i = env.get(int_var, "").strip()
        if raw_i:
            try:
                val_i = int(raw_i)
            except ValueError as exc:
                raise RuntimeConfigError(f"Invalid integer setting {int_var}={raw_i!r}") from exc
            if not (lo <= val_i <= hi):
                raise RuntimeConfigError(f"{int_var}={val_i} out of safe bounds [{lo}, {hi}]")
            checked[int_var] = val_i

    raw_idle = env.get("ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS", "").strip()
    if raw_idle:
        try:
            idle_f = float(raw_idle)
        except ValueError as exc:
            raise RuntimeConfigError(
                f"Invalid ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS={raw_idle!r}"
            ) from exc
        if not (0.05 <= idle_f <= 600.0):
            raise RuntimeConfigError(
                f"ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS={idle_f} out of safe bounds [0.05, 600.0]"
            )
        checked["ARGUS_STREAM_CHUNK_IDLE_TIMEOUT_SECONDS"] = idle_f

    raw_kek = env.get(VAULT_KEK_ENV_VAR, "").strip()
    if raw_kek:
        parse_vault_kek_hex(raw_kek)
        checked[VAULT_KEK_ENV_VAR] = "CONFIGURED_256_BIT"

    return checked


class EndpointCapability(enum.StrEnum):
    """Least-privilege capability required for each HTTP sidecar / MCP action."""

    PUBLIC_READ = "PUBLIC_READ"
    VERIFY_READONLY = "VERIFY_READONLY"
    INCIDENT_DECLARE_HALT = "INCIDENT_DECLARE_HALT"
    PROPOSE_COMPILE = "PROPOSE_COMPILE"
    MLRO_APPROVE = "MLRO_APPROVE"
    DISCLOSE_SAFE_314B = "DISCLOSE_SAFE_314B"
    DISCLOSE_EXAMINER_PRIVILEGED = "DISCLOSE_EXAMINER_PRIVILEGED"
    VAULT_ADMIN = "VAULT_ADMIN"
    SCITT_APPEND = "SCITT_APPEND"


ALL_CAPABILITIES: frozenset[EndpointCapability] = frozenset(EndpointCapability)

PUBLIC_SHOWCASE_CAPABILITIES: frozenset[EndpointCapability] = frozenset({
    EndpointCapability.PUBLIC_READ,
})

PROPOSER_ROLE_CAPABILITIES: frozenset[EndpointCapability] = frozenset({
    EndpointCapability.PUBLIC_READ,
    EndpointCapability.VERIFY_READONLY,
    EndpointCapability.INCIDENT_DECLARE_HALT,
    EndpointCapability.PROPOSE_COMPILE,
    EndpointCapability.DISCLOSE_SAFE_314B,
    EndpointCapability.SCITT_APPEND,
})

MLRO_ROLE_CAPABILITIES: frozenset[EndpointCapability] = frozenset({
    EndpointCapability.PUBLIC_READ,
    EndpointCapability.VERIFY_READONLY,
    EndpointCapability.INCIDENT_DECLARE_HALT,
    EndpointCapability.MLRO_APPROVE,
    EndpointCapability.DISCLOSE_SAFE_314B,
    EndpointCapability.DISCLOSE_EXAMINER_PRIVILEGED,
})

EXAMINER_ROLE_CAPABILITIES: frozenset[EndpointCapability] = frozenset({
    EndpointCapability.PUBLIC_READ,
    EndpointCapability.VERIFY_READONLY,
    EndpointCapability.INCIDENT_DECLARE_HALT,
    EndpointCapability.DISCLOSE_SAFE_314B,
    EndpointCapability.DISCLOSE_EXAMINER_PRIVILEGED,
})

VAULT_ADMIN_ROLE_CAPABILITIES: frozenset[EndpointCapability] = frozenset({
    EndpointCapability.PUBLIC_READ,
    EndpointCapability.VERIFY_READONLY,
    EndpointCapability.INCIDENT_DECLARE_HALT,
    EndpointCapability.VAULT_ADMIN,
})


def _hmac_token_digest(secret: str) -> bytes:
    """Length-hiding constant-time HMAC-SHA256 digest for bearer token equality."""
    return hmac.new(_BEARER_HMAC_KEY, secret.encode("utf-8"), hashlib.sha256).digest()


def verify_bearer_secret_constant_time(auth_header: str, expected_secret: str) -> bool:
    """Validate `Authorization: Bearer <secret>` in constant time without leaking token length."""
    parts = auth_header.strip().split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        return False
    return hmac.compare_digest(_hmac_token_digest(parts[1]), _hmac_token_digest(expected_secret))


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Resolved least-privilege principal and granted capability set for a single request."""

    role: str
    capabilities: frozenset[EndpointCapability]

    def has_capability(self, cap: EndpointCapability) -> bool:
        return cap in self.capabilities


class SidecarAccessPolicy:
    """Role-separated capability policy preventing flat-token SoD collapse & unauth cloud exposure.

    Modes:
      1. `public_readonly_showcase=True`: strictly permits `PUBLIC_READ` routes without credentials
         and rejects every mutating, signing, paid-LLM, vault, or disclosure route with HTTP 403.
      2. Role-separated tokens (`proposer_token`, `mlro_token`, `examiner_token`, `vault_admin_token`):
         enforces strict cryptographic Separation of Duties (rejecting identical tokens across
         distinct roles at startup so a proposer can never call `/v1/approve`, `/v1/vault/shred`,
         or privileged `SOVEREIGN_EXAMINER` `/v1/disclose`).
      3. Legacy single `api_token`: if configured alongside `mlro_token`, `api_token` drops
         `MLRO_APPROVE` so MLRO SoD holds; if configured alone without `mlro_token`, retains
         backward-compatible administrative access unless `forbid_flat_token_mlro_approval=True`.
      4. Local loopback dev mode (`public_readonly_showcase=False` and zero tokens configured):
         grants in-process / loopback local testing access.
    """

    def __init__(
        self,
        *,
        api_token: str | None = None,
        proposer_token: str | None = None,
        mlro_token: str | None = None,
        examiner_token: str | None = None,
        vault_admin_token: str | None = None,
        public_readonly_showcase: bool = False,
        non_loopback_default_readonly: bool = False,
        forbid_flat_token_mlro_approval: bool = False,
    ) -> None:
        self.public_readonly_showcase = bool(public_readonly_showcase)
        self.non_loopback_default_readonly = bool(non_loopback_default_readonly)
        self.forbid_flat_token_mlro_approval = bool(forbid_flat_token_mlro_approval)
        raw_roles: list[tuple[str, str | None, frozenset[EndpointCapability]]] = [
            ("proposer", proposer_token, PROPOSER_ROLE_CAPABILITIES),
            ("mlro", mlro_token, MLRO_ROLE_CAPABILITIES),
            ("examiner", examiner_token, EXAMINER_ROLE_CAPABILITIES),
            ("vault_admin", vault_admin_token, VAULT_ADMIN_ROLE_CAPABILITIES),
        ]
        # Fail closed if distinct named role tokens share identical secret material
        seen_named: list[tuple[str, str]] = []
        for rname, tok, _ in raw_roles:
            clean = tok.strip() if isinstance(tok, str) and tok.strip() else None
            if clean is None:
                continue
            for prev_role, prev_tok in seen_named:
                if hmac.compare_digest(_hmac_token_digest(clean), _hmac_token_digest(prev_tok)):
                    raise CapabilityConfigError(
                        f"Separation-of-Duties violation: role token '{rname}' cannot equal '{prev_role}' token"
                    )
            seen_named.append((rname, clean))

        self._role_bindings: list[tuple[str, str, frozenset[EndpointCapability]]] = []
        for rname, tok, caps in raw_roles:
            clean = tok.strip() if isinstance(tok, str) and tok.strip() else None
            if clean is not None:
                self._role_bindings.append((rname, clean, caps))

        clean_api = api_token.strip() if isinstance(api_token, str) and api_token.strip() else None
        if clean_api is not None:
            for prev_role, prev_tok in seen_named:
                if hmac.compare_digest(_hmac_token_digest(clean_api), _hmac_token_digest(prev_tok)):
                    raise CapabilityConfigError(
                        f"Separation-of-Duties violation: api_token cannot equal dedicated '{prev_role}' token"
                    )
            api_caps = set(ALL_CAPABILITIES)
            if (mlro_token and mlro_token.strip()) or self.forbid_flat_token_mlro_approval:
                api_caps.discard(EndpointCapability.MLRO_APPROVE)
            if examiner_token and examiner_token.strip():
                api_caps.discard(EndpointCapability.DISCLOSE_EXAMINER_PRIVILEGED)
            if vault_admin_token and vault_admin_token.strip():
                api_caps.discard(EndpointCapability.VAULT_ADMIN)
            self._role_bindings.append(("api_admin", clean_api, frozenset(api_caps)))

        self._has_any_token = len(self._role_bindings) > 0

    @property
    def requires_authentication(self) -> bool:
        return self._has_any_token

    @property
    def is_role_separated(self) -> bool:
        return any(r != "api_admin" for r, _, _ in self._role_bindings)

    @property
    def is_effective_readonly_showcase(self) -> bool:
        """True when zero tokens are configured and showcase OR non-loopback fail-closed guard applies."""
        return not self._has_any_token and (self.public_readonly_showcase or self.non_loopback_default_readonly)

    def authenticate(self, auth_header: str | None) -> AuthenticatedPrincipal | None:
        """Resolve an `Authorization: Bearer ...` header into a least-privilege principal."""
        if not self._has_any_token:
            if self.public_readonly_showcase or self.non_loopback_default_readonly:
                return AuthenticatedPrincipal(
                    role="public_showcase_anon",
                    capabilities=PUBLIC_SHOWCASE_CAPABILITIES,
                )
            return AuthenticatedPrincipal(
                role="local_loopback_dev",
                capabilities=ALL_CAPABILITIES,
            )
        if not auth_header:
            return None
        matched: AuthenticatedPrincipal | None = None
        # Evaluate all bindings without early exit to avoid timing side-channels across roles
        for role_name, secret_tok, caps in self._role_bindings:
            if verify_bearer_secret_constant_time(auth_header, secret_tok):
                matched = AuthenticatedPrincipal(role=role_name, capabilities=caps)
        return matched

    def check_request(
        self,
        *,
        auth_header: str | None,
        required: EndpointCapability,
    ) -> tuple[bool, int, str, AuthenticatedPrincipal | None]:
        """Authorize a request against `required` capability.

        Returns `(allowed, http_status, error_code, principal)`.
        """
        if required == EndpointCapability.PUBLIC_READ:
            principal = self.authenticate(auth_header) or AuthenticatedPrincipal(
                role="public_anon",
                capabilities=PUBLIC_SHOWCASE_CAPABILITIES,
            )
            return True, 200, "OK", principal

        if (self.public_readonly_showcase or self.non_loopback_default_readonly) and not self._has_any_token:
            return (
                False,
                403,
                "PUBLIC_SHOWCASE_READONLY",
                AuthenticatedPrincipal(role="public_showcase_anon", capabilities=PUBLIC_SHOWCASE_CAPABILITIES),
            )

        auth_principal = self.authenticate(auth_header)
        if auth_principal is None:
            return False, 401, "UNAUTHORIZED", None

        if not auth_principal.has_capability(required):
            return False, 403, "INSUFFICIENT_CAPABILITY", auth_principal

        return True, 200, "OK", auth_principal


def validate_vault_kek_bytes(kek: bytes) -> bytes:
    if not isinstance(kek, (bytes, bytearray)) or len(kek) != 32:
        raise VaultCryptoError("Custodian vault KEK must be exactly 32 bytes (256 bits)")
    return bytes(kek)


def compute_vault_kek_fingerprint(kek: bytes) -> str:
    """Return the non-secret 16-hex SHA-256 fingerprint matching AEAD envelope `key_fingerprint`."""
    valid_kek = validate_vault_kek_bytes(kek)
    return hashlib.sha256(valid_kek).hexdigest()[:16]


def assess_vault_kek_portability(
    *,
    durable_state_mounted: bool,
    kek_custody_mode: str,
) -> dict[str, Any]:
    """Assess whether encrypted custodian vault envelopes survive clean-machine DR restore.

    Flags the real-world operational trap where `durable_state_mounted=True` uses a co-located
    `LOCAL_KEYFILE_DEV_ONLY` (`.enclave_vault_kek`) excluded from `backup.py` archives.
    """
    mode = str(kek_custody_mode or "UNCONFIGURED").strip()
    is_external = mode in ("EXTERNAL_ENV_KEK_ZERO_DISK_KEY", "EXTERNAL_MEMORY_KEK_ZERO_DISK_KEY")
    if not durable_state_mounted:
        return {
            "portable_for_clean_machine_dr": is_external,
            "portable_for_dr": True,
            "risk_code": "EPHEMERAL_RUNTIME" if mode == "UNCONFIGURED" else "OK",
            "kek_custody_mode": mode,
            "remediation_hint": None,
        }
    if is_external:
        return {
            "portable_for_clean_machine_dr": True,
            "portable_for_dr": True,
            "risk_code": "OK",
            "kek_custody_mode": mode,
            "remediation_hint": None,
        }
    return {
        "portable_for_clean_machine_dr": False,
        "portable_for_dr": False,
        "risk_code": "NON_PORTABLE_CO_LOCATED_VAULT_KEK",
        "kek_custody_mode": mode,
        "remediation_hint": (
            "Vault KEK is auto-generated inside the mounted state volume (excluded from DR backups). "
            "Set a 64-hex ARGUS_VAULT_KEK_HEX secret out-of-band (e.g. Google Secret Manager, "
            "GitHub Environment 'production', or Azure Key Vault) so clean-machine DR restores can "
            "decrypt ChaCha20-Poly1305 salts."
        ),
    }


def parse_vault_kek_hex(raw_hex: str) -> bytes:
    cleaned = raw_hex.strip()
    if len(cleaned) != 64:
        raise VaultCryptoError(f"{VAULT_KEK_ENV_VAR} must be exactly 64 hex characters (256 bits)")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise VaultCryptoError(f"Invalid hex encoding in {VAULT_KEK_ENV_VAR}: {exc}") from None
    return validate_vault_kek_bytes(raw)


def resolve_vault_kek(
    vault_dir: Path | None = None,
    *,
    explicit_kek: bytes | None = None,
    env_var: str = VAULT_KEK_ENV_VAR,
) -> tuple[bytes, str]:
    """Resolve 256-bit vault Key Encryption Key and return `(kek_bytes, custody_mode)`.

    Priority:
      1. Explicit `explicit_kek` (in-memory KMS/Key Vault secret; zero key file on disk).
      2. Environment variable `ARGUS_VAULT_KEK_HEX` (64-hex; zero key file on disk).
      3. Local `0o600` key file in `vault_dir / .enclave_vault_kek` (single-host dev restart durability).
      4. Process-ephemeral CSPRNG KEK when `vault_dir is None`.
    """
    if explicit_kek is not None:
        return validate_vault_kek_bytes(explicit_kek), "EXTERNAL_MEMORY_KEK_ZERO_DISK_KEY"
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return parse_vault_kek_hex(env_val), "EXTERNAL_ENV_KEK_ZERO_DISK_KEY"
    if vault_dir is None:
        return secrets.token_bytes(32), "EPHEMERAL_RAM_KEK"
    vault_dir.mkdir(parents=True, exist_ok=True)
    kek_path = vault_dir / _LOCAL_KEK_FILENAME
    if kek_path.is_file():
        raw = kek_path.read_bytes().strip()
        if len(raw) == 64:
            return parse_vault_kek_hex(raw.decode("ascii")), "LOCAL_KEYFILE_DEV_ONLY"
        if len(raw) == 32:
            return validate_vault_kek_bytes(raw), "LOCAL_KEYFILE_DEV_ONLY"
        raise VaultCryptoError(f"Corrupted local vault KEK file: {kek_path.name}")
    fresh = secrets.token_bytes(32)
    try:
        atomic_write_secret_bytes(kek_path, fresh.hex().encode("ascii") + b"\n", fsync=True, refuse_overwrite=True)
        return fresh, "LOCAL_KEYFILE_DEV_ONLY"
    except Exception:
        # Concurrent startup race: load the winner's persisted KEK
        raw = kek_path.read_bytes().strip()
        return parse_vault_kek_hex(raw.decode("ascii")), "LOCAL_KEYFILE_DEV_ONLY"


def _derive_vault_subkey(kek: bytes, *, nonce: bytes, bundle_id: str, field_merkle_root: str) -> bytes:
    info = VAULT_AEAD_DOMAIN + b"\x00" + bundle_id.encode("utf-8") + b"\x00" + field_merkle_root.encode("ascii")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce,
        info=info,
    ).derive(kek)


def _vault_aad(bundle_id: str, field_merkle_root: str) -> bytes:
    return VAULT_AEAD_DOMAIN + b"\x00" + bundle_id.encode("utf-8") + b"\x00" + field_merkle_root.encode("ascii")


def is_encrypted_vault_envelope(raw_obj: Mapping[str, Any]) -> bool:
    return raw_obj.get("vault_envelope_version") == VAULT_AEAD_ENVELOPE_VERSION


def seal_vault_salts_envelope(
    *,
    bundle_id: str,
    field_merkle_root: str,
    plaintext_salts_bytes: bytes,
    kek: bytes,
    nonce: bytes | None = None,
) -> bytes:
    """Seal canonical `salts.json` bytes inside a `ChaCha20-Poly1305` AEAD envelope bound to `(bundle_id, root)`."""
    valid_kek = validate_vault_kek_bytes(kek)
    if not bundle_id or not field_merkle_root or len(field_merkle_root) != 64:
        raise VaultCryptoError("bundle_id and 64-hex field_merkle_root are required for AEAD vault sealing")
    eff_nonce = secrets.token_bytes(12) if nonce is None else bytes(nonce)
    if len(eff_nonce) != 12:
        raise VaultCryptoError("ChaCha20-Poly1305 nonce must be exactly 12 bytes")
    dek = _derive_vault_subkey(valid_kek, nonce=eff_nonce, bundle_id=bundle_id, field_merkle_root=field_merkle_root)
    aad = _vault_aad(bundle_id, field_merkle_root)
    ct = ChaCha20Poly1305(dek).encrypt(eff_nonce, plaintext_salts_bytes, aad)
    envelope: dict[str, Any] = {
        "vault_envelope_version": VAULT_AEAD_ENVELOPE_VERSION,
        "algorithm": VAULT_AEAD_ALGORITHM,
        "bundle_id": bundle_id,
        "field_merkle_root": field_merkle_root,
        "key_fingerprint": hashlib.sha256(valid_kek).hexdigest()[:16],
        "nonce_b64": base64.b64encode(eff_nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }
    return canonical_json(envelope)


def open_vault_salts_envelope(
    raw_bytes: bytes,
    *,
    expected_bundle_id: str,
    kek: bytes,
    expected_field_merkle_root: str | None = None,
    allow_legacy_plaintext: bool = True,
) -> dict[str, Any]:
    """Decrypt and authenticate an `argus-vault-aead-v1` custodian salts file in memory.

    Fail-closed against cross-bundle file swapping (`bundle_id` / `field_merkle_root` AAD binding),
    ciphertext bit flips, and key mismatches. Transparently accepts legacy plaintext `argus-sd-merkle-v1`
    files only when `allow_legacy_plaintext=True`.
    """
    try:
        parsed = loads_strict_json(raw_bytes)
    except Exception as exc:
        raise VaultCryptoError(f"Malformed custodian vault file: {exc}") from None
    if not isinstance(parsed, dict):
        raise VaultCryptoError("Custodian vault file must decode to a JSON object")

    if not is_encrypted_vault_envelope(parsed):
        if not allow_legacy_plaintext:
            raise VaultCryptoError("Unencrypted plaintext custodian vault file rejected fail-closed")
        if expected_field_merkle_root is not None and parsed.get("field_merkle_root") != expected_field_merkle_root:
            raise VaultCryptoError("Custodian vault field_merkle_root mismatch")
        return parsed

    valid_kek = validate_vault_kek_bytes(kek)
    if parsed.get("algorithm") != VAULT_AEAD_ALGORITHM:
        raise VaultCryptoError(f"Unsupported vault AEAD algorithm: {parsed.get('algorithm')!r}")
    env_bid = str(parsed.get("bundle_id") or "")
    env_root = str(parsed.get("field_merkle_root") or "")
    if env_bid != expected_bundle_id:
        raise VaultCryptoError(
            f"Custodian vault cross-bundle swap detected: envelope bundle_id={env_bid!r} != {expected_bundle_id!r}"
        )
    if expected_field_merkle_root is not None and env_root != expected_field_merkle_root:
        raise VaultCryptoError("Custodian vault envelope field_merkle_root mismatch")
    try:
        nonce = base64.b64decode(str(parsed["nonce_b64"]), validate=True)
        ct = base64.b64decode(str(parsed["ciphertext_b64"]), validate=True)
    except Exception as exc:
        raise VaultCryptoError(f"Malformed base64 fields in AEAD vault envelope: {exc}") from None
    if len(nonce) != 12 or len(ct) < 17:
        raise VaultCryptoError("Invalid AEAD nonce or ciphertext length in custodian vault envelope")

    dek = _derive_vault_subkey(valid_kek, nonce=nonce, bundle_id=env_bid, field_merkle_root=env_root)
    aad = _vault_aad(env_bid, env_root)
    try:
        plaintext = ChaCha20Poly1305(dek).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise VaultCryptoError(
            f"Custodian vault AEAD authentication failed for bundle_id '{expected_bundle_id}' "
            "(wrong KEK, tampered ciphertext, or cross-bundle AAD mismatch)"
        ) from None

    decoded = loads_strict_json(plaintext)
    if not isinstance(decoded, dict):
        raise VaultCryptoError("Decrypted custodian vault payload is not a JSON object")
    if decoded.get("field_merkle_root") != env_root:
        raise VaultCryptoError("Decrypted custodian vault field_merkle_root diverges from AEAD header")
    return decoded
