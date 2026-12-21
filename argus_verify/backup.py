"""Stratum-S3 Proof-Carrying Enclave State Backup & Clean-Machine Restore Prover (`argus_verify/backup.py`).

Zero extra PyPI dependencies (stdlib + Stratum S0/S3 only). Proves disaster recovery by:
  1. Acquiring cross-process locks across the SCITT transparency log, idempotency/supersession
     journals, Emergency Halt latch, daily LLM spend ledger, and AEAD custodian vault;
  2. Refusing fail-closed to archive cleartext (non-AEAD) custodian `.salts.json` files or
     co-located `.enclave_vault_kek` files so backup storage never holds cleartext
     `31 U.S.C. § 5318(g)(2)` salts alongside decryption keys;
  3. Sealing an authoritative RFC 9162 SCITT `SignedTreeHead`, active `EmergencyHaltState`,
     and per-file SHA-256 inventory inside a signed `backup_manifest.json` (`argus.backup.manifest.v1`);
  4. Restoring onto a clean target directory via bounded ZIP extraction (`<= 250 MiB`, `<= 20:1`),
     re-verifying manifest signature, per-file digests, reconstructed SCITT Merkle root parity,
     every sealed `.zip` bundle, every AEAD vault salt envelope, and active Emergency Halt preservation
     BEFORE atomically committing the restored state.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
import time
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .bundle import read_hardened_bundle_zip
from .canonical import (
    atomic_write_bytes,
    atomic_write_secret_bytes,
    canonical_digest,
    canonical_json,
    cross_process_file_lock,
    loads_strict_json,
    sha256_hex,
)
from .capabilities import (
    compute_vault_kek_fingerprint,
    is_encrypted_vault_envelope,
    open_vault_salts_envelope,
)
from .crypto import (
    AnySigner,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from .emergency_halt import EmergencyHaltController, IncidentQuarantineRegistry
from .transparency import (
    JsonlFileLogStore,
    SignedTreeHead,
    TransparencyLog,
    verify_signed_tree_head,
)
from .trust_root import InstitutionalTrustRoot, verify_institutional_trust_root

BACKUP_MANIFEST_VERSION: str = "argus-enclave-backup-v1"
BACKUP_MANIFEST_DOMAIN: bytes = b"argus.backup.manifest.v1"
BACKUP_MANIFEST_SIG_DOMAIN: bytes = b"argus.backup.manifest.sig.v1"

MAX_BACKUP_ARCHIVE_UNCOMPRESSED_BYTES: int = 250 * 1024 * 1024  # 250 MiB
MAX_BACKUP_ARCHIVE_FILES: int = 4096
MAX_BACKUP_COMPRESSION_RATIO: float = 20.0

_MANIFEST_MEMBER: str = "backup_manifest.json"
_FIXED_ZIP_EPOCH: int = 1795996800  # deterministic canonical archive mtime
_ALLOWED_BACKUP_PREFIXES: tuple[str, ...] = ("bundles/", "vault/")
_ALLOWED_BACKUP_TOP_FILES: frozenset[str] = frozenset({"scitt_log.jsonl"})
_EXCLUDED_VAULT_SECRET_FILENAMES: frozenset[str] = frozenset({".enclave_vault_kek"})
_SECRET_RESTORE_NAMES: frozenset[str] = frozenset({
    "_EMERGENCY_HALT_LATCH.json",
    "_INCIDENT_QUARANTINE_REGISTRY.json",
    "_DAILY_LLM_SPEND_LEDGER.json",
    "_enclave_salt_seed.key",
})


class EnclaveBackupError(ValueError):
    """Raised fail-closed when enclave backup or disaster-recovery restore violates invariants."""


@dataclass(frozen=True)
class EnclaveBackupReport:
    """Cryptographic summary of an archived ARGUS stateful enclave snapshot."""

    backup_version: str
    archive_path: str
    archive_sha256: str
    created_at_utc: str
    manifest_digest: str
    signer_key_id: str
    files_archived: int
    bundles_count: int
    encrypted_vault_entries: int
    scitt_tree_size: int
    scitt_root_hash: str
    emergency_halt_active: bool
    emergency_halt_id: str | None
    vault_kek_excluded: bool
    active_quarantine_count: int = 0
    vault_kek_fingerprint: str | None = None
    vault_kek_portable_for_dr: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "backup_version": self.backup_version,
            "archive_path": self.archive_path,
            "archive_sha256": self.archive_sha256,
            "created_at_utc": self.created_at_utc,
            "manifest_digest": self.manifest_digest,
            "signer_key_id": self.signer_key_id,
            "files_archived": self.files_archived,
            "bundles_count": self.bundles_count,
            "encrypted_vault_entries": self.encrypted_vault_entries,
            "scitt_tree_size": self.scitt_tree_size,
            "scitt_root_hash": self.scitt_root_hash,
            "emergency_halt_active": self.emergency_halt_active,
            "emergency_halt_id": self.emergency_halt_id,
            "vault_kek_excluded": self.vault_kek_excluded,
            "active_quarantine_count": self.active_quarantine_count,
            "vault_kek_fingerprint": self.vault_kek_fingerprint,
            "vault_kek_portable_for_dr": self.vault_kek_portable_for_dr,
        }


@dataclass(frozen=True)
class EnclaveRestoreReport:
    """Cryptographic verification outcome of restoring an enclave backup onto a clean target."""

    restored: bool
    target_state_dir: str
    archive_sha256: str
    manifest_digest: str
    files_restored: int
    bundles_verified: int
    vault_entries_verified: int
    vault_entries_decrypted: int
    scitt_tree_size: int
    scitt_root_hash: str
    emergency_halt_active: bool
    emergency_halt_id: str | None
    active_quarantine_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "restored": self.restored,
            "target_state_dir": self.target_state_dir,
            "archive_sha256": self.archive_sha256,
            "manifest_digest": self.manifest_digest,
            "files_restored": self.files_restored,
            "bundles_verified": self.bundles_verified,
            "vault_entries_verified": self.vault_entries_verified,
            "vault_entries_decrypted": self.vault_entries_decrypted,
            "scitt_tree_size": self.scitt_tree_size,
            "scitt_root_hash": self.scitt_root_hash,
            "emergency_halt_active": self.emergency_halt_active,
            "emergency_halt_id": self.emergency_halt_id,
            "active_quarantine_count": self.active_quarantine_count,
        }


def _validate_archive_member_path(rel_path: str) -> str:
    clean = rel_path.replace("\\", "/").strip()
    if (
        not clean
        or clean.startswith("/")
        or ".." in clean.split("/")
        or "\x00" in clean
        or clean.endswith("/")
    ):
        raise EnclaveBackupError(f"BACKUP_UNSAFE_MEMBER_PATH: rejected unsafe archive member {rel_path!r}")
    if clean == _MANIFEST_MEMBER or clean in _ALLOWED_BACKUP_TOP_FILES:
        return clean
    if any(clean.startswith(pref) for pref in _ALLOWED_BACKUP_PREFIXES):
        parts = clean.split("/")
        if len(parts) != 2 or not parts[1] or parts[1].endswith(".lock"):
            raise EnclaveBackupError(f"BACKUP_UNSAFE_MEMBER_PATH: rejected nested/lock member {rel_path!r}")
        if parts[0] == "vault" and parts[1] in _EXCLUDED_VAULT_SECRET_FILENAMES:
            raise EnclaveBackupError(
                f"BACKUP_KEK_FORBIDDEN_IN_ARCHIVE: refusing to handle co-located KEK file {rel_path!r}"
            )
        return clean
    raise EnclaveBackupError(f"BACKUP_UNALLOWED_MEMBER_PATH: unexpected archive member {rel_path!r}")


def _write_canonical_zip_entry(zout: zipfile.ZipFile, name: str, data: bytes) -> None:
    fixed_dt = time.gmtime(_FIXED_ZIP_EPOCH)[:6]
    zi = zipfile.ZipInfo(filename=name, date_time=fixed_dt)
    zi.create_system = 3
    zi.external_attr = (0o600 | stat.S_IFREG) << 16
    zi.compress_type = zipfile.ZIP_DEFLATED
    zout.writestr(zi, data)


def _assert_vault_salt_is_aead_encrypted(path: Path, raw_bytes: bytes, *, vault_kek: bytes | None) -> None:
    try:
        parsed = loads_strict_json(raw_bytes)
    except Exception as exc:
        raise EnclaveBackupError(f"BACKUP_CORRUPT_VAULT_FILE ({path.name}): {exc}") from None
    if not isinstance(parsed, dict) or not is_encrypted_vault_envelope(parsed):
        raise EnclaveBackupError(
            f"BACKUP_CLEARTEXT_SALTS_FORBIDDEN: custodian vault entry '{path.name}' is not ChaCha20-Poly1305 AEAD "
            "encrypted; refusing to export unencrypted 31 U.S.C. 5318(g)(2) salts"
        )
    if vault_kek is not None:
        bundle_id = path.name[: -len(".salts.json")]
        open_vault_salts_envelope(
            raw_bytes,
            expected_bundle_id=bundle_id,
            kek=vault_kek,
            allow_legacy_plaintext=False,
        )


def create_enclave_backup_archive(
    state_dir: Path | str,
    out_zip_path: Path | str,
    *,
    signer: AnySigner,
    log_signer: AnySigner | None = None,
    log_id: str = "argus-sidecar-log",
    vault_kek: bytes | None = None,
    require_portable_kek: bool = False,
    log_store_path: Path | str | None = None,
    bundle_store_dir: Path | str | None = None,
    vault_dir: Path | str | None = None,
) -> EnclaveBackupReport:
    """Create a crash-consistent, signed, AEAD-verified backup archive of an ARGUS enclave state directory."""
    root = Path(state_dir)
    if not root.is_dir():
        raise EnclaveBackupError(f"Enclave state directory does not exist: {root}")

    eff_log_path = Path(log_store_path) if log_store_path is not None else (root / "scitt_log.jsonl")
    eff_bundles_dir = Path(bundle_store_dir) if bundle_store_dir is not None else (root / "bundles")
    eff_vault_dir = Path(vault_dir) if vault_dir is not None else (root / "vault")
    eff_log_signer = log_signer if log_signer is not None else signer

    captured_files: dict[str, bytes] = {}
    scitt_sth_dict: dict[str, Any] | None = None
    scitt_tree_size = 0
    scitt_root_hash = hashlib.sha256(b"").hexdigest()
    bundles_count = 0
    encrypted_vault_entries = 0
    vault_kek_excluded = False

    # 1. Capture SCITT Transparency Log under cross-process lock with full RFC 9162 STH verification
    if eff_log_path.is_file():
        log_lock = eff_log_path.parent / f"{eff_log_path.name}.lock"
        with cross_process_file_lock(log_lock):
            store = JsonlFileLogStore(eff_log_path, fsync=True)
            ok_disk, disk_err = store.verify_disk_integrity()
            if not ok_disk:
                raise EnclaveBackupError(f"BACKUP_SCITT_LOG_CORRUPTED: {disk_err}")
            tlog = TransparencyLog(log_id, eff_log_signer, store=store)
            sth = tlog.current_sth()
            scitt_tree_size = sth.tree_size
            scitt_root_hash = sth.root_hash
            scitt_sth_dict = sth.to_dict()
            captured_files["scitt_log.jsonl"] = eff_log_path.read_bytes()

    # 2. Capture bundles directory (sealed .zip bundles, journals, Emergency Halt latch, quarantine, daily spend fuse)
    halt_active = False
    halt_id: str | None = None
    active_quarantine_count = 0
    if eff_bundles_dir.is_dir():
        halt_ctrl = EmergencyHaltController(state_dir=eff_bundles_dir)
        halt_st = halt_ctrl.get_state()
        halt_active = halt_st.halted
        halt_id = halt_st.halt_id
        q_reg = IncidentQuarantineRegistry(state_dir=eff_bundles_dir)
        active_quarantine_count = len(q_reg.active_entries())

        for entry in sorted(eff_bundles_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_file() or entry.name.endswith(".lock") or entry.name.startswith(".scope_"):
                continue
            if entry.is_symlink():
                raise EnclaveBackupError(f"BACKUP_SYMLINK_FORBIDDEN: refusing symlink {entry.name!r} in bundles/")
            rel = _validate_archive_member_path(f"bundles/{entry.name}")
            if entry.suffix.lower() == ".zip":
                raw = entry.read_bytes()
                # Verify zip structural & anti-bomb integrity before backing up
                read_hardened_bundle_zip(raw)
                captured_files[rel] = raw
                bundles_count += 1
            elif entry.name in (
                "_idempotency_journal.jsonl",
                "_superseded_bundles.jsonl",
                "_EMERGENCY_HALT_LATCH.json",
                "_INCIDENT_QUARANTINE_REGISTRY.json",
                "_DAILY_LLM_SPEND_LEDGER.json",
            ):
                lock_p = eff_bundles_dir / f"{entry.name}.lock"
                if entry.name == "_EMERGENCY_HALT_LATCH.json":
                    lock_p = eff_bundles_dir / "_EMERGENCY_HALT_LATCH.lock"
                elif entry.name == "_INCIDENT_QUARANTINE_REGISTRY.json":
                    lock_p = eff_bundles_dir / "_INCIDENT_QUARANTINE_REGISTRY.lock"
                elif entry.name == "_DAILY_LLM_SPEND_LEDGER.json":
                    lock_p = eff_bundles_dir / "_DAILY_LLM_SPEND_LEDGER.lock"
                with cross_process_file_lock(lock_p):
                    captured_files[rel] = entry.read_bytes()

    # 3. Capture custodian vault (AEAD-encrypted .salts.json, legal holds, shred certs; NEVER .enclave_vault_kek)
    if eff_vault_dir.is_dir():
        for entry in sorted(eff_vault_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_file() or entry.name.endswith(".lock"):
                continue
            if entry.is_symlink():
                raise EnclaveBackupError(f"BACKUP_SYMLINK_FORBIDDEN: refusing symlink {entry.name!r} in vault/")
            if entry.name in _EXCLUDED_VAULT_SECRET_FILENAMES:
                vault_kek_excluded = True
                continue
            if not (
                entry.name.endswith(".salts.json")
                or entry.name.endswith(".legal_holds.jsonl")
                or entry.name.endswith(".shred_cert.json")
                or entry.name == "_enclave_salt_seed.key"
            ):
                continue
            rel = _validate_archive_member_path(f"vault/{entry.name}")
            raw = entry.read_bytes()
            if entry.name.endswith(".salts.json"):
                _assert_vault_salt_is_aead_encrypted(entry, raw, vault_kek=vault_kek)
                encrypted_vault_entries += 1
            captured_files[rel] = raw

    kek_fingerprint = compute_vault_kek_fingerprint(vault_kek) if vault_kek is not None else None
    kek_portable = not (vault_kek_excluded and vault_kek is None and encrypted_vault_entries > 0)
    if require_portable_kek and not kek_portable:
        raise EnclaveBackupError(
            "BACKUP_NON_PORTABLE_VAULT_KEK: vault contains AEAD-encrypted salts encrypted with a co-located "
            ".enclave_vault_kek excluded from backups, and no external vault_kek was verified. Supply "
            "ARGUS_VAULT_KEK_HEX / vault_kek to guarantee clean-machine DR decryptability."
        )

    created_at_utc = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    file_entries = [
        {
            "path": rel,
            "sha256": sha256_hex(captured_files[rel]),
            "size_bytes": len(captured_files[rel]),
        }
        for rel in sorted(captured_files)
    ]

    manifest_body: dict[str, Any] = {
        "backup_version": BACKUP_MANIFEST_VERSION,
        "created_at_utc": created_at_utc,
        "scitt_log_id": log_id,
        "scitt_tree_size": scitt_tree_size,
        "scitt_root_hash": scitt_root_hash,
        "scitt_sth": scitt_sth_dict,
        "scitt_log_public_key_pem": eff_log_signer.public_key_pem().decode("utf-8"),
        "bundles_count": bundles_count,
        "encrypted_vault_entries": encrypted_vault_entries,
        "vault_kek_excluded": True,
        "vault_kek_fingerprint": kek_fingerprint,
        "vault_kek_portable_for_dr": kek_portable,
        "emergency_halt_active": halt_active,
        "emergency_halt_id": halt_id,
        "active_quarantine_count": active_quarantine_count,
        "files": file_entries,
    }
    manifest_digest = canonical_digest(manifest_body, domain=BACKUP_MANIFEST_DOMAIN)
    signature = serialize_signature_envelope(signer, BACKUP_MANIFEST_SIG_DOMAIN, manifest_digest)
    manifest_doc: dict[str, Any] = {
        **manifest_body,
        "manifest_digest": manifest_digest,
        "signature": signature,
    }
    manifest_bytes = canonical_json(manifest_doc)

    out_path = Path(out_zip_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        prefix=".argus_backup_",
        suffix=".zip.tmp",
        dir=str(out_path.parent),
        delete=False,
    ) as tf:
        tmp_zip = Path(tf.name)
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
            for rel in sorted(captured_files):
                _write_canonical_zip_entry(zout, rel, captured_files[rel])
            _write_canonical_zip_entry(zout, _MANIFEST_MEMBER, manifest_bytes)
        archive_bytes = tmp_zip.read_bytes()
        atomic_write_secret_bytes(out_path, archive_bytes, fsync=True, refuse_overwrite=False)
    finally:
        if tmp_zip.exists():
            tmp_zip.unlink(missing_ok=True)

    return EnclaveBackupReport(
        backup_version=BACKUP_MANIFEST_VERSION,
        archive_path=str(out_path),
        archive_sha256=sha256_hex(archive_bytes),
        created_at_utc=created_at_utc,
        manifest_digest=manifest_digest,
        signer_key_id=signer.key_id,
        files_archived=len(captured_files),
        bundles_count=bundles_count,
        encrypted_vault_entries=encrypted_vault_entries,
        scitt_tree_size=scitt_tree_size,
        scitt_root_hash=scitt_root_hash,
        emergency_halt_active=halt_active,
        emergency_halt_id=halt_id,
        vault_kek_excluded=True if vault_kek_excluded or encrypted_vault_entries >= 0 else True,
        active_quarantine_count=active_quarantine_count,
        vault_kek_fingerprint=kek_fingerprint,
        vault_kek_portable_for_dr=kek_portable,
    )


def _read_bounded_backup_zip(backup_zip_path: Path) -> tuple[bytes, dict[str, bytes]]:
    if not backup_zip_path.is_file():
        raise EnclaveBackupError(f"Backup archive not found: {backup_zip_path}")
    raw_archive = backup_zip_path.read_bytes()
    members: dict[str, bytes] = {}
    total_uncompressed = 0
    try:
        with zipfile.ZipFile(backup_zip_path, "r") as zin:
            infos = zin.infolist()
            if len(infos) > MAX_BACKUP_ARCHIVE_FILES:
                raise EnclaveBackupError(
                    f"BACKUP_ARCHIVE_TOO_MANY_FILES: {len(infos)} > {MAX_BACKUP_ARCHIVE_FILES}"
                )
            for info in infos:
                if info.is_dir():
                    continue
                mode_bits = (info.external_attr >> 16) & 0o170000
                if mode_bits == stat.S_IFLNK:
                    raise EnclaveBackupError(f"BACKUP_SYMLINK_FORBIDDEN: symlink member {info.filename!r}")
                rel = _validate_archive_member_path(info.filename)
                if rel in members:
                    raise EnclaveBackupError(f"BACKUP_DUPLICATE_MEMBER: duplicate archive entry {rel!r}")
                if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_BACKUP_COMPRESSION_RATIO:
                    raise EnclaveBackupError(
                        f"BACKUP_ZIP_BOMB_RATIO: member {rel!r} exceeds {MAX_BACKUP_COMPRESSION_RATIO}:1 ratio"
                    )
                data = zin.read(info.filename)
                total_uncompressed += len(data)
                if total_uncompressed > MAX_BACKUP_ARCHIVE_UNCOMPRESSED_BYTES:
                    raise EnclaveBackupError(
                        f"BACKUP_ARCHIVE_TOO_LARGE: exceeds {MAX_BACKUP_ARCHIVE_UNCOMPRESSED_BYTES} bytes"
                    )
                members[rel] = data
    except EnclaveBackupError:
        raise
    except Exception as exc:
        raise EnclaveBackupError(f"BACKUP_ARCHIVE_CORRUPTED: {exc}") from None
    return raw_archive, members


def restore_and_verify_enclave_backup(
    backup_zip_path: Path | str,
    target_state_dir: Path | str,
    *,
    public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    trust_root: InstitutionalTrustRoot | None = None,
    vault_kek: bytes | None = None,
    allow_nonempty_target: bool = False,
) -> EnclaveRestoreReport:
    """Verify a signed enclave backup archive and restore it atomically onto a clean target directory."""
    if public_key_pem is None and trust_root is None:
        raise EnclaveBackupError(
            "BACKUP_RESTORE_KEY_REQUIRED: provide public_key_pem or trust_root to verify backup manifest signature"
        )

    src_path = Path(backup_zip_path)
    dst_root = Path(target_state_dir)
    if dst_root.exists() and not allow_nonempty_target:
        existing = list(dst_root.iterdir())
        if existing:
            raise EnclaveBackupError(
                f"BACKUP_TARGET_NOT_EMPTY: target directory {dst_root} already contains {len(existing)} item(s); "
                "restore to a clean directory or pass allow_nonempty_target=True"
            )

    raw_archive, members = _read_bounded_backup_zip(src_path)
    if _MANIFEST_MEMBER not in members:
        raise EnclaveBackupError("BACKUP_MANIFEST_MISSING: archive lacks backup_manifest.json")

    try:
        manifest = loads_strict_json(members[_MANIFEST_MEMBER])
    except Exception as exc:
        raise EnclaveBackupError(f"BACKUP_MANIFEST_INVALID_JSON: {exc}") from None
    if not isinstance(manifest, dict) or manifest.get("backup_version") != BACKUP_MANIFEST_VERSION:
        raise EnclaveBackupError("BACKUP_MANIFEST_VERSION_INVALID")

    manifest_body = {k: v for k, v in manifest.items() if k not in ("manifest_digest", "signature")}
    recomputed_digest = canonical_digest(manifest_body, domain=BACKUP_MANIFEST_DOMAIN)
    recorded_digest = str(manifest.get("manifest_digest") or "")
    if recomputed_digest != recorded_digest:
        raise EnclaveBackupError(
            f"BACKUP_MANIFEST_DIGEST_MISMATCH: expected={recorded_digest[:16]} computed={recomputed_digest[:16]}"
        )

    raw_sig = manifest.get("signature")
    if not isinstance(raw_sig, Mapping):
        raise EnclaveBackupError("BACKUP_MANIFEST_SIGNATURE_MISSING")

    if public_key_pem is not None:
        ok_sig, err_sig = verify_any_signature_envelope(
            public_key_pem,
            BACKUP_MANIFEST_SIG_DOMAIN,
            recomputed_digest,
            raw_sig,
        )
        if not ok_sig or raw_sig.get("signed_digest") != recomputed_digest:
            raise EnclaveBackupError(f"BACKUP_MANIFEST_SIGNATURE_INVALID: {err_sig or 'signed_digest mismatch'}")

    if trust_root is not None:
        ok_tr, tr_errs = verify_institutional_trust_root(trust_root, require_root_key_if_signed=False)
        if not ok_tr:
            raise EnclaveBackupError(f"BACKUP_TRUST_ROOT_INVALID: {'; '.join(tr_errs)}")
        role_ok = False
        for role_name in ("COMPILER", "GOVERNANCE_ROOT", "MLRO_REVIEWER"):
            tv = trust_root.verify_role_signature(
                raw_sig,
                required_role=role_name,
                domain=BACKUP_MANIFEST_SIG_DOMAIN,
                signed_digest=recomputed_digest,
                self_asserted_timestamp_utc=str(manifest.get("created_at_utc") or ""),
            )
            if tv.verified:
                role_ok = True
                break
        if not role_ok:
            raise EnclaveBackupError("BACKUP_MANIFEST_SIGNER_UNAUTHORIZED_BY_TRUST_ROOT")

    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        raise EnclaveBackupError("BACKUP_MANIFEST_FILES_INVALID")

    expected_paths: set[str] = set()
    for item in raw_files:
        if not isinstance(item, dict):
            raise EnclaveBackupError("BACKUP_MANIFEST_FILE_ENTRY_INVALID")
        rel = _validate_archive_member_path(str(item.get("path") or ""))
        exp_sha = str(item.get("sha256") or "")
        exp_size = item.get("size_bytes")
        if rel not in members:
            raise EnclaveBackupError(f"BACKUP_MEMBER_MISSING: {rel}")
        data = members[rel]
        if len(data) != exp_size or sha256_hex(data) != exp_sha:
            raise EnclaveBackupError(f"BACKUP_MEMBER_HASH_MISMATCH: {rel}")
        expected_paths.add(rel)

    actual_data_members = set(members.keys()) - {_MANIFEST_MEMBER}
    smuggled = sorted(actual_data_members - expected_paths)
    if smuggled:
        raise EnclaveBackupError(f"BACKUP_SMUGGLED_MEMBERS: unexpected files not in signed manifest: {smuggled}")

    # Stage everything in an isolated sibling directory, verify SCITT STH, bundles, AEAD salts & Emergency Halt
    dst_root.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix=".argus_restore_stage_", dir=str(dst_root.parent)))
    bundles_verified = 0
    vault_entries_verified = 0
    vault_entries_decrypted = 0
    restored_tree_size = 0
    restored_root_hash = hashlib.sha256(b"").hexdigest()
    restored_halt_active = False
    restored_halt_id: str | None = None

    try:
        for rel in sorted(expected_paths):
            out_file = stage_dir / rel
            out_file.parent.mkdir(parents=True, exist_ok=True)
            data = members[rel]
            is_secret = rel.startswith("vault/") or out_file.name in _SECRET_RESTORE_NAMES
            if is_secret:
                atomic_write_secret_bytes(out_file, data, fsync=True, refuse_overwrite=False)
            else:
                atomic_write_bytes(out_file, data, mode=0o644, fsync=True, refuse_overwrite=False)

        # Verify SCITT Merkle log integrity & exact SignedTreeHead root parity (M363 target)
        expected_tree_size = int(manifest.get("scitt_tree_size") or 0)
        expected_root_hash = str(manifest.get("scitt_root_hash") or hashlib.sha256(b"").hexdigest())
        raw_sth = manifest.get("scitt_sth")
        staged_log = stage_dir / "scitt_log.jsonl"
        if staged_log.is_file() or expected_tree_size > 0:
            if not staged_log.is_file():
                raise EnclaveBackupError("BACKUP_SCITT_LOG_MISSING: manifest requires scitt_log.jsonl")
            store = JsonlFileLogStore(staged_log, fsync=True)
            ok_disk, disk_err = store.verify_disk_integrity()
            if not ok_disk:
                raise EnclaveBackupError(f"BACKUP_RESTORED_SCITT_CORRUPT: {disk_err}")
            entries = store.load_entries()
            restored_tree_size = len(entries)
            from .transparency import compute_merkle_root, merkle_leaf_hash

            restored_root_hash = compute_merkle_root(
                [merkle_leaf_hash(e) for e in entries]
            ).hex()
            if restored_tree_size != expected_tree_size or restored_root_hash != expected_root_hash:
                raise EnclaveBackupError(
                    f"BACKUP_SCITT_MERKLE_MISMATCH: restored=({restored_tree_size}, {restored_root_hash[:16]}) "
                    f"!= expected=({expected_tree_size}, {expected_root_hash[:16]})"
                )
            if isinstance(raw_sth, Mapping):
                sth_obj = SignedTreeHead.from_dict(raw_sth)
                eff_log_pub = (
                    log_public_key_pem
                    or (
                        str(manifest.get("scitt_log_public_key_pem")).encode("utf-8")
                        if manifest.get("scitt_log_public_key_pem")
                        else None
                    )
                    or public_key_pem
                )
                if eff_log_pub is not None:
                    ok_sth, err_sth = verify_signed_tree_head(sth_obj, eff_log_pub)
                    if not ok_sth:
                        raise EnclaveBackupError(f"BACKUP_SCITT_STH_INVALID: {err_sth}")
                if sth_obj.tree_size != restored_tree_size or sth_obj.root_hash != restored_root_hash:
                    raise EnclaveBackupError("BACKUP_SCITT_STH_ROOT_MISMATCH")

        # Verify restored sealed .zip bundles
        staged_bundles = stage_dir / "bundles"
        if staged_bundles.is_dir():
            for zp in sorted(staged_bundles.glob("*.zip")):
                read_hardened_bundle_zip(zp.read_bytes())
                bundles_verified += 1

        # Verify restored AEAD vault entries (fail-closed on any cleartext salt file!)
        staged_vault = stage_dir / "vault"
        if staged_vault.is_dir():
            for sp in sorted(staged_vault.glob("*.salts.json")):
                raw_s = sp.read_bytes()
                _assert_vault_salt_is_aead_encrypted(sp, raw_s, vault_kek=vault_kek)
                vault_entries_verified += 1
                if vault_kek is not None:
                    vault_entries_decrypted += 1

        # Verify Vital Emergency Halt & Incident Quarantine preservation fail-closed (M364 target)
        expected_halt = bool(manifest.get("emergency_halt_active", False))
        expected_halt_id = manifest.get("emergency_halt_id")
        expected_q_count = int(manifest.get("active_quarantine_count") or 0)
        restored_q_count = 0
        if staged_bundles.is_dir() or expected_halt or expected_q_count > 0:
            staged_bundles.mkdir(parents=True, exist_ok=True)
            restored_halt_ctrl = EmergencyHaltController(state_dir=staged_bundles)
            restored_halt_st = restored_halt_ctrl.get_state()
            restored_halt_active = restored_halt_st.halted
            restored_halt_id = restored_halt_st.halt_id
            if expected_halt and (not restored_halt_active or restored_halt_id != expected_halt_id):
                raise EnclaveBackupError(
                    "BACKUP_EMERGENCY_HALT_LATCH_LOST: backup recorded an active Vital Emergency Halt "
                    f"({expected_halt_id!r}) that was missing or cleared in restored state"
                )
            restored_q_reg = IncidentQuarantineRegistry(state_dir=staged_bundles)
            restored_q_count = len(restored_q_reg.active_entries())
            if expected_q_count > 0 and restored_q_count < expected_q_count:
                raise EnclaveBackupError(
                    "BACKUP_INCIDENT_QUARANTINE_LOST: backup recorded "
                    f"{expected_q_count} active quarantine(s), restored only {restored_q_count}"
                )

        # Atomic commit from staging into target_state_dir
        if not dst_root.exists():
            os.replace(stage_dir, dst_root)
        else:
            for item in sorted(stage_dir.iterdir(), key=lambda p: p.name):
                dest_item = dst_root / item.name
                if dest_item.is_dir() and item.is_dir():
                    shutil.copytree(item, dest_item, dirs_exist_ok=True)
                elif item.is_dir():
                    shutil.copytree(item, dest_item)
                else:
                    shutil.copy2(item, dest_item)
            shutil.rmtree(stage_dir, ignore_errors=True)
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise

    return EnclaveRestoreReport(
        restored=True,
        target_state_dir=str(dst_root),
        archive_sha256=sha256_hex(raw_archive),
        manifest_digest=recomputed_digest,
        files_restored=len(expected_paths),
        bundles_verified=bundles_verified,
        vault_entries_verified=vault_entries_verified,
        vault_entries_decrypted=vault_entries_decrypted,
        scitt_tree_size=restored_tree_size,
        scitt_root_hash=restored_root_hash,
        emergency_halt_active=restored_halt_active,
        emergency_halt_id=restored_halt_id,
        active_quarantine_count=restored_q_count,
    )
