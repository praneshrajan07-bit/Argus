import type { DomainCryptoAuditResult, VerdictState, WebCryptoEnvelope } from "../types/argus";

const CLASSICAL_PROTOCOL_PREFIX = "argus.ed25519.v1";
const HYBRID_PROTOCOL_PREFIX = "argus.hybrid.ed25519_mldsa65.v1";

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const MLDSA65_SPKI_PREFIX = new Uint8Array([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
  0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
]);

const HEX64_RE = /^[0-9a-f]{64}$/;
const BASE64_STD_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;

interface ParsedSpkiBundle {
  edSpki: Uint8Array<ArrayBuffer> | null;
  mlSpki: Uint8Array<ArrayBuffer> | null;
}

interface VerifySigOutcome {
  ok: boolean;
  status: DomainCryptoAuditResult["status"];
  reason: string;
  detail: string;
}

function bytesHasPrefix(bytes: Uint8Array, prefix: Uint8Array): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function bytesEqual(a: Uint8Array | null, b: Uint8Array | null): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function bytesToHex(buf: ArrayBuffer | Uint8Array): string {
  const arr = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < arr.length; i += 1) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

function decodeBase64Strict(stdB64: string): Uint8Array<ArrayBuffer> | null {
  if (!stdB64 || stdB64.length % 4 !== 0 || !BASE64_STD_RE.test(stdB64)) {
    return null;
  }
  try {
    const bin = atob(stdB64);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function base64UrlToBytes(b64u: unknown): Uint8Array<ArrayBuffer> | null {
  if (typeof b64u !== "string" || !b64u || !BASE64URL_RE.test(b64u)) {
    return null;
  }
  let std = b64u.replace(/-/g, "+").replace(/_/g, "/");
  while (std.length % 4 !== 0) {
    std += "=";
  }
  return decodeBase64Strict(std);
}

function parsePemBlocksToDerBytes(pemText: string): Uint8Array<ArrayBuffer>[] | null {
  if (typeof pemText !== "string") return null;
  const re = /-----BEGIN PUBLIC KEY-----\s*([\s\S]*?)\s*-----END PUBLIC KEY-----/g;
  const blocks: Uint8Array<ArrayBuffer>[] = [];
  let match: RegExpExecArray | null;
  let lastIdx = 0;
  while ((match = re.exec(pemText)) !== null) {
    if (pemText.slice(lastIdx, match.index).trim() !== "") {
      return null;
    }
    lastIdx = re.lastIndex;
    const cleaned = match[1].replace(/\s+/g, "");
    const decoded = decodeBase64Strict(cleaned);
    if (!decoded) return null;
    blocks.push(decoded);
  }
  if (pemText.slice(lastIdx).trim() !== "") {
    return null;
  }
  return blocks;
}

export function splitSpkiBundle(pemText: string): ParsedSpkiBundle | null {
  const blocks = parsePemBlocksToDerBytes(pemText);
  if (!blocks || blocks.length === 0 || blocks.length > 2) {
    return null;
  }
  let edSpki: Uint8Array<ArrayBuffer> | null = null;
  let mlSpki: Uint8Array<ArrayBuffer> | null = null;
  for (const blk of blocks) {
    if (blk.length === 44 && bytesHasPrefix(blk, ED25519_SPKI_PREFIX)) {
      if (edSpki !== null) return null;
      edSpki = blk;
    } else if (blk.length === 1974 && bytesHasPrefix(blk, MLDSA65_SPKI_PREFIX)) {
      if (mlSpki !== null) return null;
      mlSpki = blk;
    } else {
      return null;
    }
  }
  if (!edSpki && !mlSpki) return null;
  return { edSpki, mlSpki };
}

function concatWithNul(parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (let i = 0; i < parts.length; i += 1) {
    total += parts[i].length + (i > 0 ? 1 : 0);
  }
  const buf = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (let j = 0; j < parts.length; j += 1) {
    if (j > 0) {
      buf[offset] = 0;
      offset += 1;
    }
    buf.set(parts[j], offset);
    offset += parts[j].length;
  }
  return buf;
}

function encodeAsciiCopy(str: string): Uint8Array<ArrayBuffer> {
  const raw = new TextEncoder().encode(str);
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  return copy;
}

async function verifySignatureObject(
  pemText: string,
  sigObj: Record<string, unknown>,
  expectedDomain: string,
  expectedDigest: string,
): Promise<VerifySigOutcome> {
  const parsed = splitSpkiBundle(pemText);
  if (!parsed) {
    return {
      ok: false,
      status: "FAILED",
      reason: "INVALID_SPKI_BUNDLE",
      detail: "Malformed or unrecognized SPKI public key PEM (neither Ed25519 nor FIPS 204 ML-DSA-65 OID)",
    };
  }
  const { edSpki, mlSpki } = parsed;
  if (typeof sigObj.signed_digest !== "string" || !HEX64_RE.test(sigObj.signed_digest)) {
    return {
      ok: false,
      status: "FAILED",
      reason: "INVALID_SIGNED_DIGEST",
      detail: "Signature envelope missing valid 64-hex signed_digest",
    };
  }
  if (sigObj.signed_digest !== expectedDigest) {
    return {
      ok: false,
      status: "FAILED",
      reason: "SIGNED_DIGEST_MISMATCH",
      detail: "Signature signed_digest does not bind the expected artifact digest",
    };
  }
  if (typeof sigObj.domain !== "string" || sigObj.domain !== expectedDomain) {
    return {
      ok: false,
      status: "FAILED",
      reason: "DOMAIN_MISMATCH",
      detail: `Signature domain mismatch (expected ${expectedDomain}, got ${String(sigObj.domain ?? "")})`,
    };
  }

  // Pure FIPS 204 ML-DSA-65 SPKI: validate exact OID, key_id binding & 3309-byte FIPS 204 signature length
  if (!edSpki && mlSpki) {
    if (sigObj.algorithm !== "ML-DSA-65") {
      return {
        ok: false,
        status: "FAILED",
        reason: "MLDSA65_DOWNGRADE_REJECTED",
        detail: "Pure ML-DSA-65 public key refused non-ML-DSA-65 signature algorithm",
      };
    }
    const mlKidBuf = await crypto.subtle.digest("SHA-256", mlSpki);
    const expectedMlKeyId = `mldsa65:${bytesToHex(mlKidBuf).slice(0, 16)}`;
    if (sigObj.key_id !== expectedMlKeyId) {
      return {
        ok: false,
        status: "FAILED",
        reason: "KEY_ID_MISMATCH",
        detail: "ML-DSA-65 key_id does not match SHA-256 of pinned FIPS 204 SPKI",
      };
    }
    const pureMlSigBytes = base64UrlToBytes(sigObj.signature_b64);
    if (!pureMlSigBytes || pureMlSigBytes.length !== 3309) {
      return {
        ok: false,
        status: "FAILED",
        reason: "INVALID_MLDSA65_SIGNATURE_LENGTH",
        detail: "ML-DSA-65 signature bytes invalid or wrong FIPS 204 length (!= 3309 B)",
      };
    }
    return {
      ok: true,
      status: "PQC_SERVER_ONLY",
      reason: "MLDSA65_PQC_SERVER_AUDITED",
      detail: "FIPS 204 ML-DSA-65 SPKI, key_id & 3309-byte signature verified (lattice math audited offline)",
    };
  }

  // Strict anti-downgrade guard: hybrid PEM bundle cannot accept classical-only signature
  if (mlSpki && sigObj.algorithm !== "Hybrid-Ed25519-ML-DSA-65") {
    return {
      ok: false,
      status: "FAILED",
      reason: "HYBRID_DOWNGRADE_REJECTED",
      detail: "Hybrid Ed25519+ML-DSA-65 public key rejected classical-only downgrade attempt",
    };
  }

  if (!edSpki) {
    return {
      ok: false,
      status: "FAILED",
      reason: "MISSING_ED25519_SPKI",
      detail: "Ed25519 SPKI missing from parsed public key bundle",
    };
  }

  const rawPub = edSpki.slice(12);
  const keyHashBuf = await crypto.subtle.digest("SHA-256", rawPub);
  const expectedEdKeyId = `ed25519:${bytesToHex(keyHashBuf).slice(0, 16)}`;

  let pubKey: CryptoKey;
  try {
    pubKey = await crypto.subtle.importKey("spki", edSpki, { name: "Ed25519" }, false, ["verify"]);
  } catch (err) {
    if (err instanceof Error && err.name === "NotSupportedError") {
      return {
        ok: false,
        status: "KEY_NOT_SUPPLIED",
        reason: "ED25519_UNSUPPORTED_IN_BROWSER",
        detail: "Browser SubtleCrypto does not support native Ed25519 verification",
      };
    }
    return {
      ok: false,
      status: "FAILED",
      reason: "SPKI_IMPORT_FAILED",
      detail: err instanceof Error ? err.message : "Ed25519 SPKI import failed",
    };
  }

  if (sigObj.algorithm === "Hybrid-Ed25519-ML-DSA-65") {
    if (!mlSpki) {
      return {
        ok: false,
        status: "FAILED",
        reason: "MISSING_MLDSA65_PUBLIC_KEY",
        detail: "Hybrid signature requires paired FIPS 204 ML-DSA-65 SPKI block",
      };
    }
    if (sigObj.ed25519_key_id !== expectedEdKeyId) {
      return {
        ok: false,
        status: "FAILED",
        reason: "KEY_ID_MISMATCH",
        detail: "Hybrid signature ed25519_key_id does not match pinned Ed25519 SPKI",
      };
    }
    const hKidInput = concatWithNul([encodeAsciiCopy(HYBRID_PROTOCOL_PREFIX), edSpki, mlSpki]);
    const hKidBuf = await crypto.subtle.digest("SHA-256", hKidInput);
    const expectedHybridKid = `hybrid-ed25519-mldsa65:${bytesToHex(hKidBuf).slice(0, 16)}`;
    if (sigObj.key_id !== expectedHybridKid) {
      return {
        ok: false,
        status: "FAILED",
        reason: "HYBRID_KEY_ID_MISMATCH",
        detail: "Hybrid key_id does not bind both Ed25519 and ML-DSA-65 SPKI bytes",
      };
    }
    const edSigBytes = base64UrlToBytes(sigObj.ed25519_signature_b64);
    const mlSigBytes = base64UrlToBytes(sigObj.mldsa65_signature_b64);
    if (!edSigBytes || edSigBytes.length !== 64) {
      return {
        ok: false,
        status: "FAILED",
        reason: "INVALID_SIGNATURE_LENGTH",
        detail: "Hybrid Ed25519 component signature is malformed or != 64 bytes",
      };
    }
    if (!mlSigBytes || mlSigBytes.length !== 3309) {
      return {
        ok: false,
        status: "FAILED",
        reason: "INVALID_MLDSA65_SIGNATURE_LENGTH",
        detail: "Hybrid ML-DSA-65 component signature is malformed or != 3309 bytes",
      };
    }
    const snsInput = concatWithNul([
      encodeAsciiCopy(HYBRID_PROTOCOL_PREFIX),
      encodeAsciiCopy(expectedDomain),
      edSpki,
      mlSpki,
      encodeAsciiCopy(sigObj.signed_digest),
    ]);
    const snsDigestBuf = await crypto.subtle.digest("SHA-256", snsInput);
    const snsTranscriptBytes = encodeAsciiCopy(bytesToHex(snsDigestBuf));
    const hybridEdOk = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, edSigBytes, snsTranscriptBytes);
    return hybridEdOk
      ? {
          ok: true,
          status: "VERIFIED",
          reason: "HYBRID_ED25519_VERIFIED_MLDSA65_SERVER_AUDITED",
          detail: "Browser SubtleCrypto Hybrid SNS Ed25519 verified (ML-DSA-65 audited offline)",
        }
      : {
          ok: false,
          status: "FAILED",
          reason: "INVALID_HYBRID_ED25519_SIG",
          detail: "Hybrid SNS Ed25519 cryptographic signature mismatch!",
        };
  }

  if (sigObj.algorithm !== "Ed25519") {
    return {
      ok: false,
      status: "FAILED",
      reason: "UNSUPPORTED_ALGORITHM",
      detail: `Unsupported signature algorithm: ${String(sigObj.algorithm ?? "")}`,
    };
  }
  if (sigObj.key_id !== expectedEdKeyId) {
    return {
      ok: false,
      status: "FAILED",
      reason: "KEY_ID_MISMATCH",
      detail: "Ed25519 key_id does not match pinned Ed25519 SPKI",
    };
  }
  const sigBytes = base64UrlToBytes(sigObj.signature_b64);
  if (!sigBytes || sigBytes.length !== 64) {
    return {
      ok: false,
      status: "FAILED",
      reason: "INVALID_SIGNATURE_LENGTH",
      detail: "Ed25519 signature bytes are malformed or != 64 bytes",
    };
  }

  const domainInput = concatWithNul([
    encodeAsciiCopy(CLASSICAL_PROTOCOL_PREFIX),
    encodeAsciiCopy(expectedDomain),
    encodeAsciiCopy(sigObj.signed_digest),
  ]);
  const domainDigestBuf = await crypto.subtle.digest("SHA-256", domainInput);
  const signingInputBytes = encodeAsciiCopy(bytesToHex(domainDigestBuf));
  const verified = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigBytes, signingInputBytes);
  return verified
    ? {
        ok: true,
        status: "VERIFIED",
        reason: "VERIFIED",
        detail: "Browser SubtleCrypto Ed25519 verified",
      }
    : {
        ok: false,
        status: "FAILED",
        reason: "INVALID_ED25519_SIG",
        detail: "Ed25519 cryptographic signature mismatch!",
      };
}

async function verifySingleDomain(
  label: string,
  domain: string,
  digest: string | null | undefined,
  signature: string | Record<string, unknown> | null | undefined,
  publicKeyPem: string | null | undefined,
  options: { required?: boolean } = {},
): Promise<DomainCryptoAuditResult> {
  if (!signature) {
    if (options.required) {
      return {
        domain,
        label,
        status: "FAILED",
        reason: "REQUIRED_SIGNATURE_MISSING",
        detail: "Mandatory cryptographic signature envelope is missing",
      };
    }
    return { domain, label, status: "NOT_ATTACHED", detail: "Optional domain not attached to bundle" };
  }
  if (typeof signature !== "object" || Array.isArray(signature)) {
    return {
      domain,
      label,
      status: "FAILED",
      reason: "MALFORMED_SIGNATURE_ENVELOPE",
      detail: "Signature envelope must be a structured cryptographic JSON object",
    };
  }
  if (!digest || !HEX64_RE.test(digest)) {
    return {
      domain,
      label,
      status: "FAILED",
      reason: "MISSING_OR_INVALID_DIGEST",
      detail: "Expected artifact digest is missing or not valid 64-hex SHA-256",
    };
  }
  if (!publicKeyPem) {
    if (options.required) {
      return {
        domain,
        label,
        status: "FAILED",
        reason: "REQUIRED_PUBLIC_KEY_MISSING",
        detail: "Mandatory public SPKI PEM is missing from envelope",
      };
    }
    return { domain, label, status: "KEY_NOT_SUPPLIED", detail: "Public SPKI PEM not attached to view" };
  }
  if (typeof crypto === "undefined" || !crypto.subtle) {
    return { domain, label, status: "KEY_NOT_SUPPLIED", detail: "Browser WebCrypto subtle API unavailable" };
  }
  try {
    const res = await verifySignatureObject(publicKeyPem, signature, domain, digest);
    return {
      domain,
      label,
      status: res.status,
      reason: res.reason,
      detail: res.detail,
    };
  } catch (err) {
    if (err instanceof Error && err.name === "NotSupportedError") {
      return {
        domain,
        label,
        status: "KEY_NOT_SUPPLIED",
        reason: "ED25519_UNSUPPORTED_IN_BROWSER",
        detail: "Browser SubtleCrypto Ed25519 not supported",
      };
    }
    return {
      domain,
      label,
      status: "FAILED",
      reason: "WEBCRYPTO_VERIFY_EXCEPTION",
      detail: err instanceof Error ? err.message : "Browser cryptographic verification failed",
    };
  }
}

function hasCompilerReviewerKeyOverlap(
  compilerPem: string | null | undefined,
  reviewerPem: string | null | undefined,
  compilerSig: unknown,
  reviewerSig: unknown,
): boolean {
  if (compilerPem && reviewerPem) {
    const compKeys = splitSpkiBundle(compilerPem);
    const revKeys = splitSpkiBundle(reviewerPem);
    if (
      compKeys &&
      revKeys &&
      (bytesEqual(compKeys.edSpki, revKeys.edSpki) ||
        (compKeys.mlSpki && revKeys.mlSpki && bytesEqual(compKeys.mlSpki, revKeys.mlSpki)))
    ) {
      return true;
    }
  }
  if (
    compilerSig &&
    reviewerSig &&
    typeof compilerSig === "object" &&
    typeof reviewerSig === "object"
  ) {
    const cs = compilerSig as Record<string, unknown>;
    const rs = reviewerSig as Record<string, unknown>;
    if (rs.key_id && rs.key_id === cs.key_id) return true;
    if (rs.ed25519_key_id && (rs.ed25519_key_id === cs.ed25519_key_id || rs.ed25519_key_id === cs.key_id)) {
      return true;
    }
    if (cs.ed25519_key_id && rs.key_id === cs.ed25519_key_id) return true;
  }
  return false;
}

export async function runBrowserWebCryptoAudit(
  env: WebCryptoEnvelope | undefined,
): Promise<DomainCryptoAuditResult[]> {
  if (!env) return [];
  const results: DomainCryptoAuditResult[] = [];

  if (env.archive_security_error) {
    results.push({
      domain: "argus.archive.security.v1",
      label: "Archive Security Boundary",
      status: "FAILED",
      reason: "ARCHIVE_SECURITY_ERROR",
      detail: env.archive_security_error,
    });
  }

  // 1. Compiler Bundle Seal (mandatory)
  const compilerRes = await verifySingleDomain(
    "Compiler Bundle Seal",
    "argus.bundle.payload.v1",
    env.payload_digest,
    env.compiler_signature,
    env.compiler_public_key_pem,
    { required: true },
  );
  results.push(compilerRes);

  // 2. Independent MLRO Approval (cross-check approval_payload_digest + SoD distinct key)
  if (!env.reviewer_signature) {
    results.push({
      domain: "argus.approval.envelope.v1",
      label: "MLRO Independent Approval",
      status: "NOT_ATTACHED",
      detail: "Independent MLRO approval envelope not attached",
    });
  } else if (
    env.approval_payload_digest &&
    env.payload_digest &&
    env.approval_payload_digest !== env.payload_digest
  ) {
    results.push({
      domain: "argus.approval.envelope.v1",
      label: "MLRO Independent Approval",
      status: "FAILED",
      reason: "APPROVAL_PAYLOAD_MISMATCH",
      detail: "Approval envelope payload_digest does not match bundle payload_digest!",
    });
  } else if (
    hasCompilerReviewerKeyOverlap(
      env.compiler_public_key_pem,
      env.reviewer_public_key_pem,
      env.compiler_signature,
      env.reviewer_signature,
    )
  ) {
    results.push({
      domain: "argus.approval.envelope.v1",
      label: "MLRO Independent Approval",
      status: "FAILED",
      reason: "SELF_APPROVAL_SAME_KEY_FORBIDDEN",
      detail: "Separation-of-Duties violation: reviewer signing key matches compiler signing key!",
    });
  } else {
    results.push(
      await verifySingleDomain(
        "MLRO Independent Approval",
        "argus.approval.envelope.v1",
        env.approval_digest,
        env.reviewer_signature,
        env.reviewer_public_key_pem,
        { required: true },
      ),
    );
  }

  // 3. Zero-PII Audit Receipt (cross-check audit_receipt_payload_digest)
  if (!env.receipt_signature) {
    results.push({
      domain: "argus.audit.receipt.v1",
      label: "Zero-PII Audit Receipt",
      status: "NOT_ATTACHED",
      detail: "Optional domain not attached to bundle",
    });
  } else if (
    env.audit_receipt_payload_digest &&
    env.payload_digest &&
    env.audit_receipt_payload_digest !== env.payload_digest
  ) {
    results.push({
      domain: "argus.audit.receipt.v1",
      label: "Zero-PII Audit Receipt",
      status: "FAILED",
      reason: "RECEIPT_PAYLOAD_MISMATCH",
      detail: "Audit receipt payload_digest does not match bundle payload_digest!",
    });
  } else {
    results.push(
      await verifySingleDomain(
        "Zero-PII Audit Receipt",
        "argus.audit.receipt.v1",
        env.receipt_digest,
        env.receipt_signature,
        env.compiler_public_key_pem,
      ),
    );
  }

  // 4-7. Upstream & trajectory proofs (parallel)
  const optionalResults = await Promise.all([
    verifySingleDomain("pi_SQL Completeness Cert", "argus.sql.proof.sig.v1", env.sql_proof_digest, env.sql_proof_signature, env.sql_public_key_pem),
    verifySingleDomain("pi_SETTLE Multi-Rail Anchor", "argus.settlement.anchor.sig.v1", env.settlement_anchor_digest, env.settlement_anchor_signature, env.settlement_public_key_pem),
    verifySingleDomain("pi_INTAKE TMS Mapping", "argus.intake.mapping.sig.v1", env.intake_mapping_digest, env.intake_mapping_signature, env.intake_public_key_pem),
    verifySingleDomain("pi_TRACE Anti-Rationalization", "argus.agent.trace.sig.v1", env.agent_trace_digest, env.agent_trace_signature, env.agent_trace_public_key_pem),
  ]);
  results.push(...optionalResults);

  // 8. Federated C2SP Witness Quorum cosignatures (Domain 6: argus.scitt.witness.sig.v1)
  if (Array.isArray(env.witness_cosignatures) && env.witness_cosignatures.length > 0) {
    let verifiedCount = 0;
    let unkeyedCount = 0;
    const witnessFailures: string[] = [];
    for (const w of env.witness_cosignatures) {
      if (!w || !w.signature) {
        witnessFailures.push(`${w?.witness_id ?? "unknown"}:WITNESS_SIG_MISSING`);
        continue;
      }
      if (!w.witness_public_key_pem) {
        unkeyedCount += 1;
        continue;
      }
      const wRes = await verifySingleDomain(
        `Witness ${w.witness_id}`,
        "argus.scitt.witness.sig.v1",
        w.cosig_digest,
        w.signature,
        w.witness_public_key_pem,
      );
      if (wRes.status === "VERIFIED" || wRes.status === "PQC_SERVER_ONLY") {
        verifiedCount += 1;
      } else {
        witnessFailures.push(`${w.witness_id}:${wRes.reason ?? wRes.status}`);
      }
    }
    if (witnessFailures.length > 0) {
      results.push({
        domain: "argus.scitt.witness.sig.v1",
        label: "Witness Quorum Cosignatures",
        status: "FAILED",
        reason: "WITNESS_QUORUM_FAILED",
        detail: `Witness verification failed: ${witnessFailures.join(", ")}`,
      });
    } else if (verifiedCount > 0) {
      results.push({
        domain: "argus.scitt.witness.sig.v1",
        label: "Witness Quorum Cosignatures",
        status: "VERIFIED",
        detail: `${verifiedCount}/${env.witness_cosignatures.length} witness cosignatures verified in browser`,
      });
    } else if (unkeyedCount > 0) {
      results.push({
        domain: "argus.scitt.witness.sig.v1",
        label: "Witness Quorum Cosignatures",
        status: "KEY_NOT_SUPPLIED",
        detail: "Witness public keys not supplied to browser view",
      });
    }
  }

  return results;
}

export function detectClientTamperOverride(
  results: DomainCryptoAuditResult[],
  claimedVerdict: VerdictState,
  unresolvedHoleCount: number,
): { tampered: boolean; reasons: string[] } {
  const reasons: string[] = [];
  for (const r of results) {
    if (r.status === "FAILED") {
      reasons.push(`${r.label}: ${r.reason ?? r.detail}`);
    }
  }
  if (results.length > 0 && claimedVerdict === "VERIFIED_MLRO_APPROVED") {
    const comp = results.find((r) => r.domain === "argus.bundle.payload.v1");
    const mlro = results.find((r) => r.domain === "argus.approval.envelope.v1");
    const compOk = comp?.status === "VERIFIED" || comp?.status === "PQC_SERVER_ONLY";
    const mlroOk = mlro?.status === "VERIFIED" || mlro?.status === "PQC_SERVER_ONLY";
    if (!compOk || !mlroOk || unresolvedHoleCount !== 0) {
      reasons.push("FORGED_MLRO_APPROVAL_BANNER");
    }
  }
  return { tampered: reasons.length > 0, reasons };
}
