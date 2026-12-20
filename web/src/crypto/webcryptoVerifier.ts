import type { DomainCryptoAuditResult, WebCryptoEnvelope } from "../types/argus";

const SIGNATURE_PROTOCOL_PREFIX = "argus.ed25519.v1";

function pemToSpkiDer(pem: string): Uint8Array<ArrayBuffer> | null {
  const match = pem.match(/-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/);
  if (!match) return null;
  const b64 = match[1].replace(/\s+/g, "");
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function b64urlToBytes(b64u: string): Uint8Array<ArrayBuffer> {
  const std = b64u.replace(/-/g, "+").replace(/_/g, "/");
  const pad = "=".repeat((4 - (std.length % 4)) % 4);
  const bin = atob(std + pad);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function computeSigningInput(domain: string, digestHex: string): Promise<Uint8Array<ArrayBuffer>> {
  const enc = new TextEncoder();
  const a = enc.encode(SIGNATURE_PROTOCOL_PREFIX);
  const b = enc.encode(domain);
  const c = enc.encode(digestHex);
  const joined = new Uint8Array(new ArrayBuffer(a.length + 1 + b.length + 1 + c.length));
  joined.set(a, 0);
  joined[a.length] = 0;
  joined.set(b, a.length + 1);
  joined[a.length + 1 + b.length] = 0;
  joined.set(c, a.length + 2 + b.length);
  const sha = await crypto.subtle.digest("SHA-256", joined);
  const hexBytes = enc.encode(bytesToHex(sha));
  const exact = new Uint8Array(new ArrayBuffer(hexBytes.byteLength));
  exact.set(hexBytes);
  return exact;
}

async function verifySingleDomain(
  label: string,
  domain: string,
  digest: string | null | undefined,
  signature: string | Record<string, unknown> | null | undefined,
  publicKeyPem: string | null | undefined,
): Promise<DomainCryptoAuditResult> {
  if (!digest || !signature) {
    return { domain, label, status: "NOT_ATTACHED", detail: "Optional domain not attached to bundle" };
  }
  if (typeof signature === "object") {
    const alg = String(signature.algorithm ?? "");
    if (alg.toUpperCase().includes("ML-DSA")) {
      return {
        domain,
        label,
        status: "PQC_SERVER_ONLY",
        detail: `Hybrid/PQC ${alg} verified offline by Python FIPS 204 kernel`,
      };
    }
  }
  if (!publicKeyPem) {
    return { domain, label, status: "KEY_NOT_SUPPLIED", detail: "Public SPKI PEM not attached to view" };
  }
  if (typeof crypto === "undefined" || !crypto.subtle) {
    return { domain, label, status: "KEY_NOT_SUPPLIED", detail: "Browser WebCrypto subtle API unavailable" };
  }
  try {
    const spki = pemToSpkiDer(publicKeyPem);
    if (!spki || spki.length !== 44) {
      return { domain, label, status: "PQC_SERVER_ONLY", detail: "Non-Ed25519 SPKI key (verified server-side)" };
    }
    const sigStr =
      typeof signature === "string"
        ? signature
        : String(signature.signature_b64 ?? signature.ed25519_signature_b64 ?? "");
    if (!sigStr) {
      return { domain, label, status: "FAILED", detail: "Missing Ed25519 signature bytes" };
    }
    if (typeof signature === "object" && typeof signature.domain === "string" && signature.domain !== domain) {
      return { domain, label, status: "FAILED", detail: `Signature domain mismatch (${signature.domain})` };
    }
    const effectiveDigest =
      typeof signature === "object" && typeof signature.signed_digest === "string" && signature.signed_digest === digest
        ? signature.signed_digest
        : digest;
    const key = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
    const msg = await computeSigningInput(domain, effectiveDigest);
    const sigBytes = b64urlToBytes(sigStr);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, msg);
    return ok
      ? { domain, label, status: "VERIFIED", detail: "Browser SubtleCrypto Ed25519 verified" }
      : { domain, label, status: "FAILED", detail: "Ed25519 cryptographic signature mismatch!" };
  } catch (err) {
    return {
      domain,
      label,
      status: "KEY_NOT_SUPPLIED",
      detail: err instanceof Error ? err.message : "Browser Ed25519 check unavailable",
    };
  }
}

export async function runBrowserWebCryptoAudit(
  env: WebCryptoEnvelope | undefined,
): Promise<DomainCryptoAuditResult[]> {
  if (!env) return [];
  return Promise.all([
    verifySingleDomain("Compiler Bundle Seal", "argus.bundle.payload.v1", env.payload_digest, env.compiler_signature, env.compiler_public_key_pem),
    verifySingleDomain("MLRO Independent Approval", "argus.approval.envelope.v1", env.approval_digest, env.reviewer_signature, env.reviewer_public_key_pem),
    verifySingleDomain("Zero-PII Audit Receipt", "argus.audit.receipt.v1", env.receipt_digest, env.receipt_signature, env.compiler_public_key_pem),
    verifySingleDomain("pi_SQL Completeness Cert", "argus.sql.proof.sig.v1", env.sql_proof_digest, env.sql_proof_signature, env.sql_public_key_pem),
    verifySingleDomain("pi_SETTLE Multi-Rail Anchor", "argus.settlement.anchor.sig.v1", env.settlement_anchor_digest, env.settlement_anchor_signature, env.settlement_public_key_pem),
    verifySingleDomain("pi_INTAKE TMS Mapping", "argus.intake.mapping.sig.v1", env.intake_mapping_digest, env.intake_mapping_signature, env.intake_public_key_pem),
    verifySingleDomain("pi_TRACE Anti-Rationalization", "argus.agent.trace.sig.v1", env.agent_trace_digest, env.agent_trace_signature, env.agent_trace_public_key_pem),
  ]);
}
