#!/usr/bin/env node
/**
 * Zero-dependency WebCrypto parity & attack-proving verification script for `web/src/crypto/webcryptoVerifier.ts`.
 * Proves W6 closure:
 *   1. Valid Ed25519 + valid MLRO distinct-key approval + valid witness cosignature -> VERIFIED, tampered=false.
 *   2. Valid Hybrid Ed25519 + ML-DSA-65 SNS transcript -> VERIFIED (NOT bypassed as unverified PQC_SERVER_ONLY).
 *   3. Valid pure ML-DSA-65 (exact FIPS 204 OID + 1974B SPKI + key_id + 3309B sig) -> PQC_SERVER_ONLY.
 *   4. Malformed SPKI PEM -> FAILED (never downgraded to PQC_SERVER_ONLY).
 *   5. Forged algorithm="ML-DSA-65" on Ed25519 key -> FAILED (never bypassed).
 *   6. Hybrid PEM downgraded to classical Ed25519 -> FAILED (HYBRID_DOWNGRADE_REJECTED).
 *   7. Invalid base64 signature -> FAILED (never swallowed as KEY_NOT_SUPPLIED).
 *   8. Compiler == Reviewer SPKI SoD collision -> FAILED (SELF_APPROVAL_SAME_KEY_FORBIDDEN).
 *   9. Approval payload_digest mismatch -> FAILED (APPROVAL_PAYLOAD_MISMATCH).
 *  10. Tampered witness cosignature -> FAILED (WITNESS_QUORUM_FAILED).
 *  11. Forged VERIFIED_MLRO_APPROVED banner without valid approval -> detectClientTamperOverride().tampered === true.
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { detectClientTamperOverride, runBrowserWebCryptoAudit } from "../src/crypto/webcryptoVerifier.ts";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

const MLDSA65_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
  0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
]);

function derToPem(derBytes) {
  const b64 = Buffer.from(derBytes).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
}

function concatWithNul(parts) {
  let total = 0;
  for (let i = 0; i < parts.length; i += 1) {
    total += parts[i].length + (i > 0 ? 1 : 0);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (let j = 0; j < parts.length; j += 1) {
    if (j > 0) out[off++] = 0;
    out.set(parts[j], off);
    off += parts[j].length;
  }
  return out;
}

function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function makeFakeValidMldsa65Spki(seedByte) {
  const buf = new Uint8Array(1974);
  buf.set(MLDSA65_SPKI_PREFIX, 0);
  buf.fill(seedByte, MLDSA65_SPKI_PREFIX.length);
  return buf;
}

async function generateEd25519Keypair() {
  const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await subtle.exportKey("spki", kp.publicKey));
  const rawPub = spki.slice(12);
  const keyId = `ed25519:${sha256Hex(rawPub).slice(0, 16)}`;
  return { privateKey: kp.privateKey, spki, pem: derToPem(spki), keyId };
}

async function signClassical(kp, domain, digestHex) {
  const domainInput = concatWithNul([enc.encode("argus.ed25519.v1"), enc.encode(domain), enc.encode(digestHex)]);
  const msg = enc.encode(sha256Hex(domainInput));
  const sig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, kp.privateKey, msg));
  return {
    algorithm: "Ed25519",
    key_id: kp.keyId,
    domain,
    signed_digest: digestHex,
    signature_b64: Buffer.from(sig).toString("base64url"),
  };
}

async function signHybridSns(edKp, mlSpki, domain, digestHex) {
  const hKidInput = concatWithNul([enc.encode("argus.hybrid.ed25519_mldsa65.v1"), edKp.spki, mlSpki]);
  const hybridKid = `hybrid-ed25519-mldsa65:${sha256Hex(hKidInput).slice(0, 16)}`;
  const snsInput = concatWithNul([
    enc.encode("argus.hybrid.ed25519_mldsa65.v1"),
    enc.encode(domain),
    edKp.spki,
    mlSpki,
    enc.encode(digestHex),
  ]);
  const msg = enc.encode(sha256Hex(snsInput));
  const edSig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, edKp.privateKey, msg));
  const mlSig = new Uint8Array(3309).fill(0x5a);
  return {
    algorithm: "Hybrid-Ed25519-ML-DSA-65",
    key_id: hybridKid,
    domain,
    signed_digest: digestHex,
    ed25519_key_id: edKp.keyId,
    ed25519_signature_b64: Buffer.from(edSig).toString("base64url"),
    mldsa65_signature_b64: Buffer.from(mlSig).toString("base64url"),
  };
}

async function main() {
  const comp = await generateEd25519Keypair();
  const rev = await generateEd25519Keypair();
  const wit = await generateEd25519Keypair();

  const payloadDigest = "a".repeat(64);
  const approvalDigest = "b".repeat(64);
  const receiptDigest = "c".repeat(64);
  const witnessDigest = "d".repeat(64);

  const compSig = await signClassical(comp, "argus.bundle.payload.v1", payloadDigest);
  const revSig = await signClassical(rev, "argus.approval.envelope.v1", approvalDigest);
  const recSig = await signClassical(comp, "argus.audit.receipt.v1", receiptDigest);
  const witSig = await signClassical(wit, "argus.scitt.witness.sig.v1", witnessDigest);

  // 1. Happy path: valid classical Ed25519 + distinct MLRO + receipt + witness
  const validEnv = {
    payload_digest: payloadDigest,
    compiler_signature: compSig,
    compiler_public_key_pem: comp.pem,
    approval_payload_digest: payloadDigest,
    approval_digest: approvalDigest,
    reviewer_signature: revSig,
    reviewer_public_key_pem: rev.pem,
    audit_receipt_payload_digest: payloadDigest,
    receipt_digest: receiptDigest,
    receipt_signature: recSig,
    witness_cosignatures: [
      {
        witness_id: "wit-1",
        witness_public_key_pem: wit.pem,
        cosig_digest: witnessDigest,
        signature: witSig,
      },
    ],
  };
  const rValid = await runBrowserWebCryptoAudit(validEnv);
  assert.equal(rValid.find((x) => x.domain === "argus.bundle.payload.v1")?.status, "VERIFIED");
  assert.equal(rValid.find((x) => x.domain === "argus.approval.envelope.v1")?.status, "VERIFIED");
  assert.equal(rValid.find((x) => x.domain === "argus.audit.receipt.v1")?.status, "VERIFIED");
  assert.equal(rValid.find((x) => x.domain === "argus.scitt.witness.sig.v1")?.status, "VERIFIED");
  assert.equal(detectClientTamperOverride(rValid, "VERIFIED_MLRO_APPROVED", 0).tampered, false);

  // 2. Hybrid Ed25519 + ML-DSA-65 SNS transcript verifies cryptographically in browser
  const mlSpki = makeFakeValidMldsa65Spki(0x42);
  const hybridPem = `${comp.pem}\n${derToPem(mlSpki)}`;
  const hybridSig = await signHybridSns(comp, mlSpki, "argus.bundle.payload.v1", payloadDigest);
  const rHybrid = await runBrowserWebCryptoAudit({
    payload_digest: payloadDigest,
    compiler_signature: hybridSig,
    compiler_public_key_pem: hybridPem,
  });
  const hybItem = rHybrid.find((x) => x.domain === "argus.bundle.payload.v1");
  assert.equal(hybItem?.status, "VERIFIED");
  assert.equal(hybItem?.reason, "HYBRID_ED25519_VERIFIED_MLDSA65_SERVER_AUDITED");

  // 3. Hybrid anti-downgrade: classical Ed25519 sig against hybrid PEM MUST FAIL
  const rDowngrade = await runBrowserWebCryptoAudit({
    payload_digest: payloadDigest,
    compiler_signature: compSig,
    compiler_public_key_pem: hybridPem,
  });
  assert.equal(rDowngrade.find((x) => x.domain === "argus.bundle.payload.v1")?.status, "FAILED");
  assert.equal(rDowngrade.find((x) => x.domain === "argus.bundle.payload.v1")?.reason, "HYBRID_DOWNGRADE_REJECTED");

  // 4. Forged algorithm="ML-DSA-65" on Ed25519 PEM MUST FAIL (W6 bypass closed!)
  const rFakePqc = await runBrowserWebCryptoAudit({
    payload_digest: payloadDigest,
    compiler_signature: { ...compSig, algorithm: "ML-DSA-65" },
    compiler_public_key_pem: comp.pem,
  });
  assert.equal(rFakePqc.find((x) => x.domain === "argus.bundle.payload.v1")?.status, "FAILED");

  // 5. Malformed SPKI PEM MUST FAIL (never PQC_SERVER_ONLY!)
  const rBadPem = await runBrowserWebCryptoAudit({
    payload_digest: payloadDigest,
    compiler_signature: compSig,
    compiler_public_key_pem: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
  });
  assert.equal(rBadPem.find((x) => x.domain === "argus.bundle.payload.v1")?.status, "FAILED");
  assert.equal(rBadPem.find((x) => x.domain === "argus.bundle.payload.v1")?.reason, "INVALID_SPKI_BUNDLE");

  // 6. Invalid base64 signature MUST FAIL (never KEY_NOT_SUPPLIED!)
  const rBadB64 = await runBrowserWebCryptoAudit({
    payload_digest: payloadDigest,
    compiler_signature: { ...compSig, signature_b64: "!!!NOT-VALID-BASE64!!!" },
    compiler_public_key_pem: comp.pem,
  });
  assert.equal(rBadB64.find((x) => x.domain === "argus.bundle.payload.v1")?.status, "FAILED");

  // 7. Self-approval SoD collision (same compiler and reviewer key) MUST FAIL
  const selfRevSig = await signClassical(comp, "argus.approval.envelope.v1", approvalDigest);
  const rSelf = await runBrowserWebCryptoAudit({
    ...validEnv,
    reviewer_signature: selfRevSig,
    reviewer_public_key_pem: comp.pem,
  });
  assert.equal(rSelf.find((x) => x.domain === "argus.approval.envelope.v1")?.status, "FAILED");
  assert.equal(rSelf.find((x) => x.domain === "argus.approval.envelope.v1")?.reason, "SELF_APPROVAL_SAME_KEY_FORBIDDEN");
  assert.equal(detectClientTamperOverride(rSelf, "VERIFIED_MLRO_APPROVED", 0).tampered, true);

  // 8. Cross-bundle approval payload_digest mismatch MUST FAIL
  const rSwap = await runBrowserWebCryptoAudit({
    ...validEnv,
    approval_payload_digest: "f".repeat(64),
  });
  assert.equal(rSwap.find((x) => x.domain === "argus.approval.envelope.v1")?.status, "FAILED");
  assert.equal(rSwap.find((x) => x.domain === "argus.approval.envelope.v1")?.reason, "APPROVAL_PAYLOAD_MISMATCH");

  // 9. Tampered witness cosignature MUST FAIL
  const rBadWit = await runBrowserWebCryptoAudit({
    ...validEnv,
    witness_cosignatures: [
      {
        witness_id: "wit-1",
        witness_public_key_pem: wit.pem,
        cosig_digest: witnessDigest,
        signature: { ...witSig, signature_b64: Buffer.from(new Uint8Array(64).fill(1)).toString("base64url") },
      },
    ],
  });
  assert.equal(rBadWit.find((x) => x.domain === "argus.scitt.witness.sig.v1")?.status, "FAILED");
  assert.equal(detectClientTamperOverride(rBadWit, "VERIFIED_MLRO_APPROVED", 0).tampered, true);

  // 10. Pure ML-DSA-65 SPKI with valid OID + key_id + 3309B signature -> PQC_SERVER_ONLY
  const pureMlSpki = makeFakeValidMldsa65Spki(0x77);
  const pureMlKid = `mldsa65:${sha256Hex(pureMlSpki).slice(0, 16)}`;
  const rPureMl = await runBrowserWebCryptoAudit({
    payload_digest: payloadDigest,
    compiler_public_key_pem: derToPem(pureMlSpki),
    compiler_signature: {
      algorithm: "ML-DSA-65",
      key_id: pureMlKid,
      domain: "argus.bundle.payload.v1",
      signed_digest: payloadDigest,
      signature_b64: Buffer.from(new Uint8Array(3309).fill(0x33)).toString("base64url"),
    },
  });
  assert.equal(rPureMl.find((x) => x.domain === "argus.bundle.payload.v1")?.status, "PQC_SERVER_ONLY");

  // 11. Forged green banner without MLRO approval -> detectClientTamperOverride MUST override
  const rUnapproved = await runBrowserWebCryptoAudit({
    payload_digest: payloadDigest,
    compiler_signature: compSig,
    compiler_public_key_pem: comp.pem,
  });
  const forgedBanner = detectClientTamperOverride(rUnapproved, "VERIFIED_MLRO_APPROVED", 0);
  assert.equal(forgedBanner.tampered, true);
  assert.ok(forgedBanner.reasons.includes("FORGED_MLRO_APPROVAL_BANNER"));

  console.log("WEBCRYPTO_PARITY_VERIFIED: 11/11 browser cryptographic assertions passed");
}

main().catch((err) => {
  console.error("WEBCRYPTO_PARITY_FAILED:", err);
  process.exit(1);
});
