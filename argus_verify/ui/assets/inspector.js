/* argus-verify Layer-6 Progressive-Enhancement Defractor Proof Tour & Zero-Trust WebCrypto Audit (`inspector.js`)
 * Strict browser security invariants:
 *   - DOM updates use textContent, classList, dataset, and setAttribute exclusively
 *   - 100% compatible with W3C CSP `require-trusted-types-for 'script'; trusted-types 'none'`
 *   - Zero dynamic CSS selector interpolation from untrusted IDs (Map lookup via el.dataset only)
 *   - Bidirectional equivalence-class lineage (`Span <-> Ledger Row <-> Claim <-> Rule <-> TypedHole`)
 *   - Zero-dep native W3C SubtleCrypto (`SHA-256` + `Ed25519` SPKI) live re-verification
 */
(function () {
  "use strict";

  function ready(fn) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn, { once: true });
    } else {
      fn();
    }
  }

  function initThemeToggle() {
    document.documentElement.classList.add("has-js");
    var stored = "";
    try {
      stored = window.sessionStorage ? String(window.sessionStorage.getItem("argus-theme") || "") : "";
    } catch (_stErr) {
      stored = "";
    }
    var btn = document.getElementById("theme-toggle-btn");
    var liveEl = document.getElementById("clipboard-live-status");

    function applyTheme(mode, announce) {
      if (mode === "dark" || mode === "light") {
        document.documentElement.dataset.theme = mode;
      } else {
        delete document.documentElement.dataset.theme;
        mode = "auto";
      }
      if (btn) {
        btn.textContent = mode === "dark" ? "Theme: Slate Dark" : (mode === "light" ? "Theme: Paper Light" : "Theme: Auto");
      }
      try {
        if (window.sessionStorage) {
          if (mode === "auto") {
            window.sessionStorage.removeItem("argus-theme");
          } else {
            window.sessionStorage.setItem("argus-theme", mode);
          }
        }
      } catch (_saveErr) {
        // Ignore storage restrictions under sandboxed origins
      }
      if (announce && liveEl) {
        liveEl.textContent = "Workpaper theme set to " + (mode === "dark" ? "Dark Archival Slate." : (mode === "light" ? "Light Archival Paper." : "System Auto."));
      }
    }

    applyTheme(stored === "dark" || stored === "light" ? stored : "auto", false);
    if (!btn) {
      return;
    }
    btn.addEventListener("click", function () {
      var cur = document.documentElement.dataset.theme || "auto";
      var next = cur === "auto" ? "dark" : (cur === "dark" ? "light" : "auto");
      applyTheme(next, true);
    });
  }

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
    return out;
  }

  var CLASSICAL_PROTOCOL_PREFIX = "argus.ed25519.v1";
  var HYBRID_PROTOCOL_PREFIX = "argus.hybrid.ed25519_mldsa65.v1";
  var ED25519_SPKI_PREFIX = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
  var MLDSA65_SPKI_PREFIX = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
    0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
  ];
  var HEX64_RE = /^[0-9a-f]{64}$/;

  function bytesHasPrefix(bytes, prefix) {
    if (!bytes || bytes.length < prefix.length) {
      return false;
    }
    for (var i = 0; i < prefix.length; i++) {
      if (bytes[i] !== prefix[i]) {
        return false;
      }
    }
    return true;
  }

  function bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) {
      return false;
    }
    for (var i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }

  function parsePemBlocksToDerBytes(pemText) {
    if (typeof pemText !== "string") {
      return null;
    }
    var re = /-----BEGIN PUBLIC KEY-----\s*([\s\S]*?)\s*-----END PUBLIC KEY-----/g;
    var blocks = [];
    var match;
    var lastIdx = 0;
    while ((match = re.exec(pemText)) !== null) {
      if (pemText.slice(lastIdx, match.index).trim() !== "") {
        return null;
      }
      lastIdx = re.lastIndex;
      var cleaned = match[1].replace(/\s+/g, "");
      if (!cleaned) {
        return null;
      }
      var bin = window.atob(cleaned);
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
      }
      blocks.push(out);
    }
    if (pemText.slice(lastIdx).trim() !== "") {
      return null;
    }
    return blocks;
  }

  function splitSpkiBundle(pemText) {
    var blocks = parsePemBlocksToDerBytes(pemText);
    if (!blocks || !blocks.length || blocks.length > 2) {
      return null;
    }
    var edSpki = null;
    var mlSpki = null;
    for (var b = 0; b < blocks.length; b++) {
      if (blocks[b].length === 44 && bytesHasPrefix(blocks[b], ED25519_SPKI_PREFIX)) {
        if (edSpki !== null) {
          return null;
        }
        edSpki = blocks[b];
      } else if (blocks[b].length === 1974 && bytesHasPrefix(blocks[b], MLDSA65_SPKI_PREFIX)) {
        if (mlSpki !== null) {
          return null;
        }
        mlSpki = blocks[b];
      } else {
        return null;
      }
    }
    if (!edSpki && !mlSpki) {
      return null;
    }
    return { edSpki: edSpki, mlSpki: mlSpki };
  }

  function base64UrlToBytes(b64u) {
    if (typeof b64u !== "string" || !b64u) {
      return null;
    }
    var std = b64u.replace(/-/g, "+").replace(/_/g, "/");
    while (std.length % 4 !== 0) {
      std += "=";
    }
    var bin = window.atob(std);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  /* ── An exported page checks itself ──
   * It carries a fingerprint of everything it shows. `offline_page.py` takes it with the same walk, in the same order.
   * This finds changes. It does not prove who made the page: the sealed file does. */

  var PAGE_SPACES = /[ \t\n\r\f]+/g;

  function plainText(text) {
    return text.replace(PAGE_SPACES, " ").replace(/^ | $/g, "");
  }

  function whatThePageShows() {
    var words = [];
    var places = [];
    var text = "";
    var holder = document.body;

    function say(word, place) {
      words.push(word);
      places.push(place);
    }

    function flush() {
      var shown = plainText(text);
      text = "";
      if (shown) {
        say(shown, holder);
      }
    }

    function walk(node) {
      for (var child = node.firstChild; child; child = child.nextSibling) {
        if (child.nodeType === 3) {
          text += child.nodeValue;
          holder = node;
        } else if (child.nodeType === 1) {
          var tag = child.localName.toLowerCase();
          if (tag === "style" || (tag === "script" && (child.getAttribute("type") !== "application/json" || child.id === "argus-page-fingerprint"))) {
            continue;
          }
          flush();
          var pairs = [];
          for (var i = 0; i < child.attributes.length; i++) {
            pairs.push(child.attributes[i].name.toLowerCase() + "=" + child.attributes[i].value);
          }
          pairs.sort();
          say("<" + tag + (pairs.length ? " " + pairs.join(" ") : ""), child);
          walk(child);
          flush();
          say(">", child);
        }
      }
    }

    text = document.title;
    flush();
    walk(document.body);
    flush();
    return { words: words, places: places };
  }

  function markOf(word) {
    var value = 2166136261;
    for (var i = 0; i < word.length; i++) {
      var point = word.codePointAt(i);
      if (point > 65535) {
        i += 1;
      }
      value = Math.imul(value ^ point, 16777619) >>> 0;
    }
    return ((value ^ (value >>> 16)) & 65535).toString(16).padStart(4, "0");
  }

  function changedPlaces(shown, marks) {
    var found = [];
    var sameLength = marks.length === shown.words.length * 4;
    for (var i = 0; i < shown.words.length; i++) {
      if (markOf(shown.words[i]) !== marks.slice(i * 4, i * 4 + 4)) {
        if (shown.places[i] && found.indexOf(shown.places[i]) === -1) {
          found.push(shown.places[i]);
        }
        if (!sameLength) {
          break; // something was added or taken out here; what follows has only moved
        }
      }
    }
    return found;
  }

  function hideOldVerdict() {
    var saidBefore = document.querySelector("#verdict-banner .verdict-guidance");
    if (saidBefore) {
      saidBefore.classList.add("is-hidden"); // "all verified" may not stand under a red heading
    }
    document.body.classList.add("page-changed"); // and nothing below it stays green
  }

  async function checkExportedPage() {
    var keptEl = document.getElementById("argus-page-fingerprint");
    var saidEl = document.getElementById("page-check");
    if (!keptEl && !saidEl) {
      return; // a page from a running server
    }
    var shown = whatThePageShows(); // before anything else on the page moves
    var bannerEl = document.getElementById("verdict-banner");
    var tokenEl = document.getElementById("verdict-token");
    if (!window.crypto || !window.crypto.subtle) {
      if (saidEl) {
        saidEl.textContent = "This browser cannot check the page at this address, so nothing was checked. Save the page and open it from your own disk.";
      }
      return;
    }
    var unchanged = false;
    var kept = {};
    try {
      kept = JSON.parse(keptEl.textContent);
      var encoder = new TextEncoder();
      var parts = [encoder.encode("argus.page.v1")];
      for (var i = 0; i < shown.words.length; i++) {
        parts.push(encoder.encode(shown.words[i]));
      }
      var digest = bytesToHex(new Uint8Array(await window.crypto.subtle.digest("SHA-256", concatWithNul(parts))));
      unchanged = digest === kept.sha256;
    } catch (_unreadable) {
      unchanged = false;
    }
    if (unchanged) {
      if (bannerEl && bannerEl.dataset.afterCheck) {
        bannerEl.className = "verdict-banner " + bannerEl.dataset.afterCheck;
      }
      if (tokenEl && tokenEl.dataset.afterCheck) {
        tokenEl.textContent = tokenEl.dataset.afterCheck;
      }
      saidEl.dataset.pageCheck = "UNCHANGED";
      saidEl.textContent =
        "Checked just now in this browser: nothing on this page was changed after it was exported. That does not prove who made it. For that, check the sealed file with: argus verify";
      return;
    }
    var places = changedPlaces(shown, String(kept.marks || ""));
    var where = places.length ? plainText(places[0].innerText || places[0].textContent || "").slice(0, 120) : "";
    if (bannerEl) {
      bannerEl.className = "verdict-banner verdict-tampered";
      bannerEl.setAttribute("role", "alert");
    }
    hideOldVerdict();
    if (tokenEl) {
      tokenEl.textContent = "[CHANGED AFTER EXPORT]";
    }
    if (!saidEl) {
      saidEl = document.createElement("p");
      (bannerEl || document.body).appendChild(saidEl);
    }
    for (var p = 0; p < places.length; p++) {
      places[p].classList.add("changed-after-export");
      places[p].setAttribute("title", "This was changed after the page was exported.");
    }
    saidEl.dataset.pageCheck = "CHANGED";
    saidEl.textContent =
      "Something on this page was changed after it was exported. Do not rely on it, and ask for the sealed file." +
      (where ? " It is marked: \u201c" + where + "\u201d" + (places.length > 1 ? ", and " + String(places.length - 1) + " more." : ".") : "");
  }

  function concatWithNul(parts) {
    var total = 0;
    for (var i = 0; i < parts.length; i++) {
      total += parts[i].length;
      if (i > 0) {
        total += 1;
      }
    }
    var buf = new Uint8Array(total);
    var offset = 0;
    for (var j = 0; j < parts.length; j++) {
      if (j > 0) {
        buf[offset++] = 0;
      }
      buf.set(parts[j], offset);
      offset += parts[j].length;
    }
    return buf;
  }

  function isSigStateVerified(st) {
    return (
      st === "VERIFIED" ||
      st === "HYBRID_ED25519_VERIFIED_MLDSA65_SERVER_AUDITED" ||
      st === "MLDSA65_PQC_SERVER_AUDITED"
    );
  }

  async function verifyArgusEd25519Signature(pemText, sigObj, expectedDomain) {
    var enc = new TextEncoder();
    var parsed = splitSpkiBundle(pemText);
    if (!parsed) {
      return { ok: false, reason: "INVALID_SPKI_LENGTH" };
    }
    var edSpki = parsed.edSpki;
    var mlSpki = parsed.mlSpki;
    if (typeof sigObj.signed_digest !== "string" || !HEX64_RE.test(sigObj.signed_digest)) {
      return { ok: false, reason: "INVALID_SIGNED_DIGEST" };
    }
    if (typeof sigObj.domain !== "string" || sigObj.domain !== expectedDomain) {
      return { ok: false, reason: "DOMAIN_MISMATCH" };
    }

    // Pure FIPS 204 ML-DSA-65 SPKI (WebCrypto lacks native ML-DSA-65 verify; validate SPKI, key_id & 3309-byte FIPS 204 structure)
    if (!edSpki && mlSpki) {
      if (sigObj.algorithm !== "ML-DSA-65") {
        return { ok: false, reason: "MLDSA65_DOWNGRADE_REJECTED" };
      }
      var mlKidBuf = await window.crypto.subtle.digest("SHA-256", mlSpki);
      var expectedMlKeyId = "mldsa65:" + bytesToHex(new Uint8Array(mlKidBuf)).slice(0, 16);
      if (sigObj.key_id !== expectedMlKeyId) {
        return { ok: false, reason: "KEY_ID_MISMATCH" };
      }
      var pureMlSigBytes = base64UrlToBytes(sigObj.signature_b64);
      if (!pureMlSigBytes || pureMlSigBytes.length !== 3309) {
        return { ok: false, reason: "INVALID_MLDSA65_SIGNATURE_LENGTH" };
      }
      return { ok: true, reason: "MLDSA65_PQC_SERVER_AUDITED" };
    }

    // Strict anti-downgrade guard: hybrid PEM bundle cannot accept classical-only signature
    if (mlSpki && sigObj.algorithm !== "Hybrid-Ed25519-ML-DSA-65") {
      return { ok: false, reason: "HYBRID_DOWNGRADE_REJECTED" };
    }

    var rawPub = edSpki.slice(12);
    var keyHashBuf = await window.crypto.subtle.digest("SHA-256", rawPub);
    var expectedEdKeyId = "ed25519:" + bytesToHex(new Uint8Array(keyHashBuf)).slice(0, 16);

    var pubKey = await window.crypto.subtle.importKey(
      "spki",
      edSpki,
      { name: "Ed25519" },
      false,
      ["verify"]
    );

    if (sigObj.algorithm === "Hybrid-Ed25519-ML-DSA-65") {
      if (!mlSpki) {
        return { ok: false, reason: "MISSING_MLDSA65_PUBLIC_KEY" };
      }
      if (sigObj.ed25519_key_id !== expectedEdKeyId) {
        return { ok: false, reason: "KEY_ID_MISMATCH" };
      }
      var hKidInput = concatWithNul([enc.encode(HYBRID_PROTOCOL_PREFIX), edSpki, mlSpki]);
      var hKidBuf = await window.crypto.subtle.digest("SHA-256", hKidInput);
      var expectedHybridKid = "hybrid-ed25519-mldsa65:" + bytesToHex(new Uint8Array(hKidBuf)).slice(0, 16);
      if (sigObj.key_id !== expectedHybridKid) {
        return { ok: false, reason: "HYBRID_KEY_ID_MISMATCH" };
      }
      var edSigBytes = base64UrlToBytes(sigObj.ed25519_signature_b64);
      var mlSigBytes = base64UrlToBytes(sigObj.mldsa65_signature_b64);
      if (!edSigBytes || edSigBytes.length !== 64) {
        return { ok: false, reason: "INVALID_SIGNATURE_LENGTH" };
      }
      if (!mlSigBytes || mlSigBytes.length !== 3309) {
        return { ok: false, reason: "INVALID_MLDSA65_SIGNATURE_LENGTH" };
      }
      var snsInput = concatWithNul([
        enc.encode(HYBRID_PROTOCOL_PREFIX),
        enc.encode(expectedDomain),
        edSpki,
        mlSpki,
        enc.encode(sigObj.signed_digest),
      ]);
      var snsDigestBuf = await window.crypto.subtle.digest("SHA-256", snsInput);
      var snsTranscriptBytes = enc.encode(bytesToHex(new Uint8Array(snsDigestBuf)));
      var hybridEdOk = await window.crypto.subtle.verify(
        { name: "Ed25519" },
        pubKey,
        edSigBytes,
        snsTranscriptBytes
      );
      return hybridEdOk
        ? { ok: true, reason: "HYBRID_ED25519_VERIFIED_MLDSA65_SERVER_AUDITED" }
        : { ok: false, reason: "INVALID_HYBRID_ED25519_SIG" };
    }

    if (sigObj.algorithm !== "Ed25519") {
      return { ok: false, reason: "UNSUPPORTED_ALGORITHM" };
    }
    if (sigObj.key_id !== expectedEdKeyId) {
      return { ok: false, reason: "KEY_ID_MISMATCH" };
    }
    var sigBytes = base64UrlToBytes(sigObj.signature_b64);
    if (!sigBytes || sigBytes.length !== 64) {
      return { ok: false, reason: "INVALID_SIGNATURE_LENGTH" };
    }

    // Exact match to argus_verify.crypto._signing_input:
    // domain_sha256("argus.ed25519.v1", domain, digest_hex).encode("ascii")
    var domainInput = concatWithNul([
      enc.encode(CLASSICAL_PROTOCOL_PREFIX),
      enc.encode(expectedDomain),
      enc.encode(sigObj.signed_digest),
    ]);
    var domainDigestBuf = await window.crypto.subtle.digest("SHA-256", domainInput);
    var signingInputBytes = enc.encode(bytesToHex(new Uint8Array(domainDigestBuf)));

    var verified = await window.crypto.subtle.verify(
      { name: "Ed25519" },
      pubKey,
      sigBytes,
      signingInputBytes
    );
    return verified ? { ok: true, reason: "VERIFIED" } : { ok: false, reason: "INVALID_ED25519_SIG" };
  }

  async function runZeroTrustWebCryptoAudit(model) {
    var badgeEl = document.getElementById("webcrypto-audit-status");
    if (!badgeEl) {
      return;
    }
    var wc = model && model.webcrypto_audit ? model.webcrypto_audit : null;
    if (!wc) {
      badgeEl.dataset.webcryptoState = "UNAVAILABLE";
      badgeEl.textContent = "WEBCRYPTO: NO_ENVELOPE";
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      badgeEl.dataset.webcryptoState = "UNAVAILABLE";
      badgeEl.className = "state-token state-scope";
      badgeEl.textContent = "WEBCRYPTO: UNAVAILABLE_NON_SECURE_CONTEXT";
      return;
    }

    badgeEl.dataset.webcryptoState = "RUNNING_SUBTLECRYPTO";
    badgeEl.className = "state-token state-scope";
    badgeEl.setAttribute("aria-busy", "true");
    badgeEl.textContent = "WEBCRYPTO_CLIENT_AUDIT: RUNNING_SUBTLECRYPTO";

    var failures = [];
    var partialScopes = [];
    var compilerState = "MISSING";
    var mlroState = "NOT_ATTACHED";
    var receiptState = "NOT_ATTACHED";
    var sqlState = "NOT_ATTACHED";
    var settleState = "NOT_ATTACHED";
    var intakeState = "NOT_ATTACHED";
    var traceState = "NOT_ATTACHED";
    var witnessState = "NOT_ATTACHED";

    function trackPartialScope(domainLabel, sigState) {
      if (sigState === "KEY_NOT_SUPPLIED") {
        partialScopes.push(domainLabel + ":KEY_NOT_SUPPLIED");
      } else if (sigState === "MLDSA65_PQC_SERVER_AUDITED") {
        partialScopes.push(domainLabel + ":PQC_SERVER_AUDITED");
      }
    }

    try {
      if (wc.archive_security_error) {
        failures.push("ARCHIVE_SECURITY_ERROR");
      }
      if (!wc.expected_payload_digest || !HEX64_RE.test(wc.expected_payload_digest)) {
        failures.push("MISSING_PAYLOAD_DIGEST");
      }

      // 1. Compiler signature (Ed25519 or Hybrid Ed25519 + ML-DSA-65) + live payload digest check
      if (!wc.compiler_public_key_pem || !wc.compiler_signature) {
        compilerState = "MISSING_KEY_OR_SIG";
        failures.push("COMPILER_KEY_OR_SIG_MISSING");
      } else if (wc.expected_payload_digest !== wc.compiler_signature.signed_digest) {
        compilerState = "PAYLOAD_DIGEST_MISMATCH";
        failures.push("PAYLOAD_DIGEST_MISMATCH");
      } else {
        var compRes = await verifyArgusEd25519Signature(
          wc.compiler_public_key_pem,
          wc.compiler_signature,
          "argus.bundle.payload.v1"
        );
        compilerState = compRes.reason;
        if (!compRes.ok) {
          failures.push("COMPILER_" + compRes.reason);
        }
      }

      // 2. Independent MLRO Approval signature (if present)
      if (wc.approval_signature) {
        if (!wc.reviewer_public_key_pem) {
          mlroState = "REVIEWER_KEY_MISSING";
          failures.push("MLRO_KEY_MISSING");
        } else if (wc.approval_payload_digest !== wc.expected_payload_digest) {
          mlroState = "APPROVAL_PAYLOAD_MISMATCH";
          failures.push("APPROVAL_PAYLOAD_MISMATCH");
        } else if (wc.approval_envelope_digest !== wc.approval_signature.signed_digest) {
          mlroState = "APPROVAL_ENVELOPE_MISMATCH";
          failures.push("APPROVAL_ENVELOPE_MISMATCH");
        } else {
          var revRes = await verifyArgusEd25519Signature(
            wc.reviewer_public_key_pem,
            wc.approval_signature,
            "argus.approval.envelope.v1"
          );
          mlroState = revRes.reason;
          if (!revRes.ok) {
            failures.push("MLRO_" + revRes.reason);
          }
          var compKeys = splitSpkiBundle(wc.compiler_public_key_pem);
          var revKeys = splitSpkiBundle(wc.reviewer_public_key_pem);
          var spkiOverlap = Boolean(
            compKeys &&
              revKeys &&
              (bytesEqual(compKeys.edSpki, revKeys.edSpki) ||
                (compKeys.mlSpki && revKeys.mlSpki && bytesEqual(compKeys.mlSpki, revKeys.mlSpki)))
          );
          if (
            spkiOverlap ||
            (wc.compiler_signature &&
              (wc.approval_signature.key_id === wc.compiler_signature.key_id ||
                (wc.approval_signature.ed25519_key_id &&
                  (wc.approval_signature.ed25519_key_id === wc.compiler_signature.ed25519_key_id ||
                    wc.approval_signature.ed25519_key_id === wc.compiler_signature.key_id)) ||
                (wc.compiler_signature.ed25519_key_id &&
                  wc.approval_signature.key_id === wc.compiler_signature.ed25519_key_id)))
          ) {
            failures.push("SELF_APPROVAL_SAME_KEY_FORBIDDEN");
          }
        }
      }

      // 3. Zero-PII Audit Receipt signature (if present)
      if (wc.audit_receipt_signature && wc.compiler_public_key_pem) {
        if (wc.audit_receipt_payload_digest !== wc.expected_payload_digest) {
          receiptState = "RECEIPT_PAYLOAD_MISMATCH";
          failures.push("RECEIPT_PAYLOAD_MISMATCH");
        } else if (wc.audit_receipt_digest !== wc.audit_receipt_signature.signed_digest) {
          receiptState = "RECEIPT_DIGEST_MISMATCH";
          failures.push("RECEIPT_DIGEST_MISMATCH");
        } else {
          var recRes = await verifyArgusEd25519Signature(
            wc.compiler_public_key_pem,
            wc.audit_receipt_signature,
            "argus.audit.receipt.v1"
          );
          receiptState = recRes.reason;
          if (!recRes.ok) {
            failures.push("RECEIPT_" + recRes.reason);
          }
        }
      }

      // 3b. SQL Completeness Proof signature (Domain 4: argus.sql.proof.sig.v1)
      if (wc.sql_proof_signature) {
        if (!wc.sql_public_key_pem) {
          sqlState = "KEY_NOT_SUPPLIED";
        } else if (!wc.sql_proof_digest || wc.sql_proof_digest !== wc.sql_proof_signature.signed_digest) {
          sqlState = "SQL_DIGEST_MISMATCH";
          failures.push("SQL_DIGEST_MISMATCH");
        } else {
          var sqlRes = await verifyArgusEd25519Signature(
            wc.sql_public_key_pem,
            wc.sql_proof_signature,
            "argus.sql.proof.sig.v1"
          );
          sqlState = sqlRes.reason;
          if (!sqlRes.ok) {
            failures.push("SQL_" + sqlRes.reason);
          }
        }
      }

      // 3c. External Multi-Rail Settlement Anchor signature (Domain 5: argus.settlement.anchor.sig.v1)
      if (wc.settlement_anchor_signature) {
        if (!wc.settlement_public_key_pem) {
          settleState = "KEY_NOT_SUPPLIED";
        } else if (
          !wc.settlement_anchor_digest ||
          wc.settlement_anchor_digest !== wc.settlement_anchor_signature.signed_digest
        ) {
          settleState = "SETTLE_DIGEST_MISMATCH";
          failures.push("SETTLE_DIGEST_MISMATCH");
        } else {
          var stRes = await verifyArgusEd25519Signature(
            wc.settlement_public_key_pem,
            wc.settlement_anchor_signature,
            "argus.settlement.anchor.sig.v1"
          );
          settleState = stRes.reason;
          if (!stRes.ok) {
            failures.push("SETTLE_" + stRes.reason);
          }
        }
      }

      // 3d. External TMS Intake Mapping signature (Domain 7: argus.intake.mapping.sig.v1)
      if (wc.intake_mapping_signature) {
        if (!wc.intake_public_key_pem) {
          intakeState = "KEY_NOT_SUPPLIED";
        } else if (
          !wc.intake_mapping_digest ||
          wc.intake_mapping_digest !== wc.intake_mapping_signature.signed_digest
        ) {
          intakeState = "INTAKE_DIGEST_MISMATCH";
          failures.push("INTAKE_DIGEST_MISMATCH");
        } else {
          var imRes = await verifyArgusEd25519Signature(
            wc.intake_public_key_pem,
            wc.intake_mapping_signature,
            "argus.intake.mapping.sig.v1"
          );
          intakeState = imRes.reason;
          if (!imRes.ok) {
            failures.push("INTAKE_" + imRes.reason);
          }
        }
      }

      // 3d-ii. Anti-Rationalization Agent Session Trajectory signature (Domain 8: argus.agent.trace.sig.v1)
      if (wc.agent_trace_signature) {
        if (!wc.agent_trace_public_key_pem) {
          traceState = "KEY_NOT_SUPPLIED";
        } else if (
          !wc.agent_trace_digest ||
          wc.agent_trace_digest !== wc.agent_trace_signature.signed_digest
        ) {
          traceState = "TRACE_DIGEST_MISMATCH";
          failures.push("TRACE_DIGEST_MISMATCH");
        } else {
          var trRes = await verifyArgusEd25519Signature(
            wc.agent_trace_public_key_pem,
            wc.agent_trace_signature,
            "argus.agent.trace.sig.v1"
          );
          traceState = trRes.reason;
          if (!trRes.ok) {
            failures.push("TRACE_" + trRes.reason);
          }
        }
      }

      // 3e. Federated C2SP Witness Quorum cosignatures (Domain 6: argus.scitt.witness.sig.v1)
      if (Array.isArray(wc.witness_cosignatures) && wc.witness_cosignatures.length > 0) {
        var verifiedWitnesses = 0;
        var unkeyedWitnesses = 0;
        for (var wi = 0; wi < wc.witness_cosignatures.length; wi++) {
          var wEntry = wc.witness_cosignatures[wi];
          if (!wEntry || !wEntry.signature) {
            failures.push("WITNESS_SIG_MISSING");
            continue;
          }
          if (!wEntry.witness_public_key_pem) {
            unkeyedWitnesses += 1;
            continue;
          }
          if (!wEntry.cosig_digest || wEntry.cosig_digest !== wEntry.signature.signed_digest) {
            failures.push("WITNESS_DIGEST_MISMATCH");
            continue;
          }
          var wRes = await verifyArgusEd25519Signature(
            wEntry.witness_public_key_pem,
            wEntry.signature,
            "argus.scitt.witness.sig.v1"
          );
          if (!wRes.ok) {
            failures.push("WITNESS_" + wRes.reason);
          } else {
            verifiedWitnesses += 1;
          }
        }
        if (verifiedWitnesses > 0) {
          witnessState = String(verifiedWitnesses) + "/" + String(wc.witness_cosignatures.length) + "_VERIFIED";
        } else if (unkeyedWitnesses > 0) {
          witnessState = "KEY_NOT_SUPPLIED";
        } else {
          witnessState = "FAILED";
        }
      }

      // 3f. A signature covers digests. This ties it to the words on the page: the report shown is the report signed.
      if (wc.signed_report) {
        var encReport = new TextEncoder();
        var narrativeDigest = bytesToHex(new Uint8Array(await window.crypto.subtle.digest("SHA-256", encReport.encode(String(wc.signed_report.narrative)))));
        var payloadParts = [encReport.encode("argus.bundle.payload.v1"), encReport.encode(narrativeDigest), encReport.encode(String(wc.signed_report.manifest_sha256))];
        if (wc.signed_report.fincen_xml_sha256) {
          payloadParts.push(encReport.encode(String(wc.signed_report.fincen_xml_sha256)));
        }
        var payloadDigest = bytesToHex(new Uint8Array(await window.crypto.subtle.digest("SHA-256", concatWithNul(payloadParts))));
        if (payloadDigest !== wc.expected_payload_digest) {
          failures.push("REPORT_TEXT_IS_NOT_THE_SIGNED_ONE");
        } else {
          var signedText = plainText(String(wc.signed_report.narrative));
          var bodies = document.querySelectorAll(".narrative-body");
          for (var nb = 0; nb < bodies.length; nb++) {
            var shownText = plainText(bodies[nb].textContent || "");
            var asWritten = plainText(
              shownText.replace(/\[U\+([0-9A-F]{4,6})\]/g, function (_all, hex) {
                return String.fromCodePoint(parseInt(hex, 16)); // hidden characters are shown by their number
              })
            );
            if (signedText.indexOf(shownText) === -1 && signedText.indexOf(asWritten) === -1) {
              failures.push("SHOWN_TEXT_IS_NOT_THE_SIGNED_ONE");
              bodies[nb].classList.add("changed-after-export");
            }
          }
        }
      }

      // 4. Anti-forgery DOM banner consistency check (EU AI Act Art. 14):
      // A DOM banner claiming VERIFIED_MLRO_APPROVED MUST have verified compiler + verified MLRO
      // signatures, 0 unresolved TypedHoles, and OfflineAuditReport.verified === true.
      var domBannerEl = document.getElementById("verdict-banner");
      if (domBannerEl && domBannerEl.classList.contains("verdict-approved")) {
        var holesCount =
          typeof model.unresolved_typed_hole_count === "number" ? model.unresolved_typed_hole_count : 1;
        var auditOk = Boolean(model.audit_report && model.audit_report.verified === true);
        if (!isSigStateVerified(compilerState) || !isSigStateVerified(mlroState) || holesCount !== 0 || !auditOk) {
          failures.push("FORGED_MLRO_APPROVAL_BANNER");
        }
      }
    } catch (err) {
      var errName = err && err.name ? String(err.name) : "CRYPTO_ERROR";
      if (errName === "NotSupportedError") {
        badgeEl.removeAttribute("aria-busy");
        badgeEl.dataset.webcryptoState = "UNAVAILABLE";
        badgeEl.className = "state-token state-scope";
        badgeEl.textContent = "WEBCRYPTO: ED25519_UNSUPPORTED_IN_BROWSER";
        return;
      }
      failures.push("WEBCRYPTO_" + errName);
    }

    badgeEl.removeAttribute("aria-busy");
    if (failures.length > 0) {
      badgeEl.dataset.webcryptoState = "TAMPER_CAUGHT";
      badgeEl.className = "state-token state-fail";
      badgeEl.textContent = "WEBCRYPTO_CLIENT_AUDIT: TAMPER_CAUGHT (" + failures.join(", ") + ")";

      // Fail-closed anti-forgery override: if static HTML text forged a non-tampered verdict,
      // immediately downgrade the top banner to CRITICAL BREAK inside the user's own browser.
      var bannerEl = document.getElementById("verdict-banner");
      var tokenEl = document.getElementById("verdict-token");
      if (bannerEl && !bannerEl.classList.contains("verdict-tampered")) {
        bannerEl.className = "verdict-banner verdict-tampered";
        bannerEl.setAttribute("role", "alert");
        if (tokenEl) {
          tokenEl.textContent = "[CRITICAL BREAK // CLIENT_WEBCRYPTO_TAMPER_CAUGHT]";
        }
        hideOldVerdict();
      }
      var pageCheckEl = document.getElementById("page-check");
      if (pageCheckEl && pageCheckEl.dataset.pageCheck === "UNCHANGED") {
        pageCheckEl.dataset.pageCheck = "NOT_AS_SIGNED";
        pageCheckEl.textContent = "What this page shows is not what was signed. Do not rely on it, and ask for the sealed file.";
      }
      return;
    }

    trackPartialScope("COMPILER", compilerState);
    trackPartialScope("MLRO", mlroState);
    trackPartialScope("RECEIPT", receiptState);
    trackPartialScope("SQL", sqlState);
    trackPartialScope("SETTLE", settleState);
    trackPartialScope("INTAKE", intakeState);
    trackPartialScope("TRACE", traceState);
    if (witnessState === "KEY_NOT_SUPPLIED") {
      partialScopes.push("WITNESS:KEY_NOT_SUPPLIED");
    }

    var isPartialScope = partialScopes.length > 0;
    badgeEl.dataset.webcryptoState = isPartialScope ? "VERIFIED_PARTIAL_SCOPE" : "VERIFIED";
    badgeEl.className =
      model.verdict === "TAMPERED_OR_FAILED"
        ? "state-token state-fail"
        : (model.verdict === "MLRO_HOLE_OPEN" || isPartialScope)
          ? "state-token state-warn"
          : "state-token state-ok";
    badgeEl.textContent =
      "WEBCRYPTO_CLIENT_AUDIT: COMPILER_ED25519=" +
      compilerState +
      " | MLRO_ED25519=" +
      mlroState +
      " | RECEIPT_ED25519=" +
      receiptState +
      " | SQL_ED25519=" +
      sqlState +
      " | SETTLE_ED25519=" +
      settleState +
      " | WITNESS_QUORUM=" +
      witnessState +
      (intakeState !== "NOT_ATTACHED" ? " | INTAKE_ED25519=" + intakeState : "") +
      (traceState !== "NOT_ATTACHED" ? " | TRACE_ED25519=" + traceState : "") +
      (isPartialScope ? " | SCOPE_LIMITS=" + partialScopes.join(",") : "");
  }

  function initDeclarativeFiltersAndSearch() {
    var filterButtons = Array.prototype.slice.call(document.querySelectorAll(".filter-btn[data-filter-group]"));
    var searchInputs = Array.prototype.slice.call(document.querySelectorAll(".workpaper-search[data-search-group]"));
    if (!filterButtons.length && !searchInputs.length) {
      return;
    }

    var activeFilterByGroup = new Map();
    var activeQueryByGroup = new Map();

    for (var fi = 0; fi < filterButtons.length; fi++) {
      var fb = filterButtons[fi];
      var fg = fb.dataset.filterGroup || "";
      if (fg && !activeFilterByGroup.has(fg)) {
        activeFilterByGroup.set(fg, "ALL");
      }
      if (fg && fb.getAttribute("aria-pressed") === "true") {
        activeFilterByGroup.set(fg, fb.dataset.filterValue || "ALL");
      }
    }

    function matchesQuery(el, q) {
      if (!q) {
        return true;
      }
      var txt = (el.textContent || "").toLowerCase();
      return txt.indexOf(q) !== -1;
    }

    function applyGroup(group) {
      var val = activeFilterByGroup.get(group) || "ALL";
      var q = activeQueryByGroup.get(group) || "";

      for (var i = 0; i < filterButtons.length; i++) {
        var b = filterButtons[i];
        if (b.dataset.filterGroup === group) {
          b.setAttribute("aria-pressed", b.dataset.filterValue === val ? "true" : "false");
        }
      }

      if (group === "spans") {
        var spans = document.querySelectorAll(".proof-span[data-span-class]");
        var matched = 0;
        for (var s = 0; s < spans.length; s++) {
          var ok = val === "ALL" || spans[s].dataset.spanClass === val;
          spans[s].classList.toggle("span-dimmed", !ok);
          if (ok) {
            matched += 1;
          }
        }
        var spCount = document.getElementById("span-filter-count");
        if (spCount) {
          spCount.textContent = String(matched) + "/" + String(spans.length) + " shown";
        }
      } else if (group === "ledger") {
        var txRows = document.querySelectorAll("tr[data-tx-id]");
        var txShown = 0;
        for (var t = 0; t < txRows.length; t++) {
          var row = txRows[t];
          var pillOk =
            val === "ALL" ||
            (val === "CITED" && row.dataset.txScope === "CITED") ||
            (val === "INELIGIBLE" && row.dataset.txElig === "INELIGIBLE");
          var show = pillOk && matchesQuery(row, q);
          row.classList.toggle("row-hidden", !show);
          if (show) {
            txShown += 1;
          }
        }
        var txCount = document.getElementById("ledger-filter-count");
        if (txCount) {
          txCount.textContent = String(txShown) + "/" + String(txRows.length) + " rows";
        }
      } else if (group === "canary") {
        var cRows = document.querySelectorAll("tr[data-canary-class]");
        var cShown = 0;
        for (var c = 0; c < cRows.length; c++) {
          var cr = cRows[c];
          var cPill =
            val === "ALL" ||
            (val === "FAILURES" && (cr.dataset.canaryClass === "FP" || cr.dataset.canaryClass === "FN")) ||
            cr.dataset.canaryClass === val ||
            cr.dataset.canaryContract === val;
          var cShow = cPill && matchesQuery(cr, q);
          cr.classList.toggle("row-hidden", !cShow);
          if (cShow) {
            cShown += 1;
          }
        }
        var cCount = document.getElementById("canary-filter-count");
        if (cCount) {
          cCount.textContent = String(cShown) + "/" + String(cRows.length) + " cases";
        }
      } else if (group === "btl") {
        var bRows = document.querySelectorAll("tr[data-btl-transition]");
        var bShown = 0;
        for (var b = 0; b < bRows.length; b++) {
          var br = bRows[b];
          var bPill =
            val === "ALL" ||
            (val === "CRITICAL" && br.dataset.btlRisk === "HISTORICAL_SAR_SUPPRESSED_CRITICAL") ||
            br.dataset.btlTransition === val;
          var bShow = bPill && matchesQuery(br, q);
          br.classList.toggle("row-hidden", !bShow);
          if (bShow) {
            bShown += 1;
          }
        }
        var bCount = document.getElementById("btl-filter-count");
        if (bCount) {
          bCount.textContent = String(bShown) + "/" + String(bRows.length) + " cases";
        }
      } else if (group === "overview") {
        var oRows = document.querySelectorAll("tr[data-overview-verdict]");
        var oShown = 0;
        for (var oi = 0; oi < oRows.length; oi++) {
          var orow = oRows[oi];
          var oPill = val === "ALL" || orow.dataset.overviewVerdict === val;
          var oShow = oPill && matchesQuery(orow, q);
          orow.classList.toggle("row-hidden", !oShow);
          if (oShow) {
            oShown += 1;
          }
        }
        var oCount = document.getElementById("overview-filter-count");
        if (oCount) {
          oCount.textContent = String(oShown) + "/" + String(oRows.length) + " bundles";
        }
      } else if (group === "shadow") {
        var shRows = document.querySelectorAll("tr[data-shadow-category]");
        var shShown = 0;
        for (var si = 0; si < shRows.length; si++) {
          var srow = shRows[si];
          var shShow = matchesQuery(srow, q);
          srow.classList.toggle("row-hidden", !shShow);
          if (shShow) {
            shShown += 1;
          }
        }
        var shCount = document.getElementById("shadow-filter-count");
        if (shCount) {
          shCount.textContent = String(shShown) + "/" + String(shRows.length) + " cases";
        }
      }
    }

    for (var j = 0; j < filterButtons.length; j++) {
      (function bindBtn(btn) {
        btn.addEventListener("click", function () {
          var grp = btn.dataset.filterGroup || "";
          activeFilterByGroup.set(grp, btn.dataset.filterValue || "ALL");
          applyGroup(grp);
        });
      })(filterButtons[j]);
    }

    for (var k = 0; k < searchInputs.length; k++) {
      (function bindSearch(inp) {
        inp.addEventListener("input", function () {
          var grp = inp.dataset.searchGroup || "";
          activeQueryByGroup.set(grp, String(inp.value || "").trim().toLowerCase());
          applyGroup(grp);
        });
      })(searchInputs[k]);
    }
  }

  function initCopyButtons() {
    var buttons = Array.prototype.slice.call(document.querySelectorAll(".copy-btn"));
    if (!buttons.length) {
      return;
    }
    var liveEl = document.getElementById("clipboard-live-status");

    function copyString(text) {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        return navigator.clipboard.writeText(text).then(
          function () {
            return true;
          },
          function () {
            return fallbackCopy(text);
          }
        );
      }
      return Promise.resolve(fallbackCopy(text));
    }

    function fallbackCopy(text) {
      try {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "readonly");
        ta.className = "sr-only";
        document.body.appendChild(ta);
        ta.select();
        var ok = document.execCommand("copy");
        document.body.removeChild(ta);
        return Boolean(ok);
      } catch (_err) {
        return false;
      }
    }

    for (var i = 0; i < buttons.length; i++) {
      (function bindCopy(btn) {
        var originalLabel = btn.textContent || "Copy";
        btn.addEventListener("click", function () {
          var textToCopy = "";
          if (btn.dataset.copyTarget) {
            var targetEl = document.getElementById(btn.dataset.copyTarget);
            textToCopy = targetEl && targetEl.textContent ? targetEl.textContent : "";
          } else if (btn.dataset.copyText) {
            textToCopy = btn.dataset.copyText;
          }
          if (!textToCopy) {
            return;
          }
          copyString(textToCopy).then(function (ok) {
            btn.dataset.copyState = ok ? "COPIED" : "FAILED";
            btn.textContent = ok ? "Copied" : "Copy manually";
            if (liveEl) {
              liveEl.textContent = ok ? "Copied value to clipboard." : "Clipboard unavailable; select text manually.";
            }
            window.setTimeout(function () {
              btn.removeAttribute("data-copy-state");
              btn.textContent = originalLabel;
            }, 1800);
          });
        });
      })(buttons[i]);
    }
  }

  async function runBtlWorkpaperWebCryptoAudit(btlModel) {
    var badgeEl = document.getElementById("btl-webcrypto-status");
    if (!badgeEl) {
      return;
    }
    if (!btlModel || !btlModel.signature || !btlModel.signer_public_key_pem) {
      badgeEl.dataset.webcryptoState = "UNSIGNED";
      badgeEl.className = "state-token state-warn";
      badgeEl.textContent = "WEBCRYPTO BTL: UNSIGNED_REPORT";
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      badgeEl.dataset.webcryptoState = "UNAVAILABLE";
      badgeEl.className = "state-token state-scope";
      badgeEl.textContent = "WEBCRYPTO BTL: UNAVAILABLE";
      return;
    }
    badgeEl.dataset.webcryptoState = "RUNNING_SUBTLECRYPTO";
    badgeEl.className = "state-token state-scope";
    badgeEl.setAttribute("aria-busy", "true");
    badgeEl.textContent = "WEBCRYPTO BTL: RUNNING_SUBTLECRYPTO";
    var failures = [];
    var btlSigReason = "VERIFIED";
    try {
      if (
        typeof btlModel.report_digest !== "string" ||
        !HEX64_RE.test(btlModel.report_digest) ||
        btlModel.signature.signed_digest !== btlModel.report_digest
      ) {
        failures.push("BTL_DIGEST_MISMATCH");
      } else {
        var btlRes = await verifyArgusEd25519Signature(
          btlModel.signer_public_key_pem,
          btlModel.signature,
          "argus.replay.btl.sig.v1"
        );
        btlSigReason = btlRes.reason;
        if (!btlRes.ok) {
          failures.push("BTL_" + btlRes.reason);
        }
      }
    } catch (_err) {
      failures.push("BTL_WEBCRYPTO_EXCEPTION");
    }

    badgeEl.removeAttribute("aria-busy");
    if (failures.length === 0) {
      if (btlSigReason === "MLDSA65_PQC_SERVER_AUDITED") {
        badgeEl.dataset.webcryptoState = "VERIFIED_PARTIAL_SCOPE";
        badgeEl.className = "state-token state-warn";
        badgeEl.textContent = "WEBCRYPTO BTL: PQC_SERVER_AUDITED (argus.replay.btl.sig.v1)";
      } else {
        badgeEl.dataset.webcryptoState = "VERIFIED";
        badgeEl.className = "state-token state-ok";
        badgeEl.textContent = "WEBCRYPTO BTL: VERIFIED (argus.replay.btl.sig.v1)";
      }
    } else {
      badgeEl.dataset.webcryptoState = "TAMPER_CAUGHT";
      badgeEl.className = "state-token state-fail";
      badgeEl.textContent = "WEBCRYPTO BTL: CLIENT_WEBCRYPTO_BTL_TAMPER_CAUGHT (" + failures.join(",") + ")";
      var banner = document.getElementById("verdict-banner");
      var tokenEl = document.getElementById("verdict-token");
      if (banner) {
        banner.classList.remove("verdict-approved", "verdict-pending", "verdict-hole-open");
        banner.classList.add("verdict-tampered");
        banner.setAttribute("role", "alert");
      }
      if (tokenEl) {
        tokenEl.textContent = "[CRITICAL BREAK // CLIENT_WEBCRYPTO_BTL_TAMPER_CAUGHT]";
      }
    }
  }

  async function runDossierWebCryptoAudit(dossierModel) {
    var badgeEl = document.getElementById("dossier-webcrypto-status");
    if (!badgeEl) {
      return;
    }
    var banner = document.getElementById("verdict-banner");
    var tokenEl = document.getElementById("verdict-token");

    function failDossier(reasons) {
      badgeEl.dataset.webcryptoState = "TAMPER_CAUGHT";
      badgeEl.className = "state-token state-fail";
      badgeEl.textContent = "WEBCRYPTO DOSSIER: CLIENT_WEBCRYPTO_DOSSIER_TAMPER_CAUGHT (" + reasons.join(",") + ")";
      if (banner) {
        banner.classList.remove("verdict-approved", "verdict-pending", "verdict-hole-open");
        banner.classList.add("verdict-tampered");
        banner.setAttribute("role", "alert");
      }
      if (tokenEl) {
        tokenEl.textContent = "[CRITICAL BREAK // CLIENT_WEBCRYPTO_DOSSIER_TAMPER_CAUGHT]";
      }
    }

    if (!dossierModel || typeof dossierModel !== "object") {
      failDossier(["MALFORMED_DOSSIER_ENVELOPE"]);
      return;
    }

    var claimsSignedBanner = Boolean(banner && banner.classList.contains("verdict-approved"));
    if (!dossierModel.signature) {
      if (claimsSignedBanner) {
        failDossier(["FORGED_DOSSIER_SIGNED_BANNER"]);
        return;
      }
      badgeEl.dataset.webcryptoState = "UNSIGNED";
      badgeEl.className = "state-token state-warn";
      badgeEl.textContent = "WEBCRYPTO DOSSIER: UNSIGNED_DOSSIER";
      return;
    }
    if (!dossierModel.signer_public_key_pem) {
      badgeEl.dataset.webcryptoState = "KEY_NOT_SUPPLIED";
      badgeEl.className = "state-token state-warn";
      badgeEl.textContent = "WEBCRYPTO DOSSIER: SIGNED_KEY_NOT_EMBEDDED";
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      badgeEl.dataset.webcryptoState = "UNAVAILABLE";
      badgeEl.className = "state-token state-scope";
      badgeEl.textContent = "WEBCRYPTO DOSSIER: UNAVAILABLE";
      return;
    }

    badgeEl.dataset.webcryptoState = "RUNNING_SUBTLECRYPTO";
    badgeEl.className = "state-token state-scope";
    badgeEl.setAttribute("aria-busy", "true");
    badgeEl.textContent = "WEBCRYPTO DOSSIER: RUNNING_SUBTLECRYPTO";

    var failures = [];
    var dosSigReason = "VERIFIED";
    try {
      if (
        typeof dossierModel.dossier_digest !== "string" ||
        !HEX64_RE.test(dossierModel.dossier_digest) ||
        dossierModel.signature.signed_digest !== dossierModel.dossier_digest
      ) {
        failures.push("DOSSIER_DIGEST_MISMATCH");
      } else {
        var dRes = await verifyArgusEd25519Signature(
          dossierModel.signer_public_key_pem,
          dossierModel.signature,
          "argus.mrm.dossier.sig.v1"
        );
        dosSigReason = dRes.reason;
        if (!dRes.ok) {
          failures.push("DOSSIER_" + dRes.reason);
        }
      }
    } catch (_err) {
      failures.push("DOSSIER_WEBCRYPTO_EXCEPTION");
    }

    badgeEl.removeAttribute("aria-busy");
    if (failures.length === 0) {
      if (dosSigReason === "MLDSA65_PQC_SERVER_AUDITED") {
        badgeEl.dataset.webcryptoState = "VERIFIED_PARTIAL_SCOPE";
        badgeEl.className = "state-token state-warn";
        badgeEl.textContent = "WEBCRYPTO DOSSIER: PQC_SERVER_AUDITED (argus.mrm.dossier.sig.v1)";
      } else {
        badgeEl.dataset.webcryptoState = "VERIFIED";
        badgeEl.className = "state-token state-ok";
        badgeEl.textContent = "WEBCRYPTO DOSSIER: VERIFIED (argus.mrm.dossier.sig.v1)";
      }
    } else {
      failDossier(failures);
    }
  }

  function arrayBufferToBase64(buf) {
    var bytes = new Uint8Array(buf);
    var chunks = [];
    var step = 8192;
    for (var i = 0; i < bytes.length; i += step) {
      var sub = bytes.subarray(i, Math.min(i + step, bytes.length));
      var bin = "";
      for (var j = 0; j < sub.length; j++) {
        bin += String.fromCharCode(sub[j]);
      }
      chunks.push(bin);
    }
    return window.btoa(chunks.join(""));
  }

  function initZipIntakeDropzone() {
    var form = document.getElementById("zip-intake-form");
    var fileInput = document.getElementById("zip-intake-file");
    var statusEl = document.getElementById("zip-intake-status");
    var submitBtn = document.getElementById("zip-intake-submit");
    if (!form || !fileInput) {
      return;
    }
    var droppedFile = null;
    var activeAbort = null;

    function syncSubmitReady() {
      if (!submitBtn) {
        return;
      }
      var hasFile = Boolean((fileInput.files && fileInput.files.length > 0) || droppedFile);
      submitBtn.disabled = !hasFile;
      submitBtn.setAttribute("aria-disabled", hasFile ? "false" : "true");
    }

    function setStatus(text, isError, isBusy) {
      if (!statusEl) {
        return;
      }
      statusEl.textContent = text;
      if (isBusy) {
        statusEl.setAttribute("aria-busy", "true");
      } else {
        statusEl.removeAttribute("aria-busy");
      }
      if (isError) {
        statusEl.setAttribute("role", "alert");
      } else {
        statusEl.removeAttribute("role");
      }
    }

    syncSubmitReady();

    form.addEventListener("dragover", function (ev) {
      ev.preventDefault();
      form.classList.add("is-dragover");
    });
    form.addEventListener("dragleave", function () {
      form.classList.remove("is-dragover");
    });
    form.addEventListener("drop", function (ev) {
      ev.preventDefault();
      form.classList.remove("is-dragover");
      var files = ev.dataTransfer && ev.dataTransfer.files ? ev.dataTransfer.files : null;
      if (files && files.length > 0) {
        if (activeAbort && typeof activeAbort.abort === "function") {
          activeAbort.abort();
          activeAbort = null;
        }
        droppedFile = files[0];
        try {
          if (typeof DataTransfer === "function") {
            var dt = new DataTransfer();
            dt.items.add(droppedFile);
            fileInput.files = dt.files;
          }
        } catch (_dtErr) {
          // Keep droppedFile reference if browser disallows synthetic FileList assignment
        }
        syncSubmitReady();
        setStatus("[STAGED] Ready to verify '" + droppedFile.name + "' (" + String(droppedFile.size) + " bytes) via Python kernel.", false, false);
      }
    });

    fileInput.addEventListener("change", function () {
      if (activeAbort && typeof activeAbort.abort === "function") {
        activeAbort.abort();
        activeAbort = null;
      }
      droppedFile = null;
      syncSubmitReady();
      if (fileInput.files && fileInput.files.length > 0) {
        var f = fileInput.files[0];
        setStatus("[STAGED] Selected '" + f.name + "' (" + String(f.size) + " bytes). Submit to verify via Python kernel.", false, false);
      } else {
        setStatus("INTAKE IDLE: Select or drop a sealed .zip bundle (ephemeral memory verification; salts unconditionally stripped).", false, false);
      }
    });

    if (typeof window.fetch !== "function" || typeof window.FileReader !== "function") {
      return;
    }

    form.addEventListener("submit", function (ev) {
      var targetFile = (fileInput.files && fileInput.files[0]) || droppedFile;
      if (!targetFile) {
        ev.preventDefault();
        setStatus("[REJECTED] Select or drop a sealed .zip bundle before verifying.", true, false);
        return;
      }
      ev.preventDefault();
      if (targetFile.size <= 0) {
        setStatus("[REJECTED] Selected .zip file is empty (0 bytes).", true, false);
        return;
      }
      if (targetFile.size > 10 * 1024 * 1024) {
        setStatus("[REJECTED] File exceeds 10 MiB streaming intake limit.", true, false);
        return;
      }
      if (activeAbort && typeof activeAbort.abort === "function") {
        activeAbort.abort();
      }
      activeAbort = typeof AbortController === "function" ? new AbortController() : null;
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.setAttribute("aria-disabled", "true");
      }
      setStatus("[STEP 1/3 // READING_LOCAL_ZIP] Reading '" + targetFile.name + "'...", false, true);

      var reader = new FileReader();
      reader.onerror = function () {
        syncSubmitReady();
        setStatus("[REJECTED] Failed to read local file bytes.", true, false);
      };
      reader.onload = function () {
        var compPemEl = document.getElementById("zip-intake-comp-pem");
        var revPemEl = document.getElementById("zip-intake-rev-pem");
        var payload = {
          bundle_zip_b64: arrayBufferToBase64(reader.result),
        };
        if (compPemEl && compPemEl.value && compPemEl.value.trim()) {
          payload.compiler_public_key_pem = compPemEl.value.trim();
        }
        if (revPemEl && revPemEl.value && revPemEl.value.trim()) {
          payload.reviewer_public_key_pem = revPemEl.value.trim();
        }
        setStatus("[STEP 2/3 // KERNEL_VERIFYING_STRIPPING_SALTS] Auditing sealed .zip in Python kernel...", false, true);
        var fetchOpts = {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify(payload),
        };
        if (activeAbort) {
          fetchOpts.signal = activeAbort.signal;
        }
        window
          .fetch("/v1/inspector/verify-zip", fetchOpts)
          .then(function (resp) {
            return resp.json().then(function (body) {
              return { ok: resp.ok, status: resp.status, body: body };
            });
          })
          .then(function (res) {
            activeAbort = null;
            syncSubmitReady();
            if (!res.ok || !res.body || !res.body.inspector_url) {
              var msg = (res.body && res.body.detail) ? String(res.body.detail) : ("HTTP " + String(res.status));
              setStatus("[REJECTED_FAIL_CLOSED] Verification intake rejected: " + msg, true, false);
              return;
            }
            setStatus("[STEP 3/3 // OPENING_WORKPAPER] Verified (" + String(res.body.verdict || "DONE") + "). Opening 5-panel workpaper...", false, false);
            window.location.assign(String(res.body.inspector_url));
          })
          .catch(function (err) {
            if (err && err.name === "AbortError") {
              return;
            }
            activeAbort = null;
            syncSubmitReady();
            setStatus("[REJECTED_FAIL_CLOSED] Network/sidecar intake error: " + String(err), true, false);
          });
      };
      reader.readAsArrayBuffer(targetFile);
    });
  }

  ready(async function initInspector() {
    await checkExportedPage();
    initThemeToggle();
    initDeclarativeFiltersAndSearch();
    initCopyButtons();
    initZipIntakeDropzone();

    var dossierDataEl = document.getElementById("argus-dossier-data");
    if (dossierDataEl && dossierDataEl.textContent) {
      try {
        var dossierModel = JSON.parse(dossierDataEl.textContent);
        runDossierWebCryptoAudit(dossierModel);
      } catch (_dosErr) {
        var dosBadge = document.getElementById("dossier-webcrypto-status");
        if (dosBadge) {
          dosBadge.dataset.webcryptoState = "TAMPER_CAUGHT";
          dosBadge.className = "state-token state-fail";
          dosBadge.textContent = "WEBCRYPTO DOSSIER: CLIENT_WEBCRYPTO_DOSSIER_TAMPER_CAUGHT (JSON_PARSE_ERROR)";
        }
      }
    }

    var btlDataEl = document.getElementById("argus-btl-data");
    if (btlDataEl && btlDataEl.textContent) {
      try {
        var btlModel = JSON.parse(btlDataEl.textContent);
        runBtlWorkpaperWebCryptoAudit(btlModel);
      } catch (_btlErr) {
        var btlBadge = document.getElementById("btl-webcrypto-status");
        if (btlBadge) {
          btlBadge.dataset.webcryptoState = "TAMPER_CAUGHT";
          btlBadge.className = "state-token state-fail";
          btlBadge.textContent = "WEBCRYPTO BTL: CLIENT_WEBCRYPTO_BTL_TAMPER_CAUGHT (JSON_PARSE_ERROR)";
        }
      }
    }

    var dataEl = document.getElementById("argus-inspector-data");
    if (!dataEl || !dataEl.textContent) {
      return;
    }

    var model = null;
    try {
      model = JSON.parse(dataEl.textContent);
    } catch (_err) {
      return;
    }
    if (!model || !Array.isArray(model.spans)) {
      return;
    }

    // Launch client-side zero-trust SubtleCrypto Ed25519 re-verification immediately
    runZeroTrustWebCryptoAudit(model);

    var spanById = new Map();
    var spansByTx = new Map();
    var spansByClaim = new Map();
    var spansByRule = new Map();
    var spansByHole = new Map();

    function pushMulti(map, key, val) {
      if (!key) {
        return;
      }
      var list = map.get(key);
      if (!list) {
        list = [];
        map.set(key, list);
      }
      list.push(val);
    }

    for (var i = 0; i < model.spans.length; i++) {
      var sp = model.spans[i];
      if (!sp || typeof sp.span_id !== "string") {
        continue;
      }
      spanById.set(sp.span_id, sp);
      if (Array.isArray(sp.tx_ids)) {
        for (var ti = 0; ti < sp.tx_ids.length; ti++) {
          pushMulti(spansByTx, sp.tx_ids[ti], sp.span_id);
        }
      }
      if (sp.claim_id) {
        pushMulti(spansByClaim, sp.claim_id, sp.span_id);
      }
      if (Array.isArray(sp.rule_ids)) {
        for (var ri = 0; ri < sp.rule_ids.length; ri++) {
          pushMulti(spansByRule, sp.rule_ids[ri], sp.span_id);
        }
      }
      if (sp.hole_id) {
        pushMulti(spansByHole, sp.hole_id, sp.span_id);
      }
    }

    var txRowMap = new Map();
    var domIdToReverseTarget = new Map();
    var txEls = document.querySelectorAll("[data-tx-id]");
    for (var t = 0; t < txEls.length; t++) {
      var tid = txEls[t].dataset.txId;
      if (tid) {
        txRowMap.set(tid, txEls[t]);
        if (txEls[t].id) {
          domIdToReverseTarget.set(txEls[t].id, { kind: "TX", id: tid, node: txEls[t], spanIndex: spansByTx });
        }
      }
    }

    var claimRowMap = new Map();
    var claimEls = document.querySelectorAll("[data-claim-id]");
    for (var c = 0; c < claimEls.length; c++) {
      var cid = claimEls[c].dataset.claimId;
      if (cid) {
        claimRowMap.set(cid, claimEls[c]);
        if (claimEls[c].id) {
          domIdToReverseTarget.set(claimEls[c].id, { kind: "CLAIM", id: cid, node: claimEls[c], spanIndex: spansByClaim });
        }
      }
    }

    var ruleRowMap = new Map();
    var ruleEls = document.querySelectorAll("[data-rule-id]");
    for (var r = 0; r < ruleEls.length; r++) {
      var rid = ruleEls[r].dataset.ruleId;
      if (rid) {
        ruleRowMap.set(rid, ruleEls[r]);
        if (ruleEls[r].id) {
          domIdToReverseTarget.set(ruleEls[r].id, { kind: "RULE", id: rid, node: ruleEls[r], spanIndex: spansByRule });
        }
      }
    }

    var holeCardMap = new Map();
    var holeEls = document.querySelectorAll("[data-hole-id]");
    for (var h = 0; h < holeEls.length; h++) {
      var hid = holeEls[h].dataset.holeId;
      if (hid) {
        holeCardMap.set(hid, holeEls[h]);
        if (holeEls[h].id) {
          domIdToReverseTarget.set(holeEls[h].id, { kind: "TYPED_HOLE", id: hid, node: holeEls[h], spanIndex: spansByHole });
        }
      }
    }

    var spanNodes = Array.prototype.slice.call(document.querySelectorAll(".proof-span[data-span-id]"));
    var spanNodeMap = new Map();
    var spanIndexById = new Map();
    for (var sn = 0; sn < spanNodes.length; sn++) {
      var snId = spanNodes[sn].dataset.spanId;
      if (snId) {
        spanNodeMap.set(snId, spanNodes[sn]);
        spanIndexById.set(snId, sn);
      }
    }

    var drawerEl = document.getElementById("defractor-drawer");
    var proofCardEl = document.getElementById("defractor-proof-card");
    var mainWorkpaperEl = document.getElementById("main-workpaper");
    var prevBtn = document.getElementById("defractor-prev");
    var nextBtn = document.getElementById("defractor-next");
    var jumpWitnessBtn = document.getElementById("defractor-jump-witness");
    var jumpSpanBtn = document.getElementById("defractor-jump-span");
    var splitToggleBtn = document.getElementById("defractor-split-toggle");
    var clearBtn = document.getElementById("defractor-clear");
    var coverageEl = document.getElementById("review-coverage-meter");

    var activeIndex = -1;
    var highlightedNodes = [];
    var lastForwardTargetNode = null;
    var lastReverseSpanNode = null;

    var svgByTxMap = new Map();
    var svgNodes = document.querySelectorAll(".svg-flow-edge[data-tx-id], .svg-tx-glyph[data-tx-id]");
    for (var sv = 0; sv < svgNodes.length; sv++) {
      var svEl = svgNodes[sv];
      var csvIds = svEl.getAttribute("data-tx-ids") || svEl.getAttribute("data-tx-id") || "";
      var idTokens = csvIds.split(",");
      for (var tokIdx = 0; tokIdx < idTokens.length; tokIdx++) {
        var cleanTx = idTokens[tokIdx].trim();
        if (cleanTx) {
          pushMulti(svgByTxMap, cleanTx, svEl);
        }
      }
    }

    var inspectedSpanIds = new Set();
    var inspectedHoleIds = new Set();
    var totalOpenHoles = 0;
    if (model.holes && typeof model.holes === "object") {
      Object.keys(model.holes).forEach(function (hk) {
        if (model.holes[hk] && !model.holes[hk].is_resolved) {
          totalOpenHoles += 1;
        }
      });
    }

    function updateCoverageMeter() {
      if (!coverageEl) {
        return;
      }
      coverageEl.textContent =
        "Session review coverage: " +
        String(inspectedSpanIds.size) +
        "/" +
        String(spanNodes.length) +
        " bound span(s) inspected · " +
        String(inspectedHoleIds.size) +
        "/" +
        String(totalOpenHoles) +
        " open TypedHole(s) examined";
    }

    function clearProofGoalCard() {
      if (!proofCardEl) {
        return;
      }
      while (proofCardEl.firstChild) {
        proofCardEl.removeChild(proofCardEl.firstChild);
      }
      proofCardEl.classList.add("is-hidden");
    }

    function appendGoalSection(parent, headingText, items) {
      var col = document.createElement("div");
      col.className = "proof-goal-col";
      var h = document.createElement("p");
      h.className = "proof-goal-heading";
      h.textContent = headingText;
      col.appendChild(h);
      var ul = document.createElement("ul");
      ul.className = "proof-goal-list";
      for (var i = 0; i < items.length; i++) {
        var li = document.createElement("li");
        li.textContent = items[i];
        ul.appendChild(li);
      }
      col.appendChild(ul);
      parent.appendChild(col);
    }

    function renderProofGoalCard(span) {
      if (!proofCardEl || !span) {
        return;
      }
      while (proofCardEl.firstChild) {
        proofCardEl.removeChild(proofCardEl.firstChild);
      }
      var grid = document.createElement("div");
      grid.className = "proof-goal-grid";

      var txLines = [];
      var txCatalog = model.transactions && typeof model.transactions === "object" ? model.transactions : {};
      if (Array.isArray(span.tx_ids) && span.tx_ids.length > 0) {
        for (var i = 0; i < span.tx_ids.length; i++) {
          var tid = span.tx_ids[i];
          var txRec = txCatalog[tid];
          if (txRec) {
            txLines.push(
              tid +
                " | " +
                String(txRec.event_at || "").slice(0, 19) +
                " | " +
                String(txRec.source_account_id || "EXT") +
                " -> " +
                String(txRec.target_account_id || "EXT") +
                " | " +
                String(txRec.currency || "") +
                " " +
                String(txRec.net_amount || "")
            );
          } else {
            txLines.push(tid);
          }
        }
      } else {
        txLines.push("No direct transaction rows bound (metadata / structural anchor).");
      }
      appendGoalSection(grid, "Γ Hypotheses (Backing Ledger Witnesses)", txLines);

      var propLines = [];
      var claimCatalog = model.claims && typeof model.claims === "object" ? model.claims : {};
      var ruleCatalog = model.rules && typeof model.rules === "object" ? model.rules : {};
      if (span.claim_id) {
        var clm = claimCatalog[span.claim_id];
        if (clm) {
          propLines.push(
            "Claim " +
              span.claim_id +
              " (" +
              String(clm.operation || "") +
              "): " +
              String(clm.summary_value || "")
          );
        } else {
          propLines.push("Claim: " + String(span.claim_id));
        }
      }
      if (Array.isArray(span.rule_ids)) {
        for (var r = 0; r < span.rule_ids.length; r++) {
          var rid = span.rule_ids[r];
          var rRec = ruleCatalog[rid];
          if (rRec) {
            propLines.push(
              rid +
                " [" +
                String(rRec.effect || "") +
                " · " +
                String(rRec.citation || "") +
                "]: " +
                String(rRec.description || "")
            );
          } else {
            propLines.push("Rule: " + rid);
          }
        }
      }
      if (propLines.length === 0) {
        propLines.push("Direct ledger / ownership grounding (no triggered policy clause attached to span).");
      }
      appendGoalSection(grid, "⊢ Proposition (Verified Claim & Statutory Clause)", propLines);

      var anchorLines = [
        "Binding: " + (span.verified_binding ? "VERIFIED_BINDING" : "UNTRUSTED_FAILED_BUNDLE"),
        "Source: " + String(span.source_kind || "") + ":" + String(span.source_id || ""),
        "Digest: " + String(span.source_digest || "N/A"),
      ];
      var holeCatalog = model.holes && typeof model.holes === "object" ? model.holes : {};
      if (span.hole_id) {
        var hRec = holeCatalog[span.hole_id];
        if (hRec) {
          anchorLines.unshift(
            "□ " +
              span.hole_id +
              " (" +
              (hRec.is_resolved ? "RESOLVED" : "OPEN:" + String(hRec.required_approver_role || "MLRO")) +
              "): " +
              String(hRec.summary || "")
          );
        } else {
          anchorLines.unshift("□ TypedHole: " + String(span.hole_id));
        }
      }
      appendGoalSection(grid, "□ Obligation & Cryptographic Anchor", anchorLines);

      proofCardEl.appendChild(grid);
      proofCardEl.classList.remove("is-hidden");
    }

    function highlightSvgForTxId(txId) {
      var list = svgByTxMap.get(txId);
      if (!list) {
        return;
      }
      for (var i = 0; i < list.length; i++) {
        highlightNode(list[i]);
      }
    }

    function syncUrlHash(fragmentId) {
      try {
        if (!window.history || typeof window.history.replaceState !== "function") {
          return;
        }
        if (fragmentId) {
          window.history.replaceState(null, "", "#" + fragmentId);
        } else {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        }
      } catch (_histErr) {
        // Ignore SecurityError under restricted file:// origins
      }
    }

    function clearHighlights(resetDrawer, clearHash) {
      for (var k = 0; k < highlightedNodes.length; k++) {
        highlightedNodes[k].classList.remove("is-highlighted");
      }
      highlightedNodes = [];
      for (var s = 0; s < spanNodes.length; s++) {
        spanNodes[s].classList.remove("is-active");
        spanNodes[s].removeAttribute("aria-current");
      }
      activeIndex = -1;
      lastForwardTargetNode = null;
      lastReverseSpanNode = null;
      clearProofGoalCard();
      if (jumpWitnessBtn) {
        jumpWitnessBtn.classList.add("is-hidden");
      }
      if (jumpSpanBtn) {
        jumpSpanBtn.classList.add("is-hidden");
      }
      if (clearHash) {
        syncUrlHash("");
      }
      if (resetDrawer && drawerEl) {
        drawerEl.textContent =
          "Bidirectional Defractor ready (" +
          String(spanNodes.length) +
          " bound span(s)). Click or press Enter on any narrative span, SVG flow lane, ledger row, claim, policy rule, or TypedHole to trace full provenance. Press Escape to clear.";
      }
    }

    function highlightNode(node) {
      if (node) {
        node.classList.add("is-highlighted");
        highlightedNodes.push(node);
      }
    }

    function activateSpanByIndex(index, shouldScroll, updateHash) {
      if (index < 0 || index >= spanNodes.length) {
        return;
      }
      clearHighlights(false, false);
      var node = spanNodes[index];
      var sid = node.dataset.spanId || "";
      var span = spanById.get(sid);
      if (!span) {
        return;
      }

      activeIndex = index;
      node.classList.add("is-active");
      node.setAttribute("aria-current", "true");
      inspectedSpanIds.add(sid);
      if (span.hole_id) {
        inspectedHoleIds.add(span.hole_id);
      }
      updateCoverageMeter();
      if (updateHash !== false && sid) {
        syncUrlHash(sid);
      }

      var firstTarget = null;
      if (Array.isArray(span.tx_ids)) {
        for (var j = 0; j < span.tx_ids.length; j++) {
          var txId = span.tx_ids[j];
          highlightSvgForTxId(txId);
          var txNode = txRowMap.get(txId);
          if (txNode) {
            highlightNode(txNode);
            if (!firstTarget) {
              firstTarget = txNode;
            }
          }
        }
      }
      if (span.claim_id) {
        var claimNode = claimRowMap.get(span.claim_id);
        if (claimNode) {
          highlightNode(claimNode);
          if (!firstTarget) {
            firstTarget = claimNode;
          }
        }
      }
      if (Array.isArray(span.rule_ids)) {
        for (var m = 0; m < span.rule_ids.length; m++) {
          var ruleNode = ruleRowMap.get(span.rule_ids[m]);
          if (ruleNode) {
            highlightNode(ruleNode);
            if (!firstTarget) {
              firstTarget = ruleNode;
            }
          }
        }
      }
      if (span.hole_id) {
        var holeNode = holeCardMap.get(span.hole_id);
        if (holeNode) {
          highlightNode(holeNode);
          if (!firstTarget) {
            firstTarget = holeNode;
          }
        }
      }

      renderProofGoalCard(span);
      lastForwardTargetNode = firstTarget;
      if (jumpWitnessBtn) {
        jumpWitnessBtn.classList.toggle("is-hidden", !firstTarget);
      }

      if (drawerEl) {
        var spanBounds = Array.isArray(span.span) && span.span.length === 2
          ? "[" + String(span.span[0]) + ".." + String(span.span[1]) + ")"
          : "[?]";
        var bindingTag = span.verified_binding ? "VERIFIED_BINDING" : "UNTRUSTED_FAILED_BUNDLE";
        var parts = [
          "[" + bindingTag + "] " + String(span.section || "") + " " + spanBounds,
          "text=" + JSON.stringify(String(span.rendered_text || "")),
          "source=" + String(span.source_kind || "") + ":" + String(span.source_id || ""),
          "digest=" + String(span.source_digest || "").slice(0, 16) + "...",
        ];
        if (Array.isArray(span.tx_ids) && span.tx_ids.length > 0) {
          parts.push("tx=" + span.tx_ids.join(", "));
        }
        if (span.claim_id) {
          parts.push("claim=" + String(span.claim_id));
        }
        if (Array.isArray(span.rule_ids) && span.rule_ids.length > 0) {
          parts.push("rules=" + span.rule_ids.join(", "));
        }
        if (span.hole_id) {
          parts.push("hole=" + String(span.hole_id));
        }
        parts.push("illuminated=" + String(highlightedNodes.length) + " node(s)");
        drawerEl.textContent = parts.join(" | ");
      }

      // Preserve spatial stability in stacked mode so the newly opened Proof-Goal Card stays under
      // the user's cursor; auto-align the backing witness only when Split Proof Lens is side-by-side.
      var isSplitMode = Boolean(mainWorkpaperEl && mainWorkpaperEl.classList.contains("is-split-lens"));
      if (shouldScroll && isSplitMode && firstTarget && typeof firstTarget.scrollIntoView === "function") {
        firstTarget.scrollIntoView({ block: "nearest", behavior: "auto" });
      }
    }

    function activateReverseEntity(kind, id, sourceNode, linkedSpanIds, shouldScroll, updateHash) {
      clearHighlights(false, false);
      highlightNode(sourceNode);
      if (kind === "TX") {
        highlightSvgForTxId(id);
        var linkedTxRow = txRowMap.get(id);
        if (linkedTxRow && linkedTxRow !== sourceNode) {
          highlightNode(linkedTxRow);
        }
      }
      if (kind === "TYPED_HOLE") {
        inspectedHoleIds.add(id);
        updateCoverageMeter();
      }
      if (updateHash !== false && sourceNode && sourceNode.id) {
        syncUrlHash(sourceNode.id);
      }
      var firstSpanNode = null;
      var summaries = [];
      if (Array.isArray(linkedSpanIds)) {
        for (var i = 0; i < linkedSpanIds.length; i++) {
          var sid = linkedSpanIds[i];
          var sp = spanById.get(sid);
          var spEl = spanNodeMap.get(sid);
          if (spEl) {
            spEl.classList.add("is-active");
            spEl.setAttribute("aria-current", "true");
            inspectedSpanIds.add(sid);
            if (!firstSpanNode) {
              firstSpanNode = spEl;
            }
          }
          if (sp) {
            var bnd = Array.isArray(sp.span) && sp.span.length === 2
              ? "[" + String(sp.span[0]) + ".." + String(sp.span[1]) + ")"
              : "";
            summaries.push(String(sp.section || "") + bnd);
            if (Array.isArray(sp.tx_ids)) {
              for (var txk = 0; txk < sp.tx_ids.length; txk++) {
                highlightNode(txRowMap.get(sp.tx_ids[txk]));
                highlightSvgForTxId(sp.tx_ids[txk]);
              }
            }
            if (sp.claim_id) {
              highlightNode(claimRowMap.get(sp.claim_id));
            }
            if (sp.hole_id) {
              highlightNode(holeCardMap.get(sp.hole_id));
            }
          }
        }
      }
      updateCoverageMeter();
      lastReverseSpanNode = firstSpanNode;
      if (jumpSpanBtn) {
        jumpSpanBtn.classList.toggle("is-hidden", !firstSpanNode);
      }
      if (drawerEl) {
        drawerEl.textContent =
          "[REVERSE_LINEAGE] " +
          kind +
          "=" +
          id +
          " | cited_in_narrative_spans=" +
          (summaries.length > 0 ? summaries.join(", ") : "NONE (context/uncited record)");
      }
      if (shouldScroll !== false && firstSpanNode && typeof firstSpanNode.scrollIntoView === "function") {
        firstSpanNode.scrollIntoView({ block: "nearest", behavior: "auto" });
      }
    }

    function bindReverseTargets(nodeMap, kind, spanIndexMap) {
      nodeMap.forEach(function (el, id) {
        el.setAttribute("tabindex", "0");
        if (!el.getAttribute("aria-label")) {
          el.setAttribute("aria-label", "Trace narrative provenance for " + kind + " " + id);
        }
        el.addEventListener("click", function () {
          activateReverseEntity(kind, id, el, spanIndexMap.get(id) || [], true, true);
        });
        el.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            activateReverseEntity(kind, id, el, spanIndexMap.get(id) || [], true, true);
          }
        });
      });
    }

    bindReverseTargets(txRowMap, "TX", spansByTx);
    bindReverseTargets(claimRowMap, "CLAIM", spansByClaim);
    bindReverseTargets(ruleRowMap, "RULE", spansByRule);
    bindReverseTargets(holeCardMap, "TYPED_HOLE", spansByHole);

    for (var svb = 0; svb < svgNodes.length; svb++) {
      (function bindSvgNode(el) {
        var primaryTx = el.getAttribute("data-tx-id") || "";
        if (!primaryTx) {
          return;
        }
        el.setAttribute("tabindex", "0");
        el.setAttribute("aria-label", "Trace narrative provenance for SVG transaction " + primaryTx);
        el.addEventListener("click", function () {
          activateReverseEntity("TX", primaryTx, el, spansByTx.get(primaryTx) || [], true, true);
        });
        el.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            activateReverseEntity("TX", primaryTx, el, spansByTx.get(primaryTx) || [], true, true);
          }
        });
      })(svgNodes[svb]);
    }

    function shellQuoteArg(val) {
      return "'" + String(val).replace(/'/g, "'\"'\"'") + "'";
    }

    function initSignoffSynthesizer() {
      var revInput = document.getElementById("synth-reviewer-id");
      var keyInput = document.getElementById("synth-key-path");
      var compKeyInput = document.getElementById("synth-compiler-key-path");
      var resetBtn = document.getElementById("synth-reset-btn");
      var copySignoffBtn = document.getElementById("copy-signoff-cli-btn");
      var sodBanner = document.getElementById("sod-alert-banner");
      var cliBox = document.getElementById("mlro-signoff-cli");
      var noteInputs = document.querySelectorAll(".synth-hole-note");
      if (!revInput || !cliBox) {
        return;
      }
      var defaultTemplate = String(model.mlro_signoff_cli_template || cliBox.textContent || "");
      var excludedSet = new Set();
      if (Array.isArray(model.material_contributors)) {
        for (var ci = 0; ci < model.material_contributors.length; ci++) {
          var normC = String(model.material_contributors[ci] || "").trim().toLowerCase();
          if (normC) {
            excludedSet.add(normC);
          }
        }
      }

      function setCopyBlocked(isBlocked) {
        if (!copySignoffBtn) {
          return;
        }
        copySignoffBtn.disabled = Boolean(isBlocked);
        copySignoffBtn.setAttribute("aria-disabled", isBlocked ? "true" : "false");
      }

      function rebuildCli() {
        var revId = revInput.value.trim();
        var keyPath = (keyInput && keyInput.value.trim()) ? keyInput.value.trim() : "mlro_ed25519.pem";
        var compKeyPath = (compKeyInput && compKeyInput.value.trim()) ? compKeyInput.value.trim() : "compiler_ed25519.pem";
        var isSodConflict = Boolean(revId && excludedSet.has(revId.toLowerCase()));
        if (sodBanner) {
          if (isSodConflict) {
            sodBanner.textContent =
              "[CRITICAL SOD VIOLATION // SELF-APPROVAL FORBIDDEN] '" +
              revId +
              "' appears in material_contributors and will be rejected fail-closed by SR 11-7 / kernel anti-self-approval enforcement.";
            sodBanner.classList.remove("is-hidden");
          } else {
            sodBanner.textContent = "";
            sodBanner.classList.add("is-hidden");
          }
        }
        if (isSodConflict) {
          setCopyBlocked(true);
          cliBox.textContent =
            "# BLOCKED (SR 11-7 / ADR-011 SEPARATION-OF-DUTIES VIOLATION): '" +
            revId +
            "' appears in material_contributors and cannot self-approve this package.";
          return;
        }
        setCopyBlocked(false);
        var effRev = revId || "<independent-mlro-id>";
        var safeCase = String(model.case_id || "case").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 48) || "case";
        var args = [
          "argus verify --bundle",
          shellQuoteArg(safeCase + ".zip"),
          "--reviewer-id",
          shellQuoteArg(effRev),
          "--key",
          shellQuoteArg(keyPath),
        ];
        if (noteInputs.length > 0) {
          args.push("--compiler-key");
          args.push(shellQuoteArg(compKeyPath));
          for (var ni = 0; ni < noteInputs.length; ni++) {
            var hid = noteInputs[ni].getAttribute("data-hole-id") || "";
            var note = noteInputs[ni].value.trim() || "<independent MLRO rationale>";
            if (hid) {
              args.push("--resolve-hole");
              args.push(shellQuoteArg(hid + "=" + note));
            }
          }
        }
        args.push("--approve-out");
        args.push(shellQuoteArg(safeCase + "_rev" + String((model.revision_number || 1) + 1) + ".zip"));
        args.push("--note");
        args.push(shellQuoteArg("Independent MLRO verification completed per 31 CFR 1020.320"));
        cliBox.textContent = args.join(" ");
      }

      revInput.addEventListener("input", rebuildCli);
      if (keyInput) {
        keyInput.addEventListener("input", rebuildCli);
      }
      if (compKeyInput) {
        compKeyInput.addEventListener("input", rebuildCli);
      }
      for (var nj = 0; nj < noteInputs.length; nj++) {
        noteInputs[nj].addEventListener("input", rebuildCli);
      }
      if (resetBtn) {
        resetBtn.addEventListener("click", function () {
          revInput.value = "";
          if (keyInput) {
            keyInput.value = "mlro_ed25519.pem";
          }
          if (compKeyInput) {
            compKeyInput.value = "compiler_ed25519.pem";
          }
          for (var nk = 0; nk < noteInputs.length; nk++) {
            noteInputs[nk].value = "";
          }
          if (sodBanner) {
            sodBanner.textContent = "";
            sodBanner.classList.add("is-hidden");
          }
          setCopyBlocked(false);
          cliBox.textContent = defaultTemplate;
        });
      }
    }

    initSignoffSynthesizer();

    function toggleSplitLens() {
      if (!mainWorkpaperEl || !splitToggleBtn) {
        return;
      }
      var nextOn = !mainWorkpaperEl.classList.contains("is-split-lens");
      mainWorkpaperEl.classList.toggle("is-split-lens", nextOn);
      splitToggleBtn.setAttribute("aria-pressed", nextOn ? "true" : "false");
    }

    if (splitToggleBtn) {
      splitToggleBtn.addEventListener("click", toggleSplitLens);
    }

    function isEditableTarget(el) {
      if (!el || !el.tagName) {
        return false;
      }
      var tag = el.tagName.toUpperCase();
      return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el.isContentEditable);
    }

    for (var n = 0; n < spanNodes.length; n++) {
      (function bindSpan(idx) {
        var el = spanNodes[idx];
        el.addEventListener("click", function (ev) {
          ev.preventDefault();
          activateSpanByIndex(idx, true, true);
        });
        el.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            activateSpanByIndex(idx, true, true);
          } else if (ev.key === "ArrowRight") {
            ev.preventDefault();
            var nextIdx = (idx + 1) % spanNodes.length;
            spanNodes[nextIdx].focus();
            activateSpanByIndex(nextIdx, false, true);
          } else if (ev.key === "ArrowLeft") {
            ev.preventDefault();
            var prevIdx = (idx - 1 + spanNodes.length) % spanNodes.length;
            spanNodes[prevIdx].focus();
            activateSpanByIndex(prevIdx, false, true);
          }
        });
      })(n);
    }

    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        if (spanNodes.length === 0) {
          return;
        }
        var idx = activeIndex <= 0 ? spanNodes.length - 1 : activeIndex - 1;
        spanNodes[idx].focus();
        activateSpanByIndex(idx, true, true);
      });
    }
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        if (spanNodes.length === 0) {
          return;
        }
        var idx = activeIndex < 0 ? 0 : (activeIndex + 1) % spanNodes.length;
        spanNodes[idx].focus();
        activateSpanByIndex(idx, true, true);
      });
    }
    if (jumpWitnessBtn) {
      jumpWitnessBtn.addEventListener("click", function () {
        if (lastForwardTargetNode) {
          if (typeof lastForwardTargetNode.focus === "function") {
            lastForwardTargetNode.focus();
          }
          if (typeof lastForwardTargetNode.scrollIntoView === "function") {
            lastForwardTargetNode.scrollIntoView({ block: "center", behavior: "auto" });
          }
        }
      });
    }
    if (jumpSpanBtn) {
      jumpSpanBtn.addEventListener("click", function () {
        if (lastReverseSpanNode) {
          lastReverseSpanNode.focus();
          if (typeof lastReverseSpanNode.scrollIntoView === "function") {
            lastReverseSpanNode.scrollIntoView({ block: "center", behavior: "auto" });
          }
        }
      });
    }
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        clearHighlights(true, true);
      });
    }

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        clearHighlights(true, true);
        return;
      }
      if (ev.ctrlKey || ev.metaKey || ev.altKey || isEditableTarget(ev.target)) {
        return;
      }
      if (ev.key === "]" && spanNodes.length > 0) {
        ev.preventDefault();
        var nextI = activeIndex < 0 ? 0 : (activeIndex + 1) % spanNodes.length;
        spanNodes[nextI].focus();
        activateSpanByIndex(nextI, true, true);
      } else if (ev.key === "[" && spanNodes.length > 0) {
        ev.preventDefault();
        var prevI = activeIndex <= 0 ? spanNodes.length - 1 : activeIndex - 1;
        spanNodes[prevI].focus();
        activateSpanByIndex(prevI, true, true);
      } else if (ev.key === "/") {
        var searchEl = document.querySelector(".workpaper-search");
        if (searchEl && typeof searchEl.focus === "function") {
          ev.preventDefault();
          searchEl.focus();
        }
      } else if (ev.key === "j" || ev.key === "J") {
        if (lastForwardTargetNode && typeof lastForwardTargetNode.scrollIntoView === "function") {
          ev.preventDefault();
          if (typeof lastForwardTargetNode.focus === "function") {
            lastForwardTargetNode.focus();
          }
          lastForwardTargetNode.scrollIntoView({ block: "center", behavior: "auto" });
        }
      } else if (ev.key === "d" || ev.key === "D") {
        ev.preventDefault();
        toggleSplitLens();
      }
    });

    function restoreFromHash() {
      var raw = window.location.hash ? window.location.hash.slice(1) : "";
      if (!raw) {
        return;
      }
      var decoded = raw;
      try {
        decoded = decodeURIComponent(raw);
      } catch (_decErr) {
        decoded = raw;
      }
      if (spanIndexById.has(decoded)) {
        activateSpanByIndex(spanIndexById.get(decoded), true, false);
        return;
      }
      var revTarget = domIdToReverseTarget.get(decoded);
      if (revTarget) {
        activateReverseEntity(
          revTarget.kind,
          revTarget.id,
          revTarget.node,
          revTarget.spanIndex.get(revTarget.id) || [],
          false,
          false
        );
      }
    }

    window.addEventListener("hashchange", restoreFromHash);
    restoreFromHash();
  });
})();
