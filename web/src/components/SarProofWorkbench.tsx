import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  ExternalLink,
  FileText,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { detectClientTamperOverride, runBrowserWebCryptoAudit } from "../crypto/webcryptoVerifier";
import type { DomainCryptoAuditResult, ProofSpan, WorkbenchCaseResponse } from "../types/argus";

const SAFE_REVIEWER_ID_RE = /^[A-Za-z0-9._:@-]{1,64}$/;

interface SarProofWorkbenchProps {
  caseData: WorkbenchCaseResponse;
}

const LEDGER_PAGE_SIZE = 100;

export function SarProofWorkbench({ caseData }: SarProofWorkbenchProps) {
  const { view_model: vm, graph } = caseData;
  const p1 = vm.panel_sql_ledger;
  const p2 = vm.panel_policy_matrix;
  const p3 = vm.panel_governance;
  const p4 = vm.panel_narrative_tour;
  const p5 = vm.panel_crypto_cose;

  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(p4.all_spans[0]?.span_id ?? null);
  const [spanFilter, setSpanFilter] = useState<string>("ALL");
  const [ledgerPage, setLedgerPage] = useState<number>(0);
  const [reviewerId, setReviewerId] = useState("");
  const [confirmSubjectId, setConfirmSubjectId] = useState("");
  const [copiedCli, setCopiedCli] = useState(false);
  const [cryptoResults, setCryptoResults] = useState<DomainCryptoAuditResult[]>([]);

  useEffect(() => {
    setSelectedSpanId(p4.all_spans[0]?.span_id ?? null);
    setLedgerPage(0);
    setReviewerId("");
    setConfirmSubjectId("");
    let active = true;
    void runBrowserWebCryptoAudit(vm.webcrypto_envelope).then((res) => {
      if (active) setCryptoResults(res);
    });
    return () => {
      active = false;
    };
  }, [caseData.target_id, p4.all_spans, vm.webcrypto_envelope]);

  const activeSpan: ProofSpan | undefined = useMemo(
    () => p4.all_spans.find((s) => s.span_id === selectedSpanId) ?? p4.all_spans[0],
    [p4.all_spans, selectedSpanId],
  );

  const linkedTxSet = useMemo(() => new Set(activeSpan?.linked_tx_ids ?? []), [activeSpan]);
  const linkedRuleSet = useMemo(() => new Set(activeSpan?.linked_rule_ids ?? []), [activeSpan]);

  // Pin active span's linked transactions at top and window rows to 100/page (<5ms DOM commit at T=2,000)
  const orderedLedgerEdges = useMemo(() => {
    if (linkedTxSet.size === 0 || graph.edges.length <= LEDGER_PAGE_SIZE) {
      return graph.edges;
    }
    const pinned = [];
    const rest = [];
    for (const tx of graph.edges) {
      if (linkedTxSet.has(tx.id)) pinned.push(tx);
      else rest.push(tx);
    }
    return [...pinned, ...rest];
  }, [graph.edges, linkedTxSet]);

  const totalLedgerPages = Math.max(1, Math.ceil(orderedLedgerEdges.length / LEDGER_PAGE_SIZE));
  const safeLedgerPage = Math.min(ledgerPage, totalLedgerPages - 1);
  const pagedLedgerEdges = useMemo(
    () =>
      orderedLedgerEdges.slice(
        safeLedgerPage * LEDGER_PAGE_SIZE,
        (safeLedgerPage + 1) * LEDGER_PAGE_SIZE,
      ),
    [orderedLedgerEdges, safeLedgerPage],
  );

  const trimmedReviewerId = reviewerId.trim();
  const invalidReviewerId = trimmedReviewerId.length > 0 && !SAFE_REVIEWER_ID_RE.test(trimmedReviewerId);
  const cliTemplateWithheld = p3.mlro_signoff_cli_template.startsWith("# CLI TEMPLATE WITHHELD");
  const expectedSubjectId = p5.subject_id.trim();
  const subjectReadbackMatched = confirmSubjectId.trim() === expectedSubjectId && expectedSubjectId.length > 0;
  const formattedTotals = Object.entries(p4.computed_totals_by_currency)
    .map(([ccy, amt]) => `${ccy} ${amt}`)
    .join(", ") || "N/A";

  const sodConflict = useMemo(() => {
    const cleaned = trimmedReviewerId.toLowerCase();
    if (!cleaned) return false;
    return p3.material_contributors.some((c) => c.toLowerCase() === cleaned);
  }, [trimmedReviewerId, p3.material_contributors]);

  const cliCopyBlocked = sodConflict || invalidReviewerId || cliTemplateWithheld || !subjectReadbackMatched;

  const synthesizedCli = useMemo(() => {
    if (cliTemplateWithheld) return p3.mlro_signoff_cli_template;
    if (invalidReviewerId) {
      return "# BLOCKED BY PASTE-JACKING GUARD: Reviewer ID must match ^[A-Za-z0-9._:@-]{1,64}$";
    }
    const base = trimmedReviewerId
      ? p3.mlro_signoff_cli_template.replace(/--reviewer-id\s+\S+/, `--reviewer-id ${trimmedReviewerId}`)
      : p3.mlro_signoff_cli_template;
    if (!expectedSubjectId || base.includes("--confirm-subject")) {
      return base;
    }
    return `${base} --confirm-subject ${expectedSubjectId}`;
  }, [p3.mlro_signoff_cli_template, trimmedReviewerId, invalidReviewerId, cliTemplateWithheld, expectedSubjectId]);

  const clientTamper = useMemo(
    () => detectClientTamperOverride(cryptoResults, vm.verdict, p3.unresolved_typed_hole_count),
    [cryptoResults, vm.verdict, p3.unresolved_typed_hole_count],
  );
  const effectiveVerdict = clientTamper.tampered ? "TAMPERED_OR_FAILED" : vm.verdict;
  const effectiveVerdictToken = clientTamper.tampered
    ? "[CRITICAL BREAK // CLIENT_WEBCRYPTO_TAMPER_CAUGHT]"
    : vm.verdict_token;

  async function handleCopyCli() {
    if (cliCopyBlocked) return;
    try {
      await navigator.clipboard.writeText(synthesizedCli);
      setCopiedCli(true);
      setTimeout(() => setCopiedCli(false), 1800);
    } catch {
      setCopiedCli(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Top 7-Morphism Compositional Chain Strip */}
      <div className="panel-card">
        <div className="panel-header" style={{ flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <span className={`verdict-pill verdict-${effectiveVerdict}`}>
              {effectiveVerdict === "VERIFIED_MLRO_APPROVED" ? (
                <ShieldCheck size={14} />
              ) : effectiveVerdict === "TAMPERED_OR_FAILED" ? (
                <ShieldAlert size={14} />
              ) : (
                <AlertTriangle size={14} />
              )}
              {effectiveVerdictToken}
            </span>
            <span className="mono" style={{ fontSize: 12, color: "var(--ink-secondary)" }}>
              {p5.case_id} · {p5.bundle_id}
            </span>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <a className="btn" href={caseData.links.inspector_html} target="_blank" rel="noreferrer" style={{ textDecoration: "none" }}>
              Air-Gapped Workpaper HTML <ExternalLink size={13} />
            </a>
            <a className="btn" href={caseData.links.inspector_md} target="_blank" rel="noreferrer" style={{ textDecoration: "none" }}>
              Agent Spotlighting /md <ExternalLink size={13} />
            </a>
          </div>
        </div>
        <div className="panel-body" style={{ padding: "12px 16px" }}>
          <div className="morphism-strip">
            {vm.morphism_chain.map((m) => {
              const mid = m.morphism_id ?? m.id ?? "pi";
              const ok = m.status.startsWith("VERIFIED");
              const fail = m.status === "FAILED";
              return (
                <span
                  key={mid}
                  className={`morphism-chip ${ok ? "badge-ok" : fail ? "badge-fail" : "badge-warn"}`}
                >
                  {mid}: {m.status}
                </span>
              );
            })}
            <span className="badge-neutral">
              <Lock size={12} /> 31 U.S.C. § 5318(g)(2) Zero-Salt Redacted: {String(p5.bsa_tipping_off_redacted)}
            </span>
          </div>
        </div>
      </div>

      {/* Tri-Pane Defractor SAR & Proof Studio */}
      <div className="sar-tripane">
        {/* Pane 1: 5W+H Defractor Click-to-Source SAR Narrative */}
        <div className="panel-card">
          <div className="panel-header" style={{ flexWrap: "wrap" }}>
            <h2 className="panel-title">
              <FileText size={15} color="var(--accent-ink)" />
              5W+H Defractor SAR Narrative ({p4.all_spans.length} Bound Spans)
            </h2>
            <div style={{ display: "flex", gap: 4 }}>
              {(["ALL", "AGGREGATE", "EVENT_LEG", "OWNERSHIP", "TYPED_HOLE"] as const).map((grp) => (
                <button
                  key={grp}
                  type="button"
                  className={`btn ${spanFilter === grp ? "btn-primary" : ""}`}
                  style={{ padding: "3px 7px", fontSize: 10.5 }}
                  onClick={() => setSpanFilter(grp)}
                >
                  {grp}
                </button>
              ))}
            </div>
          </div>
          <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12 }}>
              <span className="kpi-label">
                {vm.verdict === "TAMPERED_OR_FAILED" ? "Unverified / Tainted Totals" : "Verified Conserved Totals"}
              </span>
              <span className="mono" style={{ fontWeight: 700, fontSize: 14 }}>
                {Object.entries(p4.computed_totals_by_currency)
                  .map(([ccy, amt]) => `${ccy} ${amt}`)
                  .join(" · ") || "None"}
              </span>
            </div>

            {p4.sections.map((sec) => {
              const secSpans = p4.all_spans.filter((sp) => sp.section === sec.section);
              return (
                <div key={sec.section} className="kpi-card" style={{ gap: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className="kpi-label">{sec.section}</span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                      {secSpans.length} bound span(s)
                    </span>
                  </div>
                  <p style={{ margin: 0, fontSize: 13.5, lineHeight: 1.6 }}>{sec.raw_text || "Not present."}</p>
                  {secSpans.length > 0 && (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6, paddingTop: 4 }}>
                      {secSpans
                        .filter((sp) => {
                          if (spanFilter === "ALL") return true;
                          const k = sp.hole_id ? "TYPED_HOLE" : sp.source_kind.toUpperCase();
                          return k.includes(spanFilter);
                        })
                        .map((sp) => (
                          <button
                            key={sp.span_id}
                            type="button"
                            className={`proof-span-btn mono ${
                              activeSpan?.span_id === sp.span_id ? "is-active" : ""
                            } ${!sp.verified_binding ? "is-untrusted" : sp.hole_id ? "is-hole" : ""}`}
                            style={{ fontSize: 11 }}
                            onClick={() => {
                              setSelectedSpanId(sp.span_id);
                              setLedgerPage(0);
                            }}
                          >
                            {sp.rendered_text}
                          </button>
                        ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Pane 2: Synchronized Conserved Ledger & 3-Tier Policy Matrix */}
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="panel-card">
            <div className="panel-header">
              <h2 className="panel-title">Synchronized Conserved Ledger ({graph.edges.length} Legs)</h2>
              <span className="badge-neutral">SQL: {p1.sql_proof_status}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>TX ID</th>
                    <th>Route</th>
                    <th>Conserved Net</th>
                    <th>Rail</th>
                    <th>State</th>
                  </tr>
                </thead>
                <tbody>
                  {pagedLedgerEdges.map((tx) => {
                    const hi = linkedTxSet.has(tx.id);
                    return (
                      <tr key={tx.id} className={hi ? "is-highlighted" : undefined}>
                        <td className="mono" style={{ fontWeight: hi ? 700 : 500 }}>{tx.id}</td>
                        <td className="mono" style={{ fontSize: 11.5 }}>{tx.source} -&gt; {tx.target}</td>
                        <td className="mono" style={{ fontWeight: 700 }}>{tx.currency} {tx.net_amount}</td>
                        <td className="mono" style={{ fontSize: 11 }}>{tx.payment_format}</td>
                        <td>
                          <span className={`badge-neutral ${tx.eligible ? "" : "badge-fail"}`}>
                            {tx.eligible ? (tx.cited ? "CITED" : "CONTEXT") : "INELIGIBLE"}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {totalLedgerPages > 1 && (
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  padding: "8px 14px",
                  borderTop: "1px solid var(--border-subtle)",
                  fontSize: 11.5,
                }}
              >
                <span className="mono" style={{ color: "var(--ink-muted)" }}>
                  Page {safeLedgerPage + 1} / {totalLedgerPages} · Showing {pagedLedgerEdges.length} of {orderedLedgerEdges.length} legs
                  {linkedTxSet.size > 0 && safeLedgerPage === 0 ? ` (${linkedTxSet.size} span-pinned at top)` : ""}
                </span>
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: "3px 8px", fontSize: 11 }}
                    disabled={safeLedgerPage === 0}
                    onClick={() => setLedgerPage((p) => Math.max(0, p - 1))}
                  >
                    Prev
                  </button>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: "3px 8px", fontSize: 11 }}
                    disabled={safeLedgerPage >= totalLedgerPages - 1}
                    onClick={() => setLedgerPage((p) => Math.min(totalLedgerPages - 1, p + 1))}
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="panel-card">
            <div className="panel-header">
              <h2 className="panel-title">3-Tier Statutory &amp; Bank Policy Matrix</h2>
              <span className="badge-neutral">Z3: {p3.smt_status ?? "EXACT_4DEP"}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Rule ID</th>
                    <th>Tier</th>
                    <th>Citation</th>
                    <th>State</th>
                  </tr>
                </thead>
                <tbody>
                  {p2.rules.map((r) => {
                    const hi = linkedRuleSet.has(r.rule_id);
                    return (
                      <tr key={r.rule_id} className={hi ? "is-highlighted" : undefined}>
                        <td className="mono" style={{ fontWeight: 600 }}>{r.rule_id}</td>
                        <td className="mono" style={{ fontSize: 11 }}>{r.effect}</td>
                        <td className="mono" style={{ fontSize: 11 }}>{r.citation}</td>
                        <td>
                          <span className={`badge-neutral ${r.triggered ? "badge-warn" : ""}`}>
                            {r.triggered ? "TRIGGERED" : "NOT_TRIGGERED"}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                  {p2.rules.length === 0 && (
                    <tr>
                      <td colSpan={4} className="mono" style={{ color: "var(--ink-muted)" }}>
                        Core 4-dep CounterfactualPolicy mode (no BankPolicyPack embedded).
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Pane 3: Lean Proof-Goal, MLRO TypedHole SoD Studio & 9-Domain Browser WebCrypto */}
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {activeSpan && (
            <div className="panel-card">
              <div className="panel-header">
                <h2 className="panel-title">Lean Proof-Goal Lens (Gamma |- phi)</h2>
                <span className={`badge-neutral ${activeSpan.verified_binding ? "badge-ok" : "badge-fail"}`}>
                  {activeSpan.verified_binding ? "GROUNDED" : "UNTRUSTED"}
                </span>
              </div>
              <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 12.5 }}>
                <div className="mono" style={{ fontWeight: 700, color: "var(--accent-ink)" }}>
                  &ldquo;{activeSpan.rendered_text}&rdquo;
                </div>
                <div style={{ color: "var(--ink-secondary)" }}>{activeSpan.summary_label}</div>
                <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                  kind={activeSpan.source_kind} · offsets=[{activeSpan.span_start ?? 0}..{activeSpan.span_end ?? 0}) · txs={(activeSpan.linked_tx_ids ?? []).join(", ") || "none"}
                </div>
              </div>
            </div>
          )}

          {/* Cyrus Omar TypedHoles & Independent MLRO Offline Sign-Off Studio */}
          <div className="panel-card">
            <div className="panel-header">
              <h2 className="panel-title">
                <KeyRound size={15} color="var(--warn-border)" />
                MLRO TypedHole &amp; SoD Sign-Off Studio
              </h2>
              <span className={`badge-neutral ${p3.unresolved_typed_hole_count > 0 ? "badge-warn" : "badge-ok"}`}>
                {p3.unresolved_typed_hole_count} OPEN
              </span>
            </div>
            <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {p3.typed_holes.length === 0 ? (
                <div className="mono" style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                  Zero unresolved TypedHoles attached.
                </div>
              ) : (
                p3.typed_holes.map((h) => (
                  <div key={h.hole_id} className="kpi-card" style={{ padding: 10, borderStyle: h.is_resolved ? "solid" : "dashed", borderColor: h.is_resolved ? "var(--ok-border)" : "var(--warn-border)" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span className="mono" style={{ fontWeight: 700, fontSize: 11.5 }}>{h.hole_id}</span>
                      <span className={`badge-neutral ${h.is_resolved ? "badge-ok" : "badge-warn"}`}>
                        {h.is_resolved ? `RESOLVED: ${h.resolved_by}` : `OPEN (${h.required_approver_role})`}
                      </span>
                    </div>
                    <div style={{ fontSize: 12.5 }}>{h.summary}</div>
                  </div>
                ))
              )}

              <div
                className="kpi-card"
                style={{
                  padding: 10,
                  borderColor: "var(--warn-border)",
                  background: "rgba(245, 158, 11, 0.08)",
                  gap: 4,
                }}
              >
                <div className="kpi-label" style={{ color: "var(--warn-ink)" }}>
                  Irreversible Filing Consequence Notice
                </div>
                <div style={{ fontSize: 12, lineHeight: 1.45 }}>
                  Approving unlocks FinCEN SAR / EU goAML filing eligibility naming Subject{" "}
                  <strong className="mono">{p5.subject_id}</strong> ({formattedTotals}, disposition{" "}
                  <span className="mono">{p5.disposition}</span>). Filed SARs cannot be deleted from
                  law-enforcement intelligence databases; Party 33 is strictly scoped to the verified subject.
                </div>
              </div>

              <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span className="kpi-label">Independent Reviewer ID (Checked Live vs. SoD Exclusion)</span>
                <input
                  className="input mono"
                  placeholder="mlro-independent-elena"
                  value={reviewerId}
                  onChange={(e) => setReviewerId(e.target.value)}
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span className="kpi-label">
                  Structured Readback — Type Subject ID (<span className="mono">{p5.subject_id}</span>) to Unlock Sign-Off CLI
                </span>
                <input
                  className="input mono"
                  placeholder={p5.subject_id}
                  value={confirmSubjectId}
                  onChange={(e) => setConfirmSubjectId(e.target.value)}
                />
              </label>

              {sodConflict && (
                <div className="verdict-pill verdict-TAMPERED_OR_FAILED" style={{ whiteSpace: "normal" }}>
                  <ShieldAlert size={14} />
                  SOD VIOLATION: &ldquo;{reviewerId.trim()}&rdquo; is a material contributor ({p3.material_contributors.join(", ")}) and is legally barred from self-approval.
                </div>
              )}

              {invalidReviewerId && (
                <div className="verdict-pill verdict-TAMPERED_OR_FAILED" style={{ whiteSpace: "normal" }}>
                  <ShieldAlert size={14} />
                  INVALID REVIEWER ID: Only alphanumeric characters and <code>._:@-</code> (1–64 chars) are allowed in the offline signing CLI.
                </div>
              )}

              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                  <span className="kpi-label">Zero-Keyless-Browser Offline Signing CLI</span>
                  <button type="button" className="btn" disabled={cliCopyBlocked} onClick={handleCopyCli} style={{ padding: "3px 8px" }}>
                    {copiedCli ? <Check size={12} /> : <Copy size={12} />} {copiedCli ? "Copied" : "Copy CLI"}
                  </button>
                </div>
                <pre className="code-block">{sodConflict ? "# BLOCKED BY SEPARATION-OF-DUTIES GUARD" : synthesizedCli}</pre>
              </div>
            </div>
          </div>

          {/* Live 9-Domain Browser SubtleCrypto Re-Verification */}
          <div className="panel-card">
            <div className="panel-header">
              <h2 className="panel-title">
                <ShieldCheck size={15} color="var(--ok-border)" />
                Zero-Trust Browser WebCrypto Audit
              </h2>
              <span className="badge-neutral">SubtleCrypto Ed25519</span>
            </div>
            <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {cryptoResults.length === 0 ? (
                <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                  Server-verified offline audit envelope ({p5.compiler_signature_status} · FinCEN XML: {p5.fincen_xml_status}). Connect live sidecar for browser SubtleCrypto verification.
                </div>
              ) : (
                cryptoResults.map((r) => (
                  <div key={r.domain} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, fontSize: 11.5 }}>
                    <span style={{ fontWeight: 600 }}>{r.label}</span>
                    <span
                      className={`badge-neutral ${
                        r.status === "VERIFIED"
                          ? "badge-ok"
                          : r.status === "FAILED"
                            ? "badge-fail"
                            : r.status === "PQC_SERVER_ONLY"
                              ? ""
                              : "badge-warn"
                      }`}
                    >
                      {r.status}
                    </span>
                  </div>
                ))
              )}
              {clientTamper.tampered && (
                <div className="kpi-card" style={{ borderColor: "var(--fail-border)", padding: 10 }}>
                  <div className="kpi-label" style={{ color: "var(--fail-ink)" }}>
                    Browser SubtleCrypto Override Triggered ({clientTamper.reasons.length})
                  </div>
                  {clientTamper.reasons.map((reason, idx) => (
                    <div key={idx} className="mono" style={{ fontSize: 11, color: "var(--fail-ink)" }}>
                      • {reason}
                    </div>
                  ))}
                </div>
              )}
              {p5.audit_errors.length > 0 && (
                <div className="kpi-card" style={{ borderColor: "var(--fail-border)", padding: 10 }}>
                  <div className="kpi-label" style={{ color: "var(--fail-ink)" }}>Caught Cryptographic Errors ({p5.audit_errors.length})</div>
                  {p5.audit_errors.slice(0, 4).map((e, i) => (
                    <div key={i} className="mono" style={{ fontSize: 11, color: "var(--fail-ink)" }}>
                      • {e}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
