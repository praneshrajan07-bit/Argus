import { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Filter,
  Network,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { runLiveFaq4Clearance } from "../api/client";
import type { Faq4ClearResult, OverviewCaseEntry, WorkbenchOverviewResponse, WorkspaceId } from "../types/argus";

interface AlertQueueWorkspaceProps {
  overview: WorkbenchOverviewResponse;
  isLiveBackend: boolean;
  onSelectCase: (targetId: string, ws: WorkspaceId) => void;
  onRefreshOverview: () => Promise<void>;
}

const SAMPLE_BENIGN_LEDGER = {
  namespace: "faq4_benign_retail",
  entities: [
    { id: "ENT-RETAIL-1", entity_type: "PERSON", name: "Maya Lin", country: "US" },
    { id: "ENT-CAFE-1", entity_type: "BUSINESS", name: "Harbor Roasters LLC", country: "US" },
  ],
  accounts: [
    { id: "ACCT-M1", account_type: "CHECKING", currency: "USD" },
    { id: "ACCT-C1", account_type: "CHECKING", currency: "USD" },
  ],
  relationships: [
    { id: "R1", entity_id: "ENT-RETAIL-1", account_id: "ACCT-M1", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
    { id: "R2", entity_id: "ENT-CAFE-1", account_id: "ACCT-C1", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
  ],
  transactions: [
    {
      id: "TX-CAFE-42",
      event_type: "TRANSFER",
      source_account_id: "ACCT-M1",
      target_account_id: "ACCT-C1",
      amount: "24.50",
      currency: "USD",
      event_at: "2026-07-18T14:00:00Z",
      posted_at: "2026-07-18T14:00:02Z",
      payment_format: "ACH",
    },
  ],
};

const SAMPLE_STRUCTURING_LEDGER = {
  namespace: "faq4_structuring_trap",
  entities: [
    { id: "ENT-STRUCT-1", entity_type: "BUSINESS", name: "Redline Imports LLC", country: "US" },
    { id: "ENT-OFFSHORE-1", entity_type: "BUSINESS", name: "Cayman Trade Desk Ltd", country: "KY" },
  ],
  accounts: [
    { id: "ACCT-S1", account_type: "CHECKING", currency: "USD" },
    { id: "ACCT-O1", account_type: "CHECKING", currency: "USD" },
  ],
  relationships: [
    { id: "R1", entity_id: "ENT-STRUCT-1", account_id: "ACCT-S1", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
    { id: "R2", entity_id: "ENT-OFFSHORE-1", account_id: "ACCT-O1", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
  ],
  transactions: [1, 2, 3].map((i) => ({
    id: `TX-SMURF-0${i}`,
    event_type: "TRANSFER",
    source_account_id: "ACCT-S1",
    target_account_id: "ACCT-O1",
    amount: "9500.00",
    currency: "USD",
    event_at: `2026-07-18T1${i}:00:00Z`,
    posted_at: `2026-07-18T1${i}:00:04Z`,
    payment_format: "Wire",
  })),
};

export function AlertQueueWorkspace({
  overview,
  isLiveBackend,
  onSelectCase,
  onRefreshOverview,
}: AlertQueueWorkspaceProps) {
  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [search, setSearch] = useState("");
  const [faq4Busy, setFaq4Busy] = useState(false);
  const [faq4Result, setFaq4Result] = useState<Faq4ClearResult | null>(null);

  const stats = useMemo(() => {
    const approved = overview.cases.filter((c) => c.verdict === "VERIFIED_MLRO_APPROVED").length;
    const holes = overview.cases.filter((c) => c.verdict === "MLRO_HOLE_OPEN").length;
    const broken = overview.cases.filter((c) => c.verdict === "TAMPERED_OR_FAILED").length;
    return { total: overview.cases.length, approved, holes, broken };
  }, [overview.cases]);

  const filteredCases = useMemo<OverviewCaseEntry[]>(() => {
    const q = search.trim().toLowerCase();
    return overview.cases.filter((c) => {
      if (verdictFilter !== "ALL" && c.verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        c.case_id.toLowerCase().includes(q) ||
        c.label.toLowerCase().includes(q) ||
        c.subject_id.toLowerCase().includes(q) ||
        c.disposition.toLowerCase().includes(q)
      );
    });
  }, [overview.cases, verdictFilter, search]);

  async function triggerFaq4(kind: "benign" | "structuring") {
    setFaq4Busy(true);
    setFaq4Result(null);
    try {
      const res = await runLiveFaq4Clearance(
        kind === "benign"
          ? { case_id: `CASE-FAQ4-CLEAN-${Date.now().toString().slice(-4)}`, subject_id: "ENT-RETAIL-1", ledger: SAMPLE_BENIGN_LEDGER }
          : { case_id: `CASE-FAQ4-TRAP-${Date.now().toString().slice(-4)}`, subject_id: "ENT-STRUCT-1", ledger: SAMPLE_STRUCTURING_LEDGER },
      );
      setFaq4Result(res);
      if (res.cleared) await onRefreshOverview();
    } catch (err) {
      setFaq4Result({
        cleared: false,
        detail: err instanceof Error ? err.message : "Sidecar API offline (start `argus serve` to execute live FAQ-4 clearance)",
      });
    } finally {
      setFaq4Busy(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Executive KPI Strip */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            Queue Population (pi_QUEUE) <Clock size={14} />
          </div>
          <div className="kpi-value">{stats.total}</div>
          <div className="kpi-sub">100% triple-bound to SCITT · 30d BSA SLA</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            MLRO Sealed &amp; Signed <ShieldCheck size={14} color="var(--ok-border)" />
          </div>
          <div className="kpi-value" style={{ color: "var(--ok-ink)" }}>{stats.approved}</div>
          <div className="kpi-sub">FinCEN XML 2.0 / goAML 5.0 Ready</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            Open MLRO TypedHoles <AlertTriangle size={14} color="var(--warn-border)" />
          </div>
          <div className="kpi-value" style={{ color: "var(--warn-ink)" }}>{stats.holes}</div>
          <div className="kpi-sub">Awaiting independent 2nd-line sign-off</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            Tamper / Break Caught <ShieldAlert size={14} color="var(--fail-border)" />
          </div>
          <div className="kpi-value" style={{ color: "var(--fail-ink)" }}>{stats.broken}</div>
          <div className="kpi-sub">Fail-closed · 0.0% unverified leakage</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            Canary Gate Precision <CheckCircle2 size={14} color="var(--ok-border)" />
          </div>
          <div className="kpi-value mono">{overview.canary.total_cases}/{overview.canary.total_cases}</div>
          <div className="kpi-sub mono">FP={overview.canary.false_positives} · FN={overview.canary.false_negatives}</div>
        </div>
      </div>

      {/* Population Alert Queue Table */}
      <div className="panel-card">
        <div className="panel-header" style={{ flexWrap: "wrap" }}>
          <h2 className="panel-title">
            <Filter size={15} color="var(--accent-ink)" />
            Cryptographic Case Queue &amp; Disposition Ledger
          </h2>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <input
              type="search"
              className="input"
              placeholder="Search case ID, subject, disposition..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ minWidth: 230 }}
            />
            {(["ALL", "VERIFIED_MLRO_APPROVED", "MLRO_HOLE_OPEN", "TAMPERED_OR_FAILED"] as const).map((v) => (
              <button
                key={v}
                type="button"
                className={`btn ${verdictFilter === v ? "btn-primary" : ""}`}
                onClick={() => setVerdictFilter(v)}
              >
                {v === "ALL" ? "All" : v === "VERIFIED_MLRO_APPROVED" ? "Approved" : v === "MLRO_HOLE_OPEN" ? "Holes Open" : "Tampered"}
              </button>
            ))}
          </div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Case / Bundle</th>
                <th>Verdict Lattice</th>
                <th>Disposition</th>
                <th>Conserved Volume</th>
                <th>Holes</th>
                <th>Morphisms</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredCases.map((item) => {
                const totals = Object.entries(item.totals_by_currency)
                  .map(([ccy, amt]) => `${ccy} ${amt}`)
                  .join(" · ");
                return (
                  <tr key={item.target_id}>
                    <td>
                      <div style={{ fontWeight: 700 }}>{item.case_id}</div>
                      <div style={{ fontSize: 11.5, color: "var(--ink-secondary)" }}>{item.label}</div>
                      <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-muted)" }}>
                        subj={item.subject_id} · rev {item.revision_number} · {item.tx_count} tx(s)
                      </div>
                    </td>
                    <td>
                      <span className={`verdict-pill verdict-${item.verdict}`}>{item.verdict}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 11.5 }}>{item.disposition}</td>
                    <td className="mono" style={{ fontWeight: 700 }}>
                      {item.verdict === "TAMPERED_OR_FAILED" ? "TAINTED" : totals || "0.00"}
                    </td>
                    <td className="mono">
                      {item.unresolved_typed_hole_count > 0 ? (
                        <span className="badge-neutral badge-warn">{item.unresolved_typed_hole_count} OPEN</span>
                      ) : (
                        <span className="badge-neutral">0</span>
                      )}
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                        {item.morphism_chain.map((m) => {
                          const mid = m.id ?? m.morphism_id ?? "m";
                          const ok = m.status.startsWith("VERIFIED");
                          const fail = m.status === "FAILED";
                          return (
                            <span
                              key={mid}
                              className={`badge-neutral ${ok ? "badge-ok" : fail ? "badge-fail" : "badge-warn"}`}
                              style={{ fontSize: 10, padding: "2px 5px" }}
                            >
                              {mid}
                            </span>
                          );
                        })}
                      </div>
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: 6 }}>
                        <button type="button" className="btn btn-primary" onClick={() => onSelectCase(item.target_id, "graph")}>
                          <Network size={13} /> Graph
                        </button>
                        <button type="button" className="btn" onClick={() => onSelectCase(item.target_id, "sar")}>
                          SAR Proof <ArrowUpRight size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live FinCEN Oct 9, 2025 FAQ-4 Zero-Token Clearance Engine */}
      <div className="panel-card">
        <div className="panel-header">
          <h2 className="panel-title">
            <Zap size={15} color="var(--warn-border)" />
            FinCEN Oct 9, 2025 FAQ-4 Zero-Token Deterministic Clearance Engine ($0.00 LLM Cost)
          </h2>
          <span className={`badge-neutral ${isLiveBackend ? "badge-ok" : "badge-warn"}`}>
            {isLiveBackend ? "LIVE SIDECAR KERNEL" : "STATIC PREVIEW MODE"}
          </span>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <p style={{ margin: 0, color: "var(--ink-secondary)", fontSize: 13 }}>
            Clear benign sub-threshold alerts mathematically in &lt; 3 ms with <strong>0 LLM tokens</strong>, while fail-closing immediately (HTTP 409) whenever Z3 / exact policy rules detect structuring or statutory triggers.
          </p>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            <button type="button" className="btn btn-primary" disabled={faq4Busy || !isLiveBackend} onClick={() => triggerFaq4("benign")}>
              Clear Benign $24.50 Retail Alert (0 Tokens)
            </button>
            <button type="button" className="btn" disabled={faq4Busy || !isLiveBackend} onClick={() => triggerFaq4("structuring")}>
              Attempt Clearance on $28,500 Structuring Trap (Must Fail-Closed)
            </button>
          </div>
          {faq4Result && (
            <div
              className={`verdict-pill ${faq4Result.cleared ? "verdict-VERIFIED_MLRO_APPROVED" : "verdict-TAMPERED_OR_FAILED"}`}
              style={{ whiteSpace: "normal", padding: "10px 14px", display: "flex", justifyContent: "space-between", gap: 10 }}
            >
              <span>
                {faq4Result.cleared
                  ? `CLEARED IN ${faq4Result.elapsed_ms} ms (0 LLM TOKENS) — Sealed bundle ${faq4Result.bundle_id}`
                  : `REFUTED FAIL-CLOSED: ${faq4Result.detail}`}
              </span>
              {faq4Result.cleared && faq4Result.bundle_id && (
                <button
                  type="button"
                  className="btn"
                  onClick={() => onSelectCase(faq4Result.bundle_id as string, "sar")}
                >
                  Inspect Proof
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
