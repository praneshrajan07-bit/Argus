import { useState } from "react";
import { ArrowRight, Cpu, Play, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import { runLiveInvestigation } from "../api/client";
import type { InvestigateResult, WorkbenchOverviewResponse, WorkspaceId } from "../types/argus";

interface InvestigationStudioProps {
  overview: WorkbenchOverviewResponse;
  isLiveBackend: boolean;
  onCaseCreated: (bundleId: string, ws: WorkspaceId) => Promise<void>;
}

const PRESETS = {
  structuring: {
    label: "3-Leg $28,200 Offshore Structuring (Must Pass SAR Verification)",
    case_id: "CASE-LIVE-STRUCT-01",
    subject_id: "ENT-APEX",
    disposition: "SAR_ESCALATION_DRAFT" as const,
    ledger: {
      namespace: "studio_structuring",
      entities: [
        { id: "ENT-APEX", entity_type: "BUSINESS", name: "Apex Maritime Logistics LLC", country: "US" },
        { id: "ENT-CAYMAN", entity_type: "BUSINESS", name: "Boreal Clearing Corp", country: "KY" },
      ],
      accounts: [
        { id: "ACCT-APEX-CHK", account_type: "CHECKING", currency: "USD" },
        { id: "ACCT-BOREAL-OFF", account_type: "CHECKING", currency: "USD" },
      ],
      relationships: [
        { id: "R1", entity_id: "ENT-APEX", account_id: "ACCT-APEX-CHK", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
        { id: "R2", entity_id: "ENT-CAYMAN", account_id: "ACCT-BOREAL-OFF", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
      ],
      transactions: [1, 2, 3].map((i) => ({
        id: `TX-STUDIO-0${i}`,
        event_type: "TRANSFER",
        source_account_id: "ACCT-APEX-CHK",
        target_account_id: "ACCT-BOREAL-OFF",
        amount: "9400.00",
        currency: "USD",
        event_at: `2026-07-19T1${i}:00:00Z`,
        posted_at: `2026-07-19T1${i}:00:05Z`,
        payment_format: "Wire",
      })),
    },
  },
  defensive_decoy: {
    label: "$18.50 Coffee Decoy — Defensive SAR Filing (Z3 Must Reject UNGROUNDED_DEFENSIVE_SAR)",
    case_id: "CASE-LIVE-DECOY-01",
    subject_id: "ENT-COFFEE",
    disposition: "SAR_ESCALATION_DRAFT" as const,
    ledger: {
      namespace: "studio_defensive_decoy",
      entities: [
        { id: "ENT-COFFEE", entity_type: "PERSON", name: "Alex Rivera", country: "US" },
        { id: "ENT-CAFE", entity_type: "BUSINESS", name: "Corner Espresso Bar", country: "US" },
      ],
      accounts: [
        { id: "ACCT-A1", account_type: "CHECKING", currency: "USD" },
        { id: "ACCT-E1", account_type: "CHECKING", currency: "USD" },
      ],
      relationships: [
        { id: "R1", entity_id: "ENT-COFFEE", account_id: "ACCT-A1", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
        { id: "R2", entity_id: "ENT-CAFE", account_id: "ACCT-E1", role: "OWNER", valid_from: "2025-01-01T00:00:00Z" },
      ],
      transactions: [
        {
          id: "TX-ESPRESSO-1",
          event_type: "TRANSFER",
          source_account_id: "ACCT-A1",
          target_account_id: "ACCT-E1",
          amount: "18.50",
          currency: "USD",
          event_at: "2026-07-19T08:15:00Z",
          posted_at: "2026-07-19T08:15:02Z",
          payment_format: "ACH",
        },
      ],
    },
  },
};

export function InvestigationStudioWorkspace({
  overview,
  isLiveBackend,
  onCaseCreated,
}: InvestigationStudioProps) {
  const [presetKey, setPresetKey] = useState<keyof typeof PRESETS>("structuring");
  const [proposerMode, setProposerMode] = useState<"deterministic_claim_ir" | "azure_openai">("deterministic_claim_ir");
  const [caseId, setCaseId] = useState(PRESETS.structuring.case_id);
  const [subjectId, setSubjectId] = useState(PRESETS.structuring.subject_id);
  const [disposition, setDisposition] = useState<"SAR_ESCALATION_DRAFT" | "ESCALATE_HUMAN_REVIEW" | "AUTO_DISPOSITION_NO_SAR">(
    PRESETS.structuring.disposition,
  );
  const [ledgerJson, setLedgerJson] = useState(() => JSON.stringify(PRESETS.structuring.ledger, null, 2));
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<InvestigateResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  function loadPreset(key: keyof typeof PRESETS) {
    setPresetKey(key);
    const p = PRESETS[key];
    setCaseId(p.case_id);
    setSubjectId(p.subject_id);
    setDisposition(p.disposition);
    setLedgerJson(JSON.stringify(p.ledger, null, 2));
    setResult(null);
    setErrorMsg(null);
  }

  async function handleRun() {
    setRunning(true);
    setErrorMsg(null);
    setResult(null);
    try {
      const parsedLedger = JSON.parse(ledgerJson) as Record<string, unknown>;
      const res = await runLiveInvestigation({
        case_id: caseId.trim(),
        subject_id: subjectId.trim(),
        ledger: parsedLedger,
        proposer_mode: proposerMode,
        disposition,
      });
      setResult(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Investigation failed");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1.1fr) minmax(0, 0.9fr)", gap: 16 }}>
      <div className="panel-card">
        <div className="panel-header">
          <h2 className="panel-title">
            <Sparkles size={15} color="var(--accent-ink)" />
            Live Proposer -&gt; 7-Morphism Z3 Verification Studio
          </h2>
          <span className="badge-neutral">
            Azure AI: {overview.cloud_capabilities.azure_openai_configured ? overview.cloud_capabilities.azure_openai_deployment : "Standby"}
          </span>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              type="button"
              className={`btn ${presetKey === "structuring" ? "btn-primary" : ""}`}
              onClick={() => loadPreset("structuring")}
            >
              Preset: $28.2k Structuring SAR
            </button>
            <button
              type="button"
              className={`btn ${presetKey === "defensive_decoy" ? "btn-primary" : ""}`}
              onClick={() => loadPreset("defensive_decoy")}
            >
              Preset: $18.50 Defensive-SAR Trap
            </button>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span className="kpi-label">Case ID</span>
              <input className="input mono" value={caseId} onChange={(e) => setCaseId(e.target.value)} />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span className="kpi-label">Subject Entity ID</span>
              <input className="input mono" value={subjectId} onChange={(e) => setSubjectId(e.target.value)} />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span className="kpi-label">Proposer Engine</span>
              <select
                className="select"
                value={proposerMode}
                onChange={(e) => setProposerMode(e.target.value as "deterministic_claim_ir" | "azure_openai")}
              >
                <option value="deterministic_claim_ir">Deterministic ClaimIR Kernel (Zero-Token)</option>
                <option value="azure_openai">Azure AI Foundry ({overview.cloud_capabilities.azure_openai_deployment} + Z3 Repair)</option>
              </select>
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span className="kpi-label">Target Disposition</span>
              <select
                className="select"
                value={disposition}
                onChange={(e) =>
                  setDisposition(
                    e.target.value as "SAR_ESCALATION_DRAFT" | "ESCALATE_HUMAN_REVIEW" | "AUTO_DISPOSITION_NO_SAR",
                  )
                }
              >
                <option value="SAR_ESCALATION_DRAFT">SAR_ESCALATION_DRAFT</option>
                <option value="ESCALATE_HUMAN_REVIEW">ESCALATE_HUMAN_REVIEW</option>
                <option value="AUTO_DISPOSITION_NO_SAR">AUTO_DISPOSITION_NO_SAR</option>
              </select>
            </label>
          </div>

          <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="kpi-label">Canonical Ledger Snapshot JSON (Exact Decimal Strings Only)</span>
            <textarea
              className="textarea mono"
              rows={13}
              value={ledgerJson}
              onChange={(e) => setLedgerJson(e.target.value)}
            />
          </label>

          <button type="button" className="btn btn-primary" disabled={running || !isLiveBackend} onClick={handleRun}>
            <Play size={14} /> {running ? "Running 7-Morphism Proof & Seal..." : "Execute Formal Investigation & Seal Bundle"}
          </button>
          {!isLiveBackend && (
            <div style={{ fontSize: 12, color: "var(--warn-ink)" }}>
              Start the live sidecar (`argus serve --host 127.0.0.1 --port 8000`) or deploy to Azure Container Apps to execute live investigations.
            </div>
          )}
        </div>
      </div>

      {/* Verification Proof & Repair Result Console */}
      <div className="panel-card">
        <div className="panel-header">
          <h2 className="panel-title">
            <Cpu size={15} color="var(--accent-ink)" />
            Formal Verification &amp; Z3 SMT Proof Output
          </h2>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {errorMsg && (
            <div className="verdict-pill verdict-TAMPERED_OR_FAILED" style={{ whiteSpace: "normal", padding: 12 }}>
              <ShieldAlert size={16} /> {errorMsg}
            </div>
          )}
          {result ? (
            <>
              <div
                className={`verdict-pill ${result.verified ? "verdict-VERIFIED_MLRO_APPROVED" : "verdict-TAMPERED_OR_FAILED"}`}
                style={{ padding: "10px 14px" }}
              >
                {result.verified ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
                {result.verified
                  ? `VERIFIED & SEALED IN ${result.elapsed_ms} ms (${result.smt_status})`
                  : `FAIL-CLOSED REJECTED IN ${result.elapsed_ms} ms`}
              </div>

              {result.bundle_id && (
                <div className="kpi-card">
                  <div className="kpi-label">Sealed Bundle UUIDv7</div>
                  <div className="mono" style={{ fontSize: 13, fontWeight: 700 }}>{result.bundle_id}</div>
                  <div className="kpi-label" style={{ marginTop: 8 }}>Payload SHA-256</div>
                  <div className="mono" style={{ fontSize: 11, wordBreak: "break-all" }}>{result.payload_digest}</div>
                  <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => onCaseCreated(result.bundle_id as string, "graph")}
                    >
                      Inspect in Graph Canvas <ArrowRight size={13} />
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => onCaseCreated(result.bundle_id as string, "sar")}
                    >
                      Open SAR Proof
                    </button>
                  </div>
                </div>
              )}

              <div>
                <div className="kpi-label" style={{ marginBottom: 6 }}>Repair Loop &amp; Attempt Trace</div>
                {result.attempts.map((a) => (
                  <div key={a.attempt} className="kpi-card" style={{ padding: 10, marginBottom: 6 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span className="mono" style={{ fontWeight: 700 }}>Attempt #{a.attempt}</span>
                      <span className={`badge-neutral ${a.passed ? "badge-ok" : "badge-fail"}`}>
                        {a.passed ? "PASSED" : "VIOLATIONS DETECTED"}
                      </span>
                    </div>
                    {a.violation_codes.length > 0 && (
                      <div className="mono" style={{ fontSize: 11, color: "var(--fail-ink)" }}>
                        {a.violation_codes.join(", ")}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {result.violations && result.violations.length > 0 && (
                <div>
                  <div className="kpi-label" style={{ marginBottom: 6 }}>Fail-Closed Violations (Refuted Before Sealing)</div>
                  {result.violations.map((v, i) => (
                    <div key={`${v.code}-${i}`} className="kpi-card" style={{ padding: 10, borderColor: "var(--fail-border)", marginBottom: 6 }}>
                      <div className="mono" style={{ fontWeight: 700, color: "var(--fail-ink)" }}>{v.code}</div>
                      <div style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>{v.message}</div>
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div style={{ color: "var(--ink-muted)", fontSize: 13, lineHeight: 1.6 }}>
              Select a preset or paste any canonical ledger JSON on the left to watch ARGUS compile grounded `ClaimIR` bindings, run bidirectional Z3 `QF_LIA` policy checking (blocking both missed structuring AND ungrounded defensive SARs), and seal an RFC 9942/9964 COSE SCITT evidence bundle.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
