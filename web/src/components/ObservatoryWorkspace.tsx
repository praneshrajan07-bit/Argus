import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Database,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  fetchIncidents,
  fetchIncidentSentinel,
  issueIncidentNotice,
  registerIncidentHypothesis,
} from "../api/client";
import type {
  IncidentListResponse,
  IncidentSentinelResponse,
  WorkbenchOverviewResponse,
} from "../types/argus";

interface VaultKey {
  risk_code?: string;
  remediation_hint?: string | null;
}

/** What the server says about the key that opens its vault. */
export function vaultKeyOf(overview: WorkbenchOverviewResponse): VaultKey | undefined {
  return overview.posture?.vault_kek_portability as VaultKey | undefined;
}

interface ObservatoryProps {
  overview: WorkbenchOverviewResponse;
  operatorId?: string;
  onRefreshOverview?: () => Promise<void>;
}

export function ObservatoryWorkspace({
  overview,
  operatorId = "oncall-responder",
  onRefreshOverview,
}: ObservatoryProps) {
  const { canary, cloud_capabilities: cc } = overview;
  const [incidentList, setIncidentList] = useState<IncidentListResponse | null>(null);
  const [sentinel, setSentinel] = useState<IncidentSentinelResponse | null>(null);
  const [incError, setIncError] = useState<string | null>(null);
  const [incBusy, setIncBusy] = useState(false);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [hypStatement, setHypStatement] = useState("");
  const [hypTest, setHypTest] = useState("");
  const [noticeText, setNoticeText] = useState("");
  const [noticeAudience, setNoticeAudience] = useState<
    "AFFECTED_CUSTOMER_NOTICE" | "SUPERVISORY_MLRO_EXAMINER_NOTICE"
  >("AFFECTED_CUSTOMER_NOTICE");

  const vaultKey = vaultKeyOf(overview);

  const loadIncidentBoard = useCallback(async () => {
    setIncBusy(true);
    setIncError(null);
    try {
      const [listRes, sentRes] = await Promise.all([fetchIncidents(false), fetchIncidentSentinel()]);
      setIncidentList(listRes);
      setSentinel(sentRes);
      if (!selectedIncidentId && listRes.incidents.length > 0) {
        setSelectedIncidentId(listRes.incidents[0].incident_id);
      }
    } catch (err) {
      setIncError(err instanceof Error ? err.message : "Failed to load incident command board");
    } finally {
      setIncBusy(false);
    }
  }, [selectedIncidentId]);

  useEffect(() => {
    void loadIncidentBoard();
  }, [loadIncidentBoard]);

  const activeInc =
    incidentList?.incidents.find((i) => i.incident_id === selectedIncidentId) ??
    incidentList?.incidents[0] ??
    null;

  async function handleAddHypothesis() {
    if (!activeInc || hypStatement.trim().length < 16 || hypTest.trim().length < 16) return;
    setIncBusy(true);
    setIncError(null);
    try {
      await registerIncidentHypothesis(activeInc.incident_id, {
        proposed_by: operatorId,
        statement: hypStatement.trim(),
        falsifying_test: hypTest.trim(),
      });
      setHypStatement("");
      setHypTest("");
      await loadIncidentBoard();
      if (onRefreshOverview) await onRefreshOverview();
    } catch (err) {
      setIncError(err instanceof Error ? err.message : "Failed to register hypothesis");
    } finally {
      setIncBusy(false);
    }
  }

  async function handleSendNotice() {
    if (!activeInc || noticeText.trim().length < 16) return;
    setIncBusy(true);
    setIncError(null);
    try {
      const nextIso = new Date(Date.now() + 2 * 3600 * 1000).toISOString();
      await issueIncidentNotice(activeInc.incident_id, {
        audience: noticeAudience,
        issued_by: operatorId,
        known_facts: noticeText.trim(),
        unknown_facts: "Root-cause confirmation and full reconciliation audit remain in progress.",
        remediation_taken: "Automated processing halted; affected accounts are being individually verified and restored.",
        next_update_at_utc: nextIso,
        contact_channel: "compliance-operations@institution.example",
      });
      setNoticeText("");
      await loadIncidentBoard();
    } catch (err) {
      setIncError(err instanceof Error ? err.message : "Failed to issue incident notice");
    } finally {
      setIncBusy(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* ADR-028 Incident Command, Blast-Radius PAR & Cold-Ember Board */}
      <div className="panel-card">
        <div className="panel-header">
          <h2 className="panel-title">
            <ShieldAlert size={16} color={incidentList?.active_count ? "var(--fail-ink)" : "var(--ok-border)"} />
            Incident Command, Blast-Radius PAR &amp; 5-Gate Cold-Ember Board (ADR-028)
          </h2>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span className={`badge-neutral ${vaultKey?.remediation_hint ? "badge-warn" : vaultKey?.risk_code === "OK" ? "badge-ok" : ""}`} title={vaultKey?.remediation_hint ?? undefined}>
              {vaultKey?.remediation_hint ? "The vault key has no copy elsewhere" : vaultKey?.risk_code === "OK" ? "The vault key is kept elsewhere" : "No vault in use"}
            </span>
            <button type="button" className="btn" disabled={incBusy} onClick={() => void loadIncidentBoard()}>
              <RefreshCw size={13} /> Refresh Board
            </button>
          </div>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <>
              <div className="kpi-grid-4">
                <div className="kpi-card">
                  <div className="kpi-label">Active Incidents</div>
                  <div className="kpi-value mono" style={{ color: incidentList?.active_count ? "var(--fail-ink)" : "var(--ok-ink)" }}>
                    {incidentList?.active_count ?? 0}
                  </div>
                  <div className="kpi-sub">Total logged: {incidentList?.incidents.length ?? 0}</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">Quarantined Bundles</div>
                  <div className="kpi-value mono">{incidentList?.quarantine.active_quarantined_bundles ?? 0}</div>
                  <div className="kpi-sub">XML extraction / approval / 314(b) locked</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">Evidence Freezes</div>
                  <div className="kpi-value mono">{incidentList?.quarantine.active_evidence_freezes.length ?? 0}</div>
                  <div className="kpi-sub">Vault crypto-shredding fail-closed</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">Harm Sentinel</div>
                  <div className="kpi-value mono" style={{ fontSize: 16 }}>
                    {sentinel ? (sentinel.sentinel_enabled ? "ARMED" : "DISARMED") : "Not loaded"}
                  </div>
                  <div className="kpi-sub">
                    Budget: {sentinel?.auto_containment_count ?? 0}/{sentinel?.max_auto_containments ?? 1} · Handover: {sentinel?.handover_to_role ?? "mlro_authority"}
                  </div>
                </div>
              </div>

              {sentinel && sentinel.advisory_warnings.length > 0 && (
                <div
                  className="mono"
                  style={{
                    fontSize: 11.5,
                    padding: "8px 12px",
                    border: "1px solid var(--warn-border, var(--border-subtle))",
                    borderRadius: 6,
                    color: "var(--warn-ink, var(--ink-primary))",
                  }}
                >
                  <AlertTriangle size={12} style={{ display: "inline", marginRight: 6 }} />
                  Sentinel Advisory: {sentinel.advisory_warnings.join(" · ")}
                </div>
              )}

              {incError && (
                <div className="mono" style={{ fontSize: 12, color: "var(--fail-ink)" }}>
                  {incError}
                </div>
              )}

              {activeInc ? (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                    <div className="mono" style={{ fontSize: 12.5, fontWeight: 700 }}>
                      {activeInc.incident_id} · {activeInc.severity} · {activeInc.status}
                    </div>
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-secondary)" }}>
                      IC: {activeInc.command_roles.incident_commander ?? "UNASSIGNED"} · Declared by {activeInc.declared_by} ({activeInc.declared_role})
                    </div>
                  </div>
                  <div style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>
                    <strong>Observed Harm:</strong> {activeInc.symptom_summary} — <strong>Harmed:</strong> {activeInc.harmed_population}
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                    Hypotheses: {activeInc.hypotheses.length} (min 2 before fix) · Actions: {activeInc.actions.length} · Notices: {activeInc.communications.length} · Restart Proof: {activeInc.restart_and_retrigger_proof ? "RECORDED" : "PENDING"}
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto", gap: 8, alignItems: "end" }}>
                    <input
                      className="input"
                      placeholder="Register competing hypothesis (>=16 chars)..."
                      value={hypStatement}
                      onChange={(e) => setHypStatement(e.target.value)}
                    />
                    <input
                      className="input"
                      placeholder="Falsifying test (>=16 chars)..."
                      value={hypTest}
                      onChange={(e) => setHypTest(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn"
                      disabled={incBusy || hypStatement.trim().length < 16 || hypTest.trim().length < 16}
                      onClick={() => void handleAddHypothesis()}
                    >
                      Add Hypothesis
                    </button>
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "220px 1fr auto", gap: 8, alignItems: "end" }}>
                    <select
                      className="input mono"
                      value={noticeAudience}
                      onChange={(e) =>
                        setNoticeAudience(
                          e.target.value as "AFFECTED_CUSTOMER_NOTICE" | "SUPERVISORY_MLRO_EXAMINER_NOTICE",
                        )
                      }
                    >
                      <option value="AFFECTED_CUSTOMER_NOTICE">Customer Restoration (5318(g)(2) Guarded)</option>
                      <option value="SUPERVISORY_MLRO_EXAMINER_NOTICE">Supervisory / Examiner Notice</option>
                    </select>
                    <input
                      className="input"
                      placeholder="Plain-truth known facts (>=16 chars; SAR/FinCEN terms blocked on customer notices)..."
                      value={noticeText}
                      onChange={(e) => setNoticeText(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn"
                      disabled={incBusy || noticeText.trim().length < 16}
                      onClick={() => void handleSendNotice()}
                    >
                      Issue Notice
                    </button>
                  </div>
                </div>
              ) : (
                <div className="mono" style={{ fontSize: 12, color: "var(--ok-ink)" }}>
                  No active incidents. Any authenticated operator may press &ldquo;Declare Incident&rdquo; (or Ctrl+K -&gt; Mayday) at any time without knowing root cause.
                </div>
              )}
            </>
        </div>
      </div>

      {/* Canary 2x2 Operational Precision Matrix */}
      <div className="panel-card">
        <div className="panel-header">
          <h2 className="panel-title">
            <ShieldCheck size={16} color="var(--ok-border)" />
            ARGUS&apos;s own {canary.total_cases} test cases, run on this server
          </h2>
          <span className={`badge-neutral ${canary.passed ? "badge-ok" : "badge-fail"}`}>
            {canary.passed ? "All judged right" : "Some judged wrong"}
          </span>
        </div>
        <div className="panel-body">
          <div className="kpi-grid-4">
            <div className="kpi-card">
              <div className="kpi-label">Caught</div>
              <div className="kpi-value mono" style={{ color: "var(--ok-ink)" }}>{canary.true_positives}</div>
              <div className="kpi-sub">of {canary.true_positives + canary.false_negatives} that must be stopped</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Let through</div>
              <div className="kpi-value mono" style={{ color: "var(--ok-ink)" }}>{canary.true_negatives}</div>
              <div className="kpi-sub">of {canary.true_negatives + canary.false_positives} that are harmless</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">False alarms</div>
              <div className="kpi-value mono">{canary.false_positives}</div>
              <div className="kpi-sub">must be 0</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Missed</div>
              <div className="kpi-value mono">{canary.false_negatives}</div>
              <div className="kpi-sub">must be 0</div>
            </div>
          </div>
          <p style={{ margin: "12px 0 0", fontSize: 12.5, color: "var(--ink-secondary)" }}>
            The project wrote these cases itself. They show that nothing broke, not how ARGUS does on real ones.
          </p>
        </div>
      </div>

      {/* Live Cloud & Verification Engine Readiness */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Deployment Profile <Cloud size={14} /></div>
          <div className="kpi-value mono" style={{ fontSize: 18 }}>{overview.deployment_profile}</div>
          <div className="kpi-sub">As set on this server</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Formal Verifier <CheckCircle2 size={14} /></div>
          <div className="kpi-value mono" style={{ fontSize: 18 }}>{cc.smt_z3_available ? "Z3 QF_LIA" : "4-Dep Lattice"}</div>
          <div className="kpi-sub">{cc.smt_z3_available ? "Rules are also proven with the Z3 solver" : "Rules are worked out exactly, without a solver"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Key Custody <KeyRound size={14} /></div>
          <div className="kpi-value mono" style={{ fontSize: 18 }}>
            {cc.gcp_kms_configured
              ? (cc.gcp_pqc_hybrid_active ? "GCP KMS PQC Hybrid" : "Google Cloud KMS")
              : cc.azure_key_vault_configured
                ? "Azure Key Vault"
                : "Local Signer"}
          </div>
          <div className="kpi-sub">
            {cc.gcp_kms_configured
              ? (cc.gcp_pqc_hybrid_active
                ? "Ed25519 + FIPS 204 ML-DSA-65 stay inside Cloud KMS"
                : "The signing key stays inside Google Cloud KMS")
              : cc.azure_key_vault_configured
                ? "The signing key stays in the vault"
                : "The signing key is on this server"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Durable Persistence <Database size={14} /></div>
          <div className="kpi-value mono" style={{ fontSize: 18 }}>
            {cc.gcp_worm_bucket_configured
              ? "GCS 5-Yr WORM"
              : cc.persistent_storage_active
                ? "On disk"
                : "In memory"}
          </div>
          <div className="kpi-sub">
            {cc.gcp_worm_bucket_configured
              ? "Sealed bundles mirror write-once to Cloud Storage WORM"
              : cc.persistent_storage_active
                ? "Cases survive a restart"
                : "Cases are gone when the server stops"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Untrusted Proposer <Sparkles size={14} /></div>
          <div className="kpi-value mono" style={{ fontSize: 18 }}>
            {cc.vertex_gemini_configured
              ? (cc.vertex_gemini_model ?? "gemini-3-flash-preview")
              : cc.azure_openai_configured
                ? cc.azure_openai_deployment
                : "None"}
          </div>
          <div className="kpi-sub">
            {cc.vertex_gemini_configured || cc.azure_openai_configured
              ? "Writes drafts; ARGUS checks them"
              : "Drafts are built from the records alone"}
          </div>
        </div>
      </div>
    </div>
  );
}
