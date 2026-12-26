import { Component, type ErrorInfo, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  FileCheck2,
  FolderKanban,
  KeyRound,
  Moon,
  Network,
  OctagonX,
  Search,
  Shield,
  ShieldCheck,
  Sparkles,
  Sun,
  Upload,
} from "lucide-react";
import {
  declareIncident,
  fetchWorkbenchCase,
  fetchWorkbenchOverview,
  getSessionAuth,
  resumeEmergencyHalt,
  setSessionAuth,
  triggerEmergencyHalt,
  uploadBundleZip,
} from "./api/client";
import { AlertQueueWorkspace } from "./components/AlertQueueWorkspace";
import { CommandPalette } from "./components/CommandPalette";
import { GraphForensicsCanvas } from "./components/GraphForensicsCanvas";
import { InvestigationStudioWorkspace } from "./components/InvestigationStudioWorkspace";
import { ObservatoryWorkspace, vaultKeyOf } from "./components/ObservatoryWorkspace";
import { SarProofWorkbench } from "./components/SarProofWorkbench";
import type { IncidentSeverity, WorkbenchCaseResponse, WorkbenchOverviewResponse, WorkspaceId } from "./types/argus";

const WORKSPACE_TITLES: Record<WorkspaceId, string> = {
  queue: "Alert Queue & 30-Day BSA Triage (pi_QUEUE)",
  graph: "Interactive Multi-Hop Graph Forensics Canvas",
  studio: "Autonomous AI -> Z3 Investigation Studio",
  sar: "Tri-Pane Defractor SAR & MLRO Sign-Off Workbench",
  observatory: "Incidents and server health",
};

interface ErrorBoundaryState {
  errorMessage: string | null;
}

class WorkspaceErrorBoundary extends Component<
  { children: ReactNode; onReset: () => void },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { errorMessage: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { errorMessage: error.message || "Unexpected rendering error" };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Bounded fail-safe error boundary prevents blank-screen unmount
  }

  render() {
    if (this.state.errorMessage) {
      return (
        <div className="panel-card" style={{ padding: 24, maxWidth: 680 }}>
          <h2 className="panel-title" style={{ color: "var(--fail-ink)", marginBottom: 8 }}>
            Workbench Workspace Recovery
          </h2>
          <p className="mono" style={{ fontSize: 12, color: "var(--ink-secondary)", marginBottom: 14 }}>
            {this.state.errorMessage}
          </p>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              this.setState({ errorMessage: null });
              this.props.onReset();
            }}
          >
            Go back to the sample case
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

interface ConsoleProps {
  firstOverview: WorkbenchOverviewResponse;
  firstCase: WorkbenchCaseResponse;
}

/** The operator's console. It is only shown with a running server, and shows only what that server sent. */
export function Console({ firstOverview, firstCase }: ConsoleProps) {
  const [workspace, setWorkspace] = useState<WorkspaceId>("graph");
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [overview, setOverview] = useState<WorkbenchOverviewResponse>(firstOverview);
  const [activeTargetId, setActiveTargetId] = useState<string>("demo");
  const [activeCase, setActiveCase] = useState<WorkbenchCaseResponse>(firstCase);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [loadProblem, setLoadProblem] = useState<string | null>(null);
  const [haltBusy, setHaltBusy] = useState(false);
  const [haltError, setHaltError] = useState<string | null>(null);
  const [resumeOpen, setResumeOpen] = useState(false);
  const [resumeConfirmId, setResumeConfirmId] = useState("");
  const [resumeReason, setResumeReason] = useState("");
  const [authPanelOpen, setAuthPanelOpen] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [operatorIdInput, setOperatorIdInput] = useState(getSessionAuth().operatorId);
  const [hasSessionToken, setHasSessionToken] = useState(getSessionAuth().hasToken);
  const [maydayOpen, setMaydayOpen] = useState(false);
  const [maydaySeverity, setMaydaySeverity] = useState<IncidentSeverity>("SEV-1");
  const [maydaySymptom, setMaydaySymptom] = useState("");
  const [maydayHarmed, setMaydayHarmed] = useState("Affected customers and pending SAR subjects");
  const [maydayStopMutations, setMaydayStopMutations] = useState(true);
  const [maydayBanner, setMaydayBanner] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const emergencyHaltActive = Boolean(overview.posture?.emergency_halt_active);
  const emergencyHaltId =
    typeof overview.posture?.emergency_halt_id === "string" ? overview.posture.emergency_halt_id : null;
  const emergencyHaltReason =
    typeof overview.posture?.emergency_halt_reason === "string" ? overview.posture.emergency_halt_reason : null;
  const safeguardsPassed = Number(overview.posture?.safeguards_passed ?? 0);
  const safeguardsTotal = Number(overview.posture?.safeguards_total ?? 0); // 0: not tested since the server started
  const safeguardsFailed = safeguardsTotal > 0 && safeguardsPassed < safeguardsTotal;
  const activeIncidentCount = Number(overview.posture?.active_incident_count ?? 0);
  const vaultKeyAdvice = vaultKeyOf(overview)?.remediation_hint ?? null; // set when losing this machine would lose the key

  const loadOverview = useCallback(async () => {
    try {
      setOverview(await fetchWorkbenchOverview());
      setLoadProblem(null);
    } catch (err) {
      setLoadProblem(`The server did not answer, so what you see may be old. ${err instanceof Error ? err.message : ""}`.trim());
    }
  }, []);

  const loadCase = useCallback(async (targetId: string) => {
    try {
      const loaded = await fetchWorkbenchCase(targetId);
      setActiveCase(loaded);
      setActiveTargetId(targetId);
      setLoadProblem(null);
    } catch (err) {
      setLoadProblem(`This case could not be opened: ${err instanceof Error ? err.message : "no answer from the server"}. The one below is still the last one.`);
    }
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      } else if (e.key === "Escape") {
        setPaletteOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const handleSelectCase = useCallback(
    (targetId: string, nextWs?: WorkspaceId) => {
      void loadCase(targetId);
      if (nextWs) setWorkspace(nextWs);
    },
    [loadCase],
  );

  const handleCaseCreated = useCallback(
    async (bundleId: string, nextWs: WorkspaceId) => {
      await loadOverview();
      await loadCase(bundleId);
      setWorkspace(nextWs);
    },
    [loadOverview, loadCase],
  );

  async function handleEmergencyHaltClick() {
    if (haltBusy) return;
    setHaltBusy(true);
    setHaltError(null);
    try {
      await triggerEmergencyHalt({
        operator_id: operatorIdInput.trim() || "mlro-workbench-operator",
        reason: "Operator triggered 1-click Vital Emergency Halt from Workbench topbar.",
      });
      await loadOverview();
    } catch (err) {
      setHaltError(err instanceof Error ? err.message : "Failed to trigger Emergency Halt");
    } finally {
      setHaltBusy(false);
    }
  }

  async function handleMaydayDeclareSubmit() {
    if (haltBusy || maydaySymptom.trim().length < 8) return;
    setHaltBusy(true);
    setHaltError(null);
    try {
      const rec = await declareIncident({
        severity: maydaySeverity,
        symptom_summary: maydaySymptom.trim(),
        harmed_population: maydayHarmed.trim() || "Affected customers",
        declared_by: operatorIdInput.trim() || "oncall-responder",
        stop_mutations: maydayStopMutations,
      });
      setMaydayBanner(`Incident ${rec.incident_id} declared (${rec.severity}) — harm containment active.`);
      setMaydayOpen(false);
      setMaydaySymptom("");
      await loadOverview();
      setWorkspace("observatory");
    } catch (err) {
      setHaltError(err instanceof Error ? err.message : "Failed to declare incident");
    } finally {
      setHaltBusy(false);
    }
  }

  function handleSaveSessionAuth() {
    setSessionAuth(tokenInput, operatorIdInput);
    setHasSessionToken(getSessionAuth().hasToken);
    setTokenInput("");
    setAuthPanelOpen(false);
    void loadOverview();
  }

  function handleClearSessionAuth() {
    setSessionAuth(null, operatorIdInput);
    setHasSessionToken(false);
    setTokenInput("");
    void loadOverview();
  }

  async function handleEmergencyResumeSubmit() {
    if (haltBusy) return;
    setHaltBusy(true);
    setHaltError(null);
    try {
      await resumeEmergencyHalt({
        confirm_halt_id: resumeConfirmId.trim(),
        reason: resumeReason.trim(),
        operator_id: operatorIdInput.trim() || "mlro-workbench-operator",
      });
      setResumeOpen(false);
      setResumeConfirmId("");
      setResumeReason("");
      await loadOverview();
    } catch (err) {
      setHaltError(err instanceof Error ? err.message : "Failed to resume Emergency Halt");
    } finally {
      setHaltBusy(false);
    }
  }

  async function handleZipUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadStatus("Auditing .zip via 7-Morphism kernel...");
    try {
      const res = await uploadBundleZip(file);
      setUploadStatus(`Audited ${file.name} -> ${res.verdict}`);
      await handleCaseCreated(res.target_id, "sar");
    } catch (err) {
      setUploadStatus(err instanceof Error ? err.message : "Failed to verify .zip bundle");
    } finally {
      e.target.value = "";
    }
  }

  return (
    <div className="app-shell">
      {/* Persistent Left Enterprise Navigation Rail */}
      <aside className="sidebar" aria-label="Primary workbench navigation">
        <div className="brand-lockup">
          <div className="brand-mark">
            <Shield size={18} />
          </div>
          <div>
            <div className="brand-title">ARGUS Forensics</div>
            <div className="brand-sub">Operator console</div>
          </div>
        </div>

        <button type="button" className="cmd-trigger" onClick={() => setPaletteOpen(true)}>
          <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Search size={13} /> Search cases &amp; tools...
          </span>
          <span className="kbd-chip">Ctrl K</span>
        </button>

        <div>
          <div className="nav-group-label">Workspaces</div>
          <nav className="nav-list">
            <button
              type="button"
              className={`nav-btn ${workspace === "queue" ? "is-active" : ""}`}
              onClick={() => setWorkspace("queue")}
            >
              <FolderKanban size={15} /> Alert Queue (pi_QUEUE)
            </button>
            <button
              type="button"
              className={`nav-btn ${workspace === "graph" ? "is-active" : ""}`}
              onClick={() => setWorkspace("graph")}
            >
              <Network size={15} /> Graph Forensics
            </button>
            <button
              type="button"
              className={`nav-btn ${workspace === "studio" ? "is-active" : ""}`}
              onClick={() => setWorkspace("studio")}
            >
              <Sparkles size={15} /> AI -&gt; Z3 Studio
            </button>
            <button
              type="button"
              className={`nav-btn ${workspace === "sar" ? "is-active" : ""}`}
              onClick={() => setWorkspace("sar")}
            >
              <FileCheck2 size={15} /> SAR Proof Workbench
            </button>
            <button
              type="button"
              className={`nav-btn ${workspace === "observatory" ? "is-active" : ""}`}
              onClick={() => setWorkspace("observatory")}
            >
              <Activity size={15} /> Incidents &amp; Observatory
            </button>
          </nav>
        </div>

        <div>
          <div className="nav-group-label">Active Sealed Cases ({overview.cases.length})</div>
          <div className="case-rail-list">
            {overview.cases.slice(0, 6).map((c) => (
              <button
                key={c.target_id}
                type="button"
                className={`case-rail-item ${activeTargetId === c.target_id ? "is-selected" : ""}`}
                onClick={() => handleSelectCase(c.target_id)}
              >
                <div style={{ fontSize: 12, fontWeight: 700 }}>{c.case_id}</div>
                <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-secondary)" }}>
                  {c.verdict}
                </div>
              </button>
            ))}
          </div>
        </div>

        <div className="sidebar-footer">
          <input
            ref={fileInputRef}
            type="file"
            accept=".zip"
            style={{ display: "none" }}
            onChange={(e) => void handleZipUpload(e)}
          />
          <button
            type="button"
            className="btn"
            onClick={() => fileInputRef.current?.click()}
            style={{ width: "100%" }}
          >
            <Upload size={14} /> Verify Sealed .zip Bundle
          </button>
          {uploadStatus && (
            <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-secondary)" }}>
              {uploadStatus}
            </div>
          )}
          <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-muted)", display: "flex", justifyContent: "space-between" }}>
            <span>Profile: {overview.deployment_profile}</span>
            <span>v{String(overview.posture?.version ?? "?")}</span>
          </div>
        </div>
      </aside>

      {/* Main Content Stage */}
      <div className="main-stage">
        <header className="topbar">
          <div className="topbar-left">
            <h1 className="workspace-heading">{WORKSPACE_TITLES[workspace]}</h1>
            <span className="badge-neutral">
              {overview.cloud_capabilities.smt_z3_available ? "Z3 QF_LIA Active" : "4-Dep Exact Lattice"}
            </span>
          </div>
          <div className="topbar-right">
            <span className={`badge-neutral ${emergencyHaltActive || safeguardsFailed ? "badge-fail" : safeguardsTotal > 0 ? "badge-ok" : ""}`}>
              {emergencyHaltActive ? (
                <>
                  <OctagonX size={12} /> HALT ACTIVE
                </>
              ) : safeguardsTotal === 0 ? (
                <>Safeguards: not tested yet</>
              ) : (
                <>
                  {safeguardsFailed ? <OctagonX size={12} /> : <ShieldCheck size={12} />} {safeguardsPassed} of {safeguardsTotal} safeguards hold
                </>
              )}
            </span>
            {activeIncidentCount > 0 && (
              <button
                type="button"
                className="badge-neutral badge-fail"
                style={{ cursor: "pointer" }}
                onClick={() => setWorkspace("observatory")}
              >
                <AlertTriangle size={12} /> {activeIncidentCount} Active Incident{activeIncidentCount === 1 ? "" : "s"}
              </button>
            )}
            {vaultKeyAdvice && (
              <span
                className="badge-neutral badge-warn"
                title={vaultKeyAdvice}
              >
                The vault key has no copy elsewhere
              </span>
            )}
            <button
              type="button"
              className="btn"
              onClick={() => {
                setHaltError(null);
                setMaydayOpen((v) => !v);
              }}
              style={{ borderColor: "var(--warn-border, var(--fail-border))", color: "var(--fail-ink)" }}
              title="Blame-free Mayday: declare an incident by observed harm in <2s without knowing root cause"
            >
              <AlertTriangle size={14} /> Declare Incident
            </button>
            {!emergencyHaltActive && (
              <button
                type="button"
                className="btn"
                disabled={haltBusy}
                onClick={() => void handleEmergencyHaltClick()}
                style={{ borderColor: "var(--fail-border)", color: "var(--fail-ink)" }}
                title="Immediately freeze all autonomous LLM runs, sealing, disclosure, vault, and MCP writes (Lane-0)"
              >
                <OctagonX size={14} /> {haltBusy ? "Halting..." : "Emergency Halt"}
              </button>
            )}
            {emergencyHaltActive && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={haltBusy}
                onClick={() => {
                  setHaltError(null);
                  setResumeOpen((v) => !v);
                }}
              >
                Resume System...
              </button>
            )}
            <button
              type="button"
              className="btn"
              onClick={() => setAuthPanelOpen((v) => !v)}
              title="Load Bearer token in tab RAM only (never written to localStorage or cookies)"
            >
              <KeyRound size={14} /> {hasSessionToken ? "Session Auth: RAM" : "Role Token"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              aria-label="Toggle Obsidian Slate dark or Archival Paper light theme"
            >
              {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
              {theme === "dark" ? "Archival Light" : "Obsidian Dark"}
            </button>
          </div>
        </header>

        {authPanelOpen && (
          <div
            style={{
              padding: "10px 20px",
              borderBottom: "1px solid var(--border-subtle)",
              background: "var(--surface-elevated)",
              display: "grid",
              gridTemplateColumns: "1fr 1.6fr auto auto",
              gap: 8,
              alignItems: "end",
            }}
          >
            <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
              <span className="kpi-label">Operator ID (logged on halt / incident events)</span>
              <input
                className="input mono"
                value={operatorIdInput}
                onChange={(e) => setOperatorIdInput(e.target.value)}
                placeholder="oncall-responder"
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
              <span className="kpi-label">Role Bearer Token (Tab RAM Only · Zero Disk/Storage Persistence)</span>
              <input
                className="input mono"
                type="password"
                autoComplete="off"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder={hasSessionToken ? "Token loaded in RAM (enter new token to replace)" : "Paste Bearer token..."}
              />
            </label>
            <button type="button" className="btn btn-primary" onClick={handleSaveSessionAuth}>
              Apply in RAM
            </button>
            <button type="button" className="btn" onClick={handleClearSessionAuth}>
              Wipe RAM
            </button>
          </div>
        )}

        {maydayOpen && (
          <div
            style={{
              padding: "12px 20px",
              borderBottom: "1px solid var(--fail-border)",
              background: "rgba(220, 38, 38, 0.08)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="mono" style={{ fontSize: 12, fontWeight: 700, color: "var(--fail-ink)" }}>
                BLAME-FREE MAYDAY DECLARATION — Declare by observed harm in &lt;2s (root cause NOT required)
              </span>
              <label className="mono" style={{ fontSize: 11.5, display: "flex", alignItems: "center", gap: 6 }}>
                <input
                  type="checkbox"
                  checked={maydayStopMutations}
                  onChange={(e) => setMaydayStopMutations(e.target.checked)}
                />
                Immediately latch Emergency Halt &amp; preserve evidence
              </label>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "120px 2fr 1.2fr auto", gap: 8, alignItems: "end" }}>
              <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                <span className="kpi-label">Severity</span>
                <select
                  className="input mono"
                  value={maydaySeverity}
                  onChange={(e) => setMaydaySeverity(e.target.value as IncidentSeverity)}
                >
                  <option value="SEV-1">SEV-1 (People Harmed)</option>
                  <option value="SEV-2">SEV-2 (SLA / Integrity)</option>
                  <option value="SEV-3">SEV-3 (Near Miss)</option>
                </select>
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                <span className="kpi-label">Observed Harm Symptom (&gt;= 8 chars)</span>
                <input
                  className="input"
                  value={maydaySymptom}
                  onChange={(e) => setMaydaySymptom(e.target.value)}
                  placeholder="e.g. Suspected wrong Party 33 subject or unauthorized disclosure attempt"
                />
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                <span className="kpi-label">Who Is Harmed</span>
                <input
                  className="input"
                  value={maydayHarmed}
                  onChange={(e) => setMaydayHarmed(e.target.value)}
                  placeholder="Innocent counterparties / customers"
                />
              </label>
              <button
                type="button"
                className="btn btn-primary"
                disabled={haltBusy || maydaySymptom.trim().length < 8}
                onClick={() => void handleMaydayDeclareSubmit()}
              >
                {haltBusy ? "Declaring..." : "Declare & Contain"}
              </button>
            </div>
          </div>
        )}

        {maydayBanner && (
          <div
            style={{
              padding: "8px 20px",
              borderBottom: "1px solid var(--border-subtle)",
              background: "var(--surface-elevated)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <span className="mono" style={{ fontSize: 12, color: "var(--ok-ink)" }}>{maydayBanner}</span>
            <button type="button" className="btn" onClick={() => setMaydayBanner(null)}>Dismiss</button>
          </div>
        )}

        {(emergencyHaltActive || haltError) && (
          <div
            style={{
              padding: "10px 20px",
              borderBottom: "1px solid var(--fail-border)",
              background: "rgba(220, 38, 38, 0.12)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
              <span className="mono" style={{ fontSize: 12, fontWeight: 700, color: "var(--fail-ink)" }}>
                {emergencyHaltActive
                  ? `VITAL EMERGENCY HALT ACTIVE (${emergencyHaltId ?? "latched"}): ${emergencyHaltReason ?? "System frozen fail-closed"} — Mutating/LLM/MCP/Vault routes return HTTP 503; read-only verification remains active.`
                  : haltError}
              </span>
              {haltError && emergencyHaltActive && (
                <span className="mono" style={{ fontSize: 11.5, color: "var(--fail-ink)" }}>
                  {haltError}
                </span>
              )}
            </div>
            {resumeOpen && emergencyHaltActive && (
              <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr auto", gap: 8, alignItems: "end" }}>
                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="kpi-label">Type Active Halt ID ({emergencyHaltId ?? "halt-..."})</span>
                  <input
                    className="input mono"
                    placeholder={emergencyHaltId ?? "halt-..."}
                    value={resumeConfirmId}
                    onChange={(e) => setResumeConfirmId(e.target.value)}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <span className="kpi-label">Substantive Resume Rationale (&gt;= 16 chars, &gt;= 3 words)</span>
                  <input
                    className="input"
                    placeholder="Root cause resolved and safeguard self-test verified healthy"
                    value={resumeReason}
                    onChange={(e) => setResumeReason(e.target.value)}
                  />
                </label>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={haltBusy || !resumeConfirmId.trim() || resumeReason.trim().length < 16}
                  onClick={() => void handleEmergencyResumeSubmit()}
                >
                  Confirm Two-Factor Resume
                </button>
              </div>
            )}
          </div>
        )}

        {loadProblem && (
          <div role="alert" style={{ padding: "10px 20px", borderBottom: "1px solid var(--warn-border)", background: "var(--warn-surface, var(--surface-elevated))", color: "var(--warn-ink)", fontSize: 13 }}>
            {loadProblem}
          </div>
        )}

        <main className="workspace-body">
          <WorkspaceErrorBoundary
            key={`${workspace}:${activeTargetId}`}
            onReset={() => handleSelectCase("demo", "graph")}
          >
            {workspace === "queue" && (
              <AlertQueueWorkspace
                overview={overview}
                onSelectCase={handleSelectCase}
                onRefreshOverview={loadOverview}
              />
            )}
            {workspace === "graph" && (
              <GraphForensicsCanvas
                caseData={activeCase}
                onOpenSarWorkbench={() => setWorkspace("sar")}
              />
            )}
            {workspace === "studio" && (
              <InvestigationStudioWorkspace
                overview={overview}
                onCaseCreated={handleCaseCreated}
              />
            )}
            {workspace === "sar" && <SarProofWorkbench caseData={activeCase} />}
            {workspace === "observatory" && (
              <ObservatoryWorkspace
                overview={overview}
                operatorId={operatorIdInput}
                onRefreshOverview={loadOverview}
              />
            )}
          </WorkspaceErrorBoundary>
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        cases={overview.cases}
        onNavigate={setWorkspace}
        onSelectCase={handleSelectCase}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onOpenDeclareIncident={() => setMaydayOpen(true)}
        onOpenAuthPanel={() => setAuthPanelOpen(true)}
      />
    </div>
  );
}
