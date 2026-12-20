import { Component, type ErrorInfo, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  FileCheck2,
  FolderKanban,
  Moon,
  Network,
  Search,
  Shield,
  Sparkles,
  Sun,
  Upload,
} from "lucide-react";
import { fetchWorkbenchCase, fetchWorkbenchOverview, uploadBundleZip } from "./api/client";
import { AlertQueueWorkspace } from "./components/AlertQueueWorkspace";
import { CommandPalette } from "./components/CommandPalette";
import { GraphForensicsCanvas } from "./components/GraphForensicsCanvas";
import { InvestigationStudioWorkspace } from "./components/InvestigationStudioWorkspace";
import { ObservatoryWorkspace } from "./components/ObservatoryWorkspace";
import { SarProofWorkbench } from "./components/SarProofWorkbench";
import { FALLBACK_CASES, FALLBACK_OVERVIEW } from "./data/showcaseFallback";
import type { WorkbenchCaseResponse, WorkbenchOverviewResponse, WorkspaceId } from "./types/argus";

const WORKSPACE_TITLES: Record<WorkspaceId, string> = {
  queue: "Alert Queue & 30-Day BSA Triage (pi_QUEUE)",
  graph: "Interactive Multi-Hop Graph Forensics Canvas",
  studio: "Autonomous AI -> Z3 Investigation Studio",
  sar: "Tri-Pane Defractor SAR & MLRO Sign-Off Workbench",
  observatory: "Canary Precision & $100 Azure FinOps Observatory",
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
            Reset to Verified Demo Case
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export function App() {
  const [workspace, setWorkspace] = useState<WorkspaceId>("graph");
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [overview, setOverview] = useState<WorkbenchOverviewResponse>(FALLBACK_OVERVIEW);
  const [isLiveBackend, setIsLiveBackend] = useState(false);
  const [activeTargetId, setActiveTargetId] = useState<string>("demo");
  const [activeCase, setActiveCase] = useState<WorkbenchCaseResponse>(FALLBACK_CASES.demo);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadOverview = useCallback(async () => {
    const res = await fetchWorkbenchOverview();
    setOverview(res.data);
    setIsLiveBackend(res.isLiveBackend);
  }, []);

  const loadCase = useCallback(async (targetId: string) => {
    setActiveTargetId(targetId);
    const res = await fetchWorkbenchCase(targetId);
    setActiveCase(res.data);
  }, []);

  useEffect(() => {
    void loadOverview();
    void loadCase("demo");
  }, [loadOverview, loadCase]);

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
            <div className="brand-sub">7-Morphism AML Firewall v3.0</div>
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
              <Activity size={15} /> Canary &amp; $100 FinOps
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
            disabled={!isLiveBackend}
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
            <span>{isLiveBackend ? "LIVE" : "STATIC"}</span>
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
            <span className={`badge-neutral ${isLiveBackend ? "badge-ok" : "badge-warn"}`}>
              {isLiveBackend ? "Connected: /v1/workbench" : "Static SWA Showcase"}
            </span>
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

        <main className="workspace-body">
          <WorkspaceErrorBoundary
            key={`${workspace}:${activeTargetId}`}
            onReset={() => handleSelectCase("demo", "graph")}
          >
            {workspace === "queue" && (
              <AlertQueueWorkspace
                overview={overview}
                isLiveBackend={isLiveBackend}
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
                isLiveBackend={isLiveBackend}
                onCaseCreated={handleCaseCreated}
              />
            )}
            {workspace === "sar" && <SarProofWorkbench caseData={activeCase} />}
            {workspace === "observatory" && (
              <ObservatoryWorkspace overview={overview} isLiveBackend={isLiveBackend} />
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
      />
    </div>
  );
}
