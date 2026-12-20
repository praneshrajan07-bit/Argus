import { useEffect, useMemo, useState } from "react";
import { Command, FileCheck2, FolderKanban, Network, Search, ShieldCheck, Sparkles } from "lucide-react";
import type { OverviewCaseEntry, WorkspaceId } from "../types/argus";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  cases: OverviewCaseEntry[];
  onNavigate: (ws: WorkspaceId) => void;
  onSelectCase: (targetId: string, ws?: WorkspaceId) => void;
  onToggleTheme: () => void;
}

interface PaletteEntry {
  id: string;
  title: string;
  subtitle: string;
  group: string;
  action: () => void;
}

export function CommandPalette({
  open,
  onClose,
  cases,
  onNavigate,
  onSelectCase,
  onToggleTheme,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (!open) setQuery("");
  }, [open]);

  const entries = useMemo<PaletteEntry[]>(() => {
    const base: PaletteEntry[] = [
      {
        id: "ws-queue",
        title: "Alert Queue & 30-Day BSA Triage (pi_QUEUE)",
        subtitle: "Population alert inbox, SLA clocks & FinCEN FAQ-4 zero-token clearance",
        group: "Workspaces",
        action: () => onNavigate("queue"),
      },
      {
        id: "ws-graph",
        title: "Interactive Multi-Hop Graph Forensics Canvas",
        subtitle: "Pan/zoom money-flow topology, UBO ownership & chronological timeline scrubber",
        group: "Workspaces",
        action: () => onNavigate("graph"),
      },
      {
        id: "ws-studio",
        title: "Live Autonomous AI -> Z3 Investigation Studio",
        subtitle: "Run Azure AI Foundry (gpt-4.1-mini) or Deterministic ClaimIR against Z3 QF_LIA",
        group: "Workspaces",
        action: () => onNavigate("studio"),
      },
      {
        id: "ws-sar",
        title: "Tri-Pane Defractor SAR & MLRO Sign-Off Workbench",
        subtitle: "Click-to-source 5W+H proof spans, TypedHoles, SoD guard & 9-Domain WebCrypto",
        group: "Workspaces",
        action: () => onNavigate("sar"),
      },
      {
        id: "ws-obs",
        title: "Canary Precision & $100 Azure FinOps Observatory",
        subtitle: "80-case FP=0/FN=0 matrix, cloud posture & <=$95 Azure credit guardrails",
        group: "Workspaces",
        action: () => onNavigate("observatory"),
      },
      {
        id: "act-theme",
        title: "Toggle Obsidian Slate Dark / Archival Paper Light Theme",
        subtitle: "WCAG 2.2 AAA perceptual polarity switch",
        group: "Actions",
        action: onToggleTheme,
      },
    ];
    for (const c of cases) {
      base.push({
        id: `case-${c.target_id}`,
        title: `${c.case_id} — ${c.label}`,
        subtitle: `${c.verdict} · ${c.disposition} · rev ${c.revision_number}`,
        group: "Sealed Cases",
        action: () => onSelectCase(c.target_id, "graph"),
      });
    }
    return base;
  }, [cases, onNavigate, onSelectCase, onToggleTheme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.title.toLowerCase().includes(q) ||
        e.subtitle.toLowerCase().includes(q) ||
        e.group.toLowerCase().includes(q),
    );
  }, [entries, query]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Global Forensic Command Palette" onClick={onClose}>
      <div className="cmd-modal" onClick={(e) => e.stopPropagation()}>
        <div className="cmd-input-row">
          <Search size={16} color="var(--ink-muted)" />
          <input
            autoFocus
            className="cmd-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to workspace, sealed case, entity, or action..."
          />
          <span className="kbd-chip">ESC</span>
        </div>
        <div className="cmd-results">
          {filtered.length === 0 ? (
            <div style={{ padding: "18px 12px", color: "var(--ink-muted)", fontSize: 13 }}>
              No matching cases or commands for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            filtered.map((item) => (
              <button
                key={item.id}
                type="button"
                className="cmd-item"
                onClick={() => {
                  item.action();
                  onClose();
                }}
              >
                <span style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  {item.group === "Sealed Cases" ? (
                    <FileCheck2 size={15} color="var(--accent-ink)" />
                  ) : item.id === "ws-graph" ? (
                    <Network size={15} color="var(--accent-ink)" />
                  ) : item.id === "ws-studio" ? (
                    <Sparkles size={15} color="var(--accent-ink)" />
                  ) : item.id === "ws-queue" ? (
                    <FolderKanban size={15} color="var(--accent-ink)" />
                  ) : item.id === "ws-obs" ? (
                    <ShieldCheck size={15} color="var(--accent-ink)" />
                  ) : (
                    <Command size={15} color="var(--ink-muted)" />
                  )}
                  <span>
                    <div style={{ fontWeight: 600 }}>{item.title}</div>
                    <div style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>{item.subtitle}</div>
                  </span>
                </span>
                <span className="kbd-chip">{item.group}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
