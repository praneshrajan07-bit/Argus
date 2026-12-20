import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Clock,
  Maximize2,
  ShieldAlert,
  ShieldCheck,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import type { GraphEdge, GraphNode, WorkbenchCaseResponse } from "../types/argus";

interface GraphForensicsCanvasProps {
  caseData: WorkbenchCaseResponse;
  onOpenSarWorkbench: () => void;
}

export function GraphForensicsCanvas({ caseData, onOpenSarWorkbench }: GraphForensicsCanvasProps) {
  const { graph, view_model: vm } = caseData;

  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [draggingCanvas, setDraggingCanvas] = useState<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const [nodeOffsets, setNodeOffsets] = useState<Record<string, { x: number; y: number }>>({});
  const [draggingNode, setDraggingNode] = useState<{ id: string; startX: number; startY: number; origX: number; origY: number } | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [edgeFilter, setEdgeFilter] = useState<"ALL" | "CITED" | "INELIGIBLE">("ALL");
  const [timelineCutoff, setTimelineCutoff] = useState<number>(Math.max(1, graph.timeline.length));
  const svgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const handleWheel = (e: WheelEvent) => {
      e.preventDefault();
      const delta = e.deltaY < 0 ? 0.1 : -0.1;
      setZoom((z) => Math.max(0.5, Math.min(2.1, +(z + delta).toFixed(2))));
    };
    svg.addEventListener("wheel", handleWheel, { passive: false });
    return () => svg.removeEventListener("wheel", handleWheel);
  }, []);

  useEffect(() => {
    setNodeOffsets({});
    setSelectedNodeId(graph.nodes[0]?.id ?? null);
    setSelectedEdgeId(null);
    setTimelineCutoff(Math.max(1, graph.timeline.length));
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }, [caseData.target_id, graph.nodes, graph.timeline.length]);

  const activeTxIds = useMemo(() => {
    const slice = graph.timeline.slice(0, timelineCutoff);
    return new Set(slice.map((t) => t.tx_id));
  }, [graph.timeline, timelineCutoff]);

  const visibleEdges = useMemo(() => {
    return graph.edges.filter((e) => {
      if (graph.timeline.length > 0 && !activeTxIds.has(e.id)) return false;
      if (edgeFilter === "CITED") return e.cited;
      if (edgeFilter === "INELIGIBLE") return !e.eligible;
      return true;
    });
  }, [graph.edges, graph.timeline.length, activeTxIds, edgeFilter]);

  const nodePositions = useMemo(() => {
    const pos: Record<string, { x: number; y: number }> = {};
    for (const n of graph.nodes) {
      const off = nodeOffsets[n.id];
      pos[n.id] = { x: off ? off.x : n.x, y: off ? off.y : n.y };
    }
    return pos;
  }, [graph.nodes, nodeOffsets]);

  const selectedNode: GraphNode | undefined = graph.nodes.find((n) => n.id === selectedNodeId);
  const selectedEdge: GraphEdge | undefined = graph.edges.find((e) => e.id === selectedEdgeId);

  const maxAmount = useMemo(() => {
    let maxVal = 10000;
    for (const e of graph.edges) {
      const v = Number(e.net_amount.replace(/,/g, ""));
      if (Number.isFinite(v) && v > maxVal) maxVal = v;
    }
    return maxVal;
  }, [graph.edges]);

  const edgeGroupIndex = useMemo(() => {
    const counts: Record<string, number> = {};
    const offsets: Record<string, number> = {};
    for (const e of visibleEdges) {
      const pair = `${e.source}->${e.target}`;
      const idx = counts[pair] ?? 0;
      counts[pair] = idx + 1;
      offsets[e.id] = idx;
    }
    return { counts, offsets };
  }, [visibleEdges]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Verdict & Morphism Summary Strip */}
      <div className="panel-card">
        <div className="panel-header" style={{ flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <span className={`verdict-pill verdict-${vm.verdict}`}>
              {vm.verdict === "VERIFIED_MLRO_APPROVED" ? (
                <ShieldCheck size={14} />
              ) : vm.verdict === "TAMPERED_OR_FAILED" ? (
                <ShieldAlert size={14} />
              ) : (
                <AlertTriangle size={14} />
              )}
              {vm.verdict_token}
            </span>
            <span className="mono" style={{ fontSize: 12, color: "var(--ink-secondary)" }}>
              {vm.panel_crypto_cose.case_id} · rev {vm.panel_crypto_cose.revision_number} · {vm.panel_crypto_cose.disposition}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <button type="button" className="btn btn-primary" onClick={onOpenSarWorkbench}>
              Open Tri-Pane SAR &amp; Proof Studio <ArrowRight size={14} />
            </button>
          </div>
        </div>
      </div>

      {/* Main Interactive Graph Canvas + Right Forensic Inspector */}
      <div className="graph-workbench-grid">
        <div className="graph-canvas-wrap">
          <div className="graph-toolbar">
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <span style={{ fontSize: 12, fontWeight: 700, marginRight: 6 }}>Money-Flow &amp; UBO Topology</span>
              {(["ALL", "CITED", "INELIGIBLE"] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  className={`btn ${edgeFilter === mode ? "btn-primary" : ""}`}
                  style={{ padding: "4px 9px", fontSize: 11 }}
                  onClick={() => setEdgeFilter(mode)}
                >
                  {mode}
                </button>
              ))}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <span className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
                {graph.nodes.length} accounts · {visibleEdges.length}/{graph.edges.length} legs
              </span>
              <button type="button" className="btn" aria-label="Zoom out" onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.15).toFixed(2)))}>
                <ZoomOut size={14} />
              </button>
              <span className="mono" style={{ fontSize: 11, minWidth: 38, textAlign: "center" }}>
                {Math.round(zoom * 100)}%
              </span>
              <button type="button" className="btn" aria-label="Zoom in" onClick={() => setZoom((z) => Math.min(2.0, +(z + 0.15).toFixed(2)))}>
                <ZoomIn size={14} />
              </button>
              <button
                type="button"
                className="btn"
                aria-label="Reset graph viewport"
                onClick={() => {
                  setZoom(1);
                  setPan({ x: 0, y: 0 });
                  setNodeOffsets({});
                }}
              >
                <Maximize2 size={14} />
              </button>
            </div>
          </div>

          <svg
            ref={svgRef}
            className="graph-svg-stage"
            viewBox="0 0 920 420"
            onMouseDown={(e) => {
              if ((e.target as Element).tagName === "svg") {
                setDraggingCanvas({ startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y });
              }
            }}
            onMouseMove={(e) => {
              if (draggingNode) {
                const dx = (e.clientX - draggingNode.startX) / zoom;
                const dy = (e.clientY - draggingNode.startY) / zoom;
                setNodeOffsets((prev) => ({
                  ...prev,
                  [draggingNode.id]: { x: draggingNode.origX + dx, y: draggingNode.origY + dy },
                }));
              } else if (draggingCanvas) {
                setPan({
                  x: draggingCanvas.origX + (e.clientX - draggingCanvas.startX),
                  y: draggingCanvas.origY + (e.clientY - draggingCanvas.startY),
                });
              }
            }}
            onMouseUp={() => {
              setDraggingCanvas(null);
              setDraggingNode(null);
            }}
            onMouseLeave={() => {
              setDraggingCanvas(null);
              setDraggingNode(null);
            }}
          >
            <defs>
              <marker id="arrow-cited" markerWidth="9" markerHeight="7" refX="8" refY="3.5" orient="auto">
                <polygon points="0 0, 9 3.5, 0 7" fill="#3b82f6" />
              </marker>
              <marker id="arrow-inelig" markerWidth="9" markerHeight="7" refX="8" refY="3.5" orient="auto">
                <polygon points="0 0, 9 3.5, 0 7" fill="#ef4444" />
              </marker>
              <marker id="arrow-ctx" markerWidth="9" markerHeight="7" refX="8" refY="3.5" orient="auto">
                <polygon points="0 0, 9 3.5, 0 7" fill="#64748b" />
              </marker>
            </defs>

            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              {/* Directed Conserved Volume Edges */}
              {visibleEdges.map((edge) => {
                const src = nodePositions[edge.source];
                const dst = nodePositions[edge.target];
                if (!src || !dst) return null;
                const pairKey = `${edge.source}->${edge.target}`;
                const total = edgeGroupIndex.counts[pairKey] ?? 1;
                const idx = edgeGroupIndex.offsets[edge.id] ?? 0;
                const centered = idx - (total - 1) / 2;
                const portSpread = total > 1 ? Math.min(12, 52 / (total - 1)) : 0;
                const portY = centered * portSpread;
                const curveOffset = centered * 64;

                const x1 = src.x + 165;
                const y1 = src.y + 38 + portY;
                const x2 = dst.x - 4;
                const y2 = dst.y + 38 + portY;
                const cx = (x1 + x2) / 2;
                const cy = (y1 + y2) / 2 + curveOffset;
                const labelX = (x1 + 2 * cx + x2) / 4;
                const labelY = (y1 + 2 * cy + y2) / 4;

                const numericAmt = Number(edge.net_amount.replace(/,/g, "")) || 1000;
                const strokeW = Math.max(1.8, Math.min(5, 1.8 + (numericAmt / maxAmount) * 3.2));
                const isSelected = selectedEdgeId === edge.id;
                const strokeColor = !edge.eligible
                  ? "#ef4444"
                  : isSelected
                    ? "#f59e0b"
                    : edge.cited
                      ? "#3b82f6"
                      : "#64748b";

                return (
                  <g
                    key={edge.id}
                    style={{ cursor: "pointer" }}
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedEdgeId(edge.id);
                      setSelectedNodeId(null);
                    }}
                  >
                    <path
                      d={`M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}`}
                      fill="none"
                      stroke={strokeColor}
                      strokeWidth={isSelected ? strokeW + 1.5 : strokeW}
                      strokeOpacity={isSelected ? 1 : 0.85}
                      className={edge.cited && edge.eligible ? "edge-flow-cited" : undefined}
                      strokeDasharray={!edge.eligible ? "4 4" : undefined}
                      markerEnd={
                        !edge.eligible
                          ? "url(#arrow-inelig)"
                          : edge.cited
                            ? "url(#arrow-cited)"
                            : "url(#arrow-ctx)"
                      }
                    />
                    <rect
                      x={labelX - 54}
                      y={labelY - 10}
                      width={108}
                      height={20}
                      rx={4}
                      fill="var(--bg-surface)"
                      stroke={isSelected ? "#f59e0b" : "var(--border-subtle)"}
                      strokeWidth={1}
                    />
                    <text
                      x={labelX}
                      y={labelY + 3.5}
                      textAnchor="middle"
                      fill="var(--ink-primary)"
                      fontSize="10.5"
                      fontFamily="var(--font-mono)"
                      fontWeight="600"
                    >
                      {edge.currency} {edge.net_amount}
                    </text>
                  </g>
                );
              })}

              {/* Interactive Draggable Account & UBO Nodes */}
              {graph.nodes.map((node) => {
                const pos = nodePositions[node.id] ?? { x: node.x, y: node.y };
                const isSel = selectedNodeId === node.id;
                const accent =
                  node.role === "SUBJECT"
                    ? "#f59e0b"
                    : node.role === "COUNTERPARTY"
                      ? "#3b82f6"
                      : "#64748b";
                return (
                  <g
                    key={node.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    style={{ cursor: "grab" }}
                    onMouseDown={(e) => {
                      e.stopPropagation();
                      setSelectedNodeId(node.id);
                      setSelectedEdgeId(null);
                      setDraggingNode({
                        id: node.id,
                        startX: e.clientX,
                        startY: e.clientY,
                        origX: pos.x,
                        origY: pos.y,
                      });
                    }}
                  >
                    <rect
                      width={165}
                      height={76}
                      rx={8}
                      fill="var(--bg-surface)"
                      stroke={isSel ? accent : "var(--border-strong)"}
                      strokeWidth={isSel ? 2.2 : 1.2}
                    />
                    <rect width={5} height={76} rx={2} fill={accent} />
                    <text x={14} y={20} fill={accent} fontSize="9.5" fontFamily="var(--font-mono)" fontWeight="700">
                      {node.role} · {node.country}
                    </text>
                    <text x={14} y={38} fill="var(--ink-primary)" fontSize="12" fontFamily="var(--font-mono)" fontWeight="700">
                      {node.id.length > 18 ? `${node.id.slice(0, 17)}…` : node.id}
                    </text>
                    <text x={14} y={54} fill="var(--ink-secondary)" fontSize="10.5">
                      {(node.owner_names[0] ?? "External Account").slice(0, 22)}
                    </text>
                    <text x={14} y={68} fill="var(--ink-muted)" fontSize="9.5" fontFamily="var(--font-mono)">
                      {node.tx_count} leg(s) · {node.has_cited_tx ? "CITED" : "CONTEXT"}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Bottom-Docked Chronological Timeline Scrubber */}
          <div className="timeline-dock">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
              <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, fontWeight: 700 }}>
                <Clock size={14} color="var(--accent-ink)" />
                Chronological Structuring &amp; Layering Timeline Scrubber
              </span>
              <span className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)" }}>
                Showing {Math.min(timelineCutoff, graph.timeline.length)} / {graph.timeline.length} events · CTR Floor: ${graph.statutory_floor_usd} · Near-Miss Band: [${graph.near_miss_band_usd[0]}..${graph.near_miss_band_usd[1]})
              </span>
            </div>
            <input
              type="range"
              min={1}
              max={Math.max(1, graph.timeline.length)}
              value={Math.min(timelineCutoff, Math.max(1, graph.timeline.length))}
              onChange={(e) => setTimelineCutoff(Number(e.target.value))}
              aria-label="Scrub transaction timeline chronologically"
              style={{ width: "100%", accentColor: "var(--accent)" }}
            />
            <div style={{ display: "flex", alignItems: "flex-end", gap: 6, height: 48 }}>
              {graph.timeline.map((ev, idx) => {
                const amt = Number(ev.net_amount.replace(/,/g, "")) || 0;
                const pct = Math.max(12, Math.min(100, (amt / maxAmount) * 100));
                const active = idx < timelineCutoff;
                const inNearMiss = ev.currency === "USD" && amt >= 8000 && amt < 10000;
                return (
                  <button
                    key={ev.tx_id}
                    type="button"
                    title={`${ev.tx_id}: ${ev.currency} ${ev.net_amount} (${ev.event_at})`}
                    onClick={() => {
                      setSelectedEdgeId(ev.tx_id);
                      setSelectedNodeId(null);
                    }}
                    style={{
                      flex: 1,
                      height: `${pct}%`,
                      minHeight: 8,
                      borderRadius: "4px 4px 0 0",
                      border: "none",
                      cursor: "pointer",
                      opacity: active ? 1 : 0.22,
                      background: !ev.eligible
                        ? "#ef4444"
                        : inNearMiss
                          ? "#f59e0b"
                          : "#3b82f6",
                    }}
                  />
                );
              })}
            </div>
          </div>
        </div>

        {/* Right Contextual Forensic Inspector */}
        <div className="panel-card">
          <div className="panel-header">
            <h3 className="panel-title">
              <Activity size={15} color="var(--accent-ink)" />
              {selectedEdge ? `Transaction Leg ${selectedEdge.id}` : selectedNode ? `Account ${selectedNode.id}` : "Forensic Inspector"}
            </h3>
          </div>
          <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {selectedEdge ? (
              <>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span className={`badge-neutral ${selectedEdge.eligible ? "badge-ok" : "badge-fail"}`}>
                    {selectedEdge.eligible ? "ELIGIBLE CONSERVED" : `INELIGIBLE: ${selectedEdge.ineligible_reason ?? "EXCLUDED"}`}
                  </span>
                  <span className="badge-neutral">{selectedEdge.payment_format}</span>
                </div>
                <div>
                  <div className="kpi-label">Conserved Net Amount</div>
                  <div className="kpi-value mono" style={{ fontSize: 22, marginTop: 4 }}>
                    {selectedEdge.currency} {selectedEdge.net_amount}
                  </div>
                  <div className="kpi-sub mono">Gross: {selectedEdge.currency} {selectedEdge.gross_amount}</div>
                </div>
                <div style={{ display: "grid", gap: 8, fontSize: 12.5 }}>
                  <div>
                    <div className="kpi-label">Route</div>
                    <div className="mono">{selectedEdge.source} -&gt; {selectedEdge.target}</div>
                  </div>
                  <div>
                    <div className="kpi-label">Event Timestamp (UTC)</div>
                    <div className="mono">{selectedEdge.event_at}</div>
                  </div>
                  {selectedEdge.fx_counter_currency && (
                    <div>
                      <div className="kpi-label">Conserved FX Counter-Leg</div>
                      <div className="mono">
                        {selectedEdge.fx_counter_currency} {selectedEdge.fx_counter_amount}
                      </div>
                    </div>
                  )}
                  <div>
                    <div className="kpi-label">Canonical Record SHA-256</div>
                    <pre className="code-block" style={{ marginTop: 4 }}>{selectedEdge.record_digest}</pre>
                  </div>
                </div>
              </>
            ) : selectedNode ? (
              <>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span className={`badge-neutral ${selectedNode.role === "SUBJECT" ? "badge-warn" : ""}`}>
                    {selectedNode.role}
                  </span>
                  <span className="badge-neutral">{selectedNode.entity_type} · {selectedNode.country}</span>
                </div>
                <div>
                  <div className="kpi-label">Temporal Beneficial Owner(s)</div>
                  <div style={{ fontWeight: 700, fontSize: 15, marginTop: 4 }}>
                    {selectedNode.owner_names.join(", ") || "External Unattributed"}
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                    IDs: {selectedNode.owners.join(", ") || "N/A"}
                  </div>
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                  <div className="kpi-card" style={{ padding: 10 }}>
                    <div className="kpi-label">Total Inflow</div>
                    <div className="mono" style={{ fontSize: 13, fontWeight: 700 }}>
                      {Object.entries(selectedNode.inflow_by_currency).map(([c, v]) => `${c} ${v}`).join(", ") || "0.00"}
                    </div>
                  </div>
                  <div className="kpi-card" style={{ padding: 10 }}>
                    <div className="kpi-label">Total Outflow</div>
                    <div className="mono" style={{ fontSize: 13, fontWeight: 700 }}>
                      {Object.entries(selectedNode.outflow_by_currency).map(([c, v]) => `${c} ${v}`).join(", ") || "0.00"}
                    </div>
                  </div>
                </div>
                <div>
                  <div className="kpi-label">Upstream Settlement &amp; SQL Proof</div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                    <span className="badge-neutral">SQL: {vm.panel_sql_ledger.sql_proof_status}</span>
                    <span className="badge-neutral">SETTLE: {vm.panel_sql_ledger.settlement_anchor_status}</span>
                    <span className="badge-neutral">Z3: {vm.panel_governance.smt_status ?? "EXACT"}</span>
                  </div>
                </div>
              </>
            ) : (
              <p style={{ color: "var(--ink-muted)", fontSize: 13 }}>
                Click any account node or transaction edge on the graph canvas to inspect conserved Decimal flows, temporal ownership, and SHA-256 provenance.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
