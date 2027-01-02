import type {
  EmergencyHaltState,
  EvidenceDocumentInput,
  Faq4ClearResult,
  IncidentListResponse,
  IncidentRecord,
  IncidentSentinelResponse,
  IncidentSeverity,
  InvestigateResult,
  OrchestrationStageEvent,
  SafeguardsTelemetryResponse,
  WorkbenchCaseResponse,
  WorkbenchOverviewResponse,
} from "../types/argus";

/** Why nothing came from a server. The console shows this instead of a stand-in. */
export class NoAnswer extends Error {
  constructor(
    readonly why: "no-server" | "needs-token" | "failed",
    message: string,
  ) {
    super(message);
  }
}

async function answerOf<T>(resp: Response): Promise<T> {
  if (resp.status === 401 || resp.status === 403) {
    throw new NoAnswer("needs-token", "This server asks for an access token.");
  }
  if (!(resp.headers.get("Content-Type") ?? "").includes("application/json")) {
    throw new NoAnswer("no-server", "No ARGUS server answers at this address.");
  }
  if (!resp.ok) {
    throw new NoAnswer("failed", extractApiError((await resp.json()) as Record<string, unknown>, resp.status));
  }
  return (await resp.json()) as T;
}

async function ask(path: string, headers: Record<string, string>): Promise<Response> {
  try {
    return await fetchWithJitteredBackoff(path, { headers });
  } catch {
    throw new NoAnswer("no-server", "No ARGUS server answers at this address.");
  }
}

// Strict in-tab RAM-only operator credentials (NEVER persisted to localStorage, sessionStorage, or cookies — 31 U.S.C. § 5318(g)(2))
let sessionBearerToken: string | null = null;
let sessionOperatorId = "mlro-workbench-operator";

export function setSessionAuth(token: string | null, operatorId?: string): void {
  const clean = token && token.trim().length > 0 ? token.trim() : null;
  if (clean !== sessionBearerToken) {
    etagRamCache.clear();
  }
  sessionBearerToken = clean;
  if (operatorId && operatorId.trim().length > 0) {
    sessionOperatorId = operatorId.trim();
  }
}

export function getSessionAuth(): { hasToken: boolean; operatorId: string } {
  return { hasToken: sessionBearerToken !== null, operatorId: sessionOperatorId };
}

function withAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  if (sessionBearerToken) {
    headers.Authorization = `Bearer ${sessionBearerToken}`;
  }
  return headers;
}

function extractApiError(body: Record<string, unknown>, status: number): string {
  const detail = body.detail;
  if (typeof detail === "string" && detail.trim()) return detail;
  if (detail && typeof detail === "object") {
    const obj = detail as Record<string, unknown>;
    if (typeof obj.message === "string" && obj.message.trim()) return obj.message;
    if (typeof obj.error === "string" && obj.error.trim()) return obj.error;
  }
  return `HTTP ${status}`;
}

// Bounded in-tab RAM ETag cache (never persisted to localStorage/IndexedDB — 31 U.S.C. § 5318(g)(2))
const MAX_ETAG_CACHE_ENTRIES = 32;
const etagRamCache = new Map<string, { etag: string; data: unknown }>();

function rememberEtagEntry(cacheKey: string, etag: string | null, data: unknown): void {
  if (!etag) return;
  if (etagRamCache.has(cacheKey)) {
    etagRamCache.delete(cacheKey);
  }
  etagRamCache.set(cacheKey, { etag, data });
  while (etagRamCache.size > MAX_ETAG_CACHE_ENTRIES) {
    const oldest = etagRamCache.keys().next().value;
    if (oldest !== undefined) etagRamCache.delete(oldest);
  }
}

async function fetchWithJitteredBackoff(
  input: string,
  init: RequestInit,
  maxRetries = 2,
): Promise<Response> {
  let attempt = 0;
  while (true) {
    const resp = await fetch(input, init);
    if (resp.status !== 503 || attempt >= maxRetries) {
      return resp;
    }
    const retryMsHeader = resp.headers.get("X-Retry-After-Ms");
    const retrySecHeader = resp.headers.get("Retry-After");
    const baseMs = retryMsHeader
      ? Math.min(5000, Math.max(150, Number(retryMsHeader) || 400))
      : retrySecHeader
        ? Math.min(5000, Math.max(150, (Number(retrySecHeader) || 1) * 1000))
        : 300 * (attempt + 1);
    const jitteredMs = Math.round(baseMs * (0.5 + Math.random() * 0.5));
    await new Promise((resolve) => setTimeout(resolve, jitteredMs));
    attempt += 1;
  }
}

export async function fetchWorkbenchOverview(): Promise<WorkbenchOverviewResponse> {
  const cacheKey = "overview";
  const cached = etagRamCache.get(cacheKey);
  const headers = withAuthHeaders({ Accept: "application/json" });
  if (cached) headers["If-None-Match"] = cached.etag;
  const resp = await ask("/v1/workbench/overview", headers);
  if (resp.status === 304 && cached) return cached.data as WorkbenchOverviewResponse;
  const data = await answerOf<WorkbenchOverviewResponse>(resp);
  rememberEtagEntry(cacheKey, resp.headers.get("ETag"), data);
  return data;
}

export async function fetchWorkbenchCase(targetId: string): Promise<WorkbenchCaseResponse> {
  const cacheKey = `case:${targetId}`;
  const cached = etagRamCache.get(cacheKey);
  const headers = withAuthHeaders({ Accept: "application/json" });
  if (cached) headers["If-None-Match"] = cached.etag;
  const resp = await ask(`/v1/workbench/case/${encodeURIComponent(targetId)}`, headers);
  if (resp.status === 304 && cached) return cached.data as WorkbenchCaseResponse;
  const data = await answerOf<WorkbenchCaseResponse>(resp);
  rememberEtagEntry(cacheKey, resp.headers.get("ETag"), data);
  return data;
}

export interface LiveInvestigationPayload {
  case_id: string;
  subject_id: string;
  ledger: Record<string, unknown>;
  proposer_mode: "deterministic_claim_ir" | "vertex_gemini" | "azure_openai" | "nebius_glm54_surgical";
  orchestration_mode?:
    | "adaptive_dual_plane_caml"
    | "single_agent_upgraded"
    | "single_agent_legacy"
    | "naive_sequential_3agent";
  disposition: "SAR_ESCALATION_DRAFT" | "ESCALATE_HUMAN_REVIEW" | "AUTO_DISPOSITION_NO_SAR";
  evidence_documents?: EvidenceDocumentInput[];
  budget_max_cost_usd?: string;
  run_id?: string;
}

export async function runLiveInvestigation(payload: LiveInvestigationPayload): Promise<InvestigateResult> {
  const resp = await fetch("/v1/workbench/investigate", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as InvestigateResult;
}

export async function streamLiveInvestigation(
  payload: LiveInvestigationPayload,
  onStage: (stage: OrchestrationStageEvent) => void,
): Promise<InvestigateResult> {
  const resp = await fetch("/v1/workbench/investigate/stream", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/x-ndjson, application/json" }),
    body: JSON.stringify(payload),
  });
  if (resp.status === 404 || resp.status === 405) {
    return runLiveInvestigation(payload);
  }
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errBody = (await resp.json()) as Record<string, unknown>;
      detail = String(errBody.detail ?? detail);
    } catch {
      // Keep status message
    }
    throw new Error(detail);
  }
  if (!resp.body) {
    return runLiveInvestigation(payload);
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let finalResult: InvestigateResult | null = null;
  let streamError: string | null = null;

  const consumeLine = (rawLine: string) => {
    const line = rawLine.trim();
    if (!line) return;
    const msg = JSON.parse(line) as Record<string, unknown>;
    if (msg.type === "stage" && msg.stage && typeof msg.stage === "object") {
      onStage(msg.stage as OrchestrationStageEvent);
    } else if (msg.type === "result" && msg.data && typeof msg.data === "object") {
      finalResult = msg.data as InvestigateResult;
    } else if (msg.type === "error") {
      streamError = String(msg.detail ?? `HTTP ${msg.status_code ?? 500}`);
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let nlIdx = buffer.indexOf("\n");
    while (nlIdx >= 0) {
      consumeLine(buffer.slice(0, nlIdx));
      buffer = buffer.slice(nlIdx + 1);
      nlIdx = buffer.indexOf("\n");
    }
  }
  buffer += decoder.decode();
  if (buffer.trim()) {
    consumeLine(buffer);
  }
  if (streamError) {
    throw new Error(streamError);
  }
  if (!finalResult) {
    throw new Error("Investigation stream ended without a terminal result");
  }
  return finalResult;
}

export async function haltWorkbenchRun(
  runId: string,
  payload: { reason: string; operator_id: string },
): Promise<{ run_id: string; halt_signaled: boolean }> {
  const resp = await fetch(`/v1/workbench/runs/${encodeURIComponent(runId)}/halt`, {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return { run_id: String(body.run_id), halt_signaled: Boolean(body.halt_signaled) };
}

export async function takeoverWorkbenchRun(
  runId: string,
  payload: { operator_id: string; takeover_note: string },
): Promise<{ taken_over: boolean; bundle_id: string; disposition: string }> {
  const resp = await fetch(`/v1/workbench/runs/${encodeURIComponent(runId)}/takeover`, {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return {
    taken_over: Boolean(body.taken_over),
    bundle_id: String(body.bundle_id),
    disposition: String(body.disposition),
  };
}

export async function runLiveFaq4Clearance(payload: {
  case_id: string;
  subject_id: string;
  ledger: Record<string, unknown>;
}): Promise<Faq4ClearResult> {
  const resp = await fetchWithJitteredBackoff("/v1/workbench/faq4-clear", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (resp.status === 409) {
    return { cleared: false, detail: extractApiError(body, resp.status) };
  }
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as Faq4ClearResult;
}

export async function fetchSafeguardsTelemetry(): Promise<SafeguardsTelemetryResponse> {
  const resp = await fetch("/v1/telemetry/safeguards", {
    headers: withAuthHeaders({ Accept: "application/json" }),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as SafeguardsTelemetryResponse;
}

export async function triggerEmergencyHalt(payload: {
  reason: string;
  operator_id: string;
}): Promise<{ status: string; cancelled_active_runs: number; state: EmergencyHaltState }> {
  const resp = await fetch("/v1/admin/emergency-halt", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as { status: string; cancelled_active_runs: number; state: EmergencyHaltState };
}

export async function resumeEmergencyHalt(payload: {
  confirm_halt_id: string;
  reason: string;
  operator_id: string;
}): Promise<{ status: string; state: EmergencyHaltState }> {
  const resp = await fetch("/v1/admin/emergency-resume", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as { status: string; state: EmergencyHaltState };
}

export async function fetchIncidents(activeOnly = false): Promise<IncidentListResponse> {
  const qs = activeOnly ? "?active_only=true" : "";
  const resp = await fetch(`/v1/incidents${qs}`, {
    headers: withAuthHeaders({ Accept: "application/json" }),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as IncidentListResponse;
}

export async function fetchIncidentSentinel(): Promise<IncidentSentinelResponse> {
  const resp = await fetch("/v1/incidents/sentinel", {
    headers: withAuthHeaders({ Accept: "application/json" }),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as IncidentSentinelResponse;
}

export async function declareIncident(payload: {
  severity: IncidentSeverity;
  symptom_summary: string;
  harmed_population: string;
  declared_by: string;
  stop_mutations?: boolean;
}): Promise<IncidentRecord> {
  const resp = await fetch("/v1/incidents/declare", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as IncidentRecord;
}

export async function registerIncidentHypothesis(
  incidentId: string,
  payload: { proposed_by: string; statement: string; falsifying_test: string },
): Promise<IncidentRecord> {
  const resp = await fetch(`/v1/incidents/${encodeURIComponent(incidentId)}/hypotheses`, {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as IncidentRecord;
}

export async function issueIncidentNotice(
  incidentId: string,
  payload: {
    audience: "AFFECTED_CUSTOMER_NOTICE" | "SUPERVISORY_MLRO_EXAMINER_NOTICE";
    issued_by: string;
    known_facts: string;
    unknown_facts: string;
    remediation_taken: string;
    next_update_at_utc: string;
    contact_channel: string;
  },
): Promise<{ notice: Record<string, unknown>; incident: IncidentRecord }> {
  const resp = await fetch(`/v1/incidents/${encodeURIComponent(incidentId)}/communications`, {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return body as unknown as { notice: Record<string, unknown>; incident: IncidentRecord };
}

export async function uploadBundleZip(file: File): Promise<{ target_id: string; verdict: string }> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  const b64 = btoa(bin);
  const resp = await fetch("/v1/inspector/verify-zip", {
    method: "POST",
    headers: withAuthHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify({ bundle_zip_b64: b64 }),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(extractApiError(body, resp.status));
  }
  return {
    target_id: String(body.target_id),
    verdict: String(body.verdict),
  };
}
