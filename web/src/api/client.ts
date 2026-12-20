import { FALLBACK_CASES, FALLBACK_OVERVIEW } from "../data/showcaseFallback";
import type {
  EvidenceDocumentInput,
  Faq4ClearResult,
  InvestigateResult,
  WorkbenchCaseResponse,
  WorkbenchOverviewResponse,
} from "../types/argus";

export interface ApiResult<T> {
  data: T;
  isLiveBackend: boolean;
}

export async function fetchWorkbenchOverview(): Promise<ApiResult<WorkbenchOverviewResponse>> {
  try {
    const resp = await fetch("/v1/workbench/overview", {
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = (await resp.json()) as WorkbenchOverviewResponse;
    return { data, isLiveBackend: true };
  } catch {
    return { data: FALLBACK_OVERVIEW, isLiveBackend: false };
  }
}

export async function fetchWorkbenchCase(targetId: string): Promise<ApiResult<WorkbenchCaseResponse>> {
  try {
    const resp = await fetch(`/v1/workbench/case/${encodeURIComponent(targetId)}`, {
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = (await resp.json()) as WorkbenchCaseResponse;
    return { data, isLiveBackend: true };
  } catch {
    const fallback = FALLBACK_CASES[targetId] ?? FALLBACK_CASES.demo;
    return { data: fallback, isLiveBackend: false };
  }
}

export async function runLiveInvestigation(payload: {
  case_id: string;
  subject_id: string;
  ledger: Record<string, unknown>;
  proposer_mode: "deterministic_claim_ir" | "azure_openai" | "nebius_glm54_surgical";
  orchestration_mode?:
    | "adaptive_dual_plane_caml"
    | "single_agent_upgraded"
    | "single_agent_legacy"
    | "naive_sequential_3agent";
  disposition: "SAR_ESCALATION_DRAFT" | "ESCALATE_HUMAN_REVIEW" | "AUTO_DISPOSITION_NO_SAR";
  evidence_documents?: EvidenceDocumentInput[];
  budget_max_cost_usd?: string;
  run_id?: string;
}): Promise<InvestigateResult> {
  const resp = await fetch("/v1/workbench/investigate", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(String(body.detail ?? `HTTP ${resp.status}`));
  }
  return body as unknown as InvestigateResult;
}

export async function haltWorkbenchRun(
  runId: string,
  payload: { reason: string; operator_id: string },
): Promise<{ run_id: string; halt_signaled: boolean }> {
  const resp = await fetch(`/v1/workbench/runs/${encodeURIComponent(runId)}/halt`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(String(body.detail ?? `HTTP ${resp.status}`));
  }
  return { run_id: String(body.run_id), halt_signaled: Boolean(body.halt_signaled) };
}

export async function takeoverWorkbenchRun(
  runId: string,
  payload: { operator_id: string; takeover_note: string },
): Promise<{ taken_over: boolean; bundle_id: string; disposition: string }> {
  const resp = await fetch(`/v1/workbench/runs/${encodeURIComponent(runId)}/takeover`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(String(body.detail ?? `HTTP ${resp.status}`));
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
  const resp = await fetch("/v1/workbench/faq4-clear", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (resp.status === 409) {
    return { cleared: false, detail: String(body.detail ?? "FAQ-4 clearance refuted fail-closed") };
  }
  if (!resp.ok) {
    throw new Error(String(body.detail ?? `HTTP ${resp.status}`));
  }
  return body as unknown as Faq4ClearResult;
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
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ bundle_zip_b64: b64 }),
  });
  const body = (await resp.json()) as Record<string, unknown>;
  if (!resp.ok) {
    throw new Error(String(body.detail ?? `HTTP ${resp.status}`));
  }
  return {
    target_id: String(body.target_id),
    verdict: String(body.verdict),
  };
}
