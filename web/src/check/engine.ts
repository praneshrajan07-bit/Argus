/** The checker runs in a worker beside this page. This file starts it, tells how far it has got, and asks it one thing at a time. */

export type Status = "MATCHES" | "CONTRADICTS" | "NEEDS_A_PERSON" | "NO_CLAIM";

export interface Problem {
  code: string;
  start: number;
  end: number;
  said: string;
  found: string;
  record_ids: string[];
}

export interface Statement {
  number: number;
  text: string;
  start: number;
  end: number;
  status: Status;
  reason: string;
  problems: Problem[];
  confirmed: [number, number][];
  unconfirmed: [number, number][];
  record_ids: string[];
  figures: { start: number; end: number; said: string; found: string; record_ids: string[] }[];
  digest: string;
}

/** One place where the report no longer says what it said when it was opened. */
export interface Change {
  was: string;
  now: string;
}

export interface Check {
  verdict: Status;
  counts: Record<Status, number>;
  compared_with_records: boolean;
  record_count: number;
  records_from: string | null;
  records_to: string | null;
  unmentioned_record_ids: string[];
  unknown_names: string[];
  report_sha256: string;
  statements: Statement[];
  digest: string;
}

export interface RecordRow {
  id: string;
  row: number | null;
  date: string;
  text: string;
  in: string | null;
  out: string | null;
  between: string | null;
  place?: string | null;
  currency: string;
  balance: string | null;
}

export interface Records {
  rows: RecordRow[];
  count: number;
  holder: string;
  whose_is_known: boolean;
}

/** What a person has said about a file that can be read in two ways. */
export type Told = Record<string, unknown>;

export type Answer =
  | { ok: false; problem: string; why?: string }
  | { ok: true; check?: Check | null; changes?: Change[]; text?: string; notes?: string[]; records?: Records; question?: string; otherwise?: string; answers?: { means: string; told: Told }[]; sealed?: string; sheet?: string; code?: string; review?: SealedReview; xml?: string; ready?: boolean; missing?: string[] };

export interface SealedReview {
  sealed_at: string;
  signed_by: { name: string; role: string };
  report: { name: string; text: string };
  records: { name: string };
}

export type Readiness =
  | { state: "loading"; done: number; total: number }
  | { state: "starting" }
  | { state: "ready" }
  | { state: "failed"; why: string };

interface ScriptPolicy {
  createScriptURL(url: string): string;
}

const ours = /^\/(?:sw\.js|engine\/[0-9a-f]{16}\/worker\.js)$/;
const rules = {
  createScriptURL(url: string): string {
    if (!ours.test(url)) throw new TypeError("Not one of this page's own scripts.");
    return url;
  },
};
const policy: ScriptPolicy =
  (window as unknown as { trustedTypes?: { createPolicy(name: string, r: typeof rules): ScriptPolicy } }).trustedTypes?.createPolicy("argus-engine", rules) ?? rules;

/** Keep the page and the checker on this device. Without it (a private window, say) everything works, but only online. */
async function keepForOffline(): Promise<void> {
  if (!("serviceWorker" in navigator)) return;
  try {
    await navigator.serviceWorker.register(policy.createScriptURL("/sw.js"));
    if (navigator.serviceWorker.controller) return;
    await Promise.race([
      new Promise((resolve) => navigator.serviceWorker.addEventListener("controllerchange", resolve, { once: true })),
      new Promise((resolve) => setTimeout(resolve, 3000)),
    ]);
  } catch {
    /* not allowed here: the page still works while there is a network */
  }
}

export class Engine {
  private worker: Worker | null = null;
  private waiting = new Map<number, (answer: Answer) => void>();
  private last = 0;
  private stopped = false;

  constructor(private readonly onReadiness: (readiness: Readiness) => void) {
    void this.start();
  }

  private async start(): Promise<void> {
    try {
      await keepForOffline();
      const response = await fetch("/engine/current.json").catch(() => {
        throw new Error("There is no connection to this site.");
      });
      if (!response.ok) throw new Error("This copy of the page was put online without its checker.");
      const { version, bytes } = (await response.json()) as { version: string; bytes: number };
      if (this.stopped) return;
      this.onReadiness({ state: "loading", done: 0, total: bytes });
      const worker = new Worker(policy.createScriptURL(`/engine/${version}/worker.js`), { type: "module" });
      worker.onmessage = ({ data }) => this.receive(data);
      worker.onerror = () => this.fail("It could not be loaded. The connection may have broken off.");
      this.worker = worker;
    } catch (error) {
      this.fail(error instanceof SyntaxError ? "This copy of the page was put online without its checker." : error instanceof Error ? error.message : "The checker could not be loaded.");
    }
  }

  private receive(data: { kind: string; done?: number; total?: number; why?: string; id?: number; answer?: Answer }): void {
    if (data.kind === "progress") this.onReadiness({ state: "loading", done: data.done ?? 0, total: data.total ?? 0 });
    else if (data.kind === "starting") this.onReadiness({ state: "starting" });
    else if (data.kind === "ready") this.onReadiness({ state: "ready" });
    else if (data.kind === "failed") this.fail(data.why ?? "The checker could not start.");
    else if (data.kind === "answer" && data.id !== undefined && data.answer) {
      this.waiting.get(data.id)?.(data.answer);
      this.waiting.delete(data.id);
    }
  }

  private fail(why: string): void {
    if (this.stopped) return;
    this.onReadiness({ state: "failed", why });
    for (const settle of this.waiting.values()) settle({ ok: false, problem: "The checker is not running.", why });
    this.waiting.clear();
  }

  ask(message: Record<string, unknown>): Promise<Answer> {
    const id = ++this.last;
    return new Promise((resolve) => {
      if (!this.worker) {
        resolve({ ok: false, problem: "The checker is not ready yet." });
        return;
      }
      this.waiting.set(id, resolve);
      this.worker.postMessage({ id, ask: message });
    });
  }

  stop(): void {
    this.stopped = true;
    this.worker?.terminate();
    this.worker = null;
  }
}

/** A file as base64, in pieces so that a large one does not overflow the stack. */
export async function asBase64(file: Blob): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < bytes.length; i += 32768) binary += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(binary);
}

/** Python counts characters and JavaScript counts UTF-16 units. They differ after an emoji. */
export function offsetsOf(text: string): (position: number) => number {
  if (!/[\ud800-\udbff]/.test(text)) return (position) => position;
  const at: number[] = [];
  let unit = 0;
  for (const character of text) {
    at.push(unit);
    unit += character.length;
  }
  at.push(unit);
  return (position) => at[Math.min(position, at.length - 1)] ?? unit;
}
