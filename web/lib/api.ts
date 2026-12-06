import type {
  CertificateResp,
  ChainResp,
  CreateRun,
  CreateRunResp,
  EventOut,
  Bundle,
  Health,
  MeResp,
  StepOut,
  TaskInfo,
  Workbench,
  WorkbenchPreview,
  AttemptOut,
  LiveSweep,
  PatchOut,
  RunDetail,
  RunSummary,
  ScenarioSummary,
  Scorecard,
  TamperReq,
  TamperResp,
  TranscriptResp,
  TrustRoot,
  VerifyReport,
  VerifyReq,
} from "./contract";

export const API_BASE = (process.env.NEXT_PUBLIC_API_BASE ?? "http://localhost:8000").replace(/\/+$/, "");

const TOKEN_KEY = "warden.token";
export const AUTH_EVENT = "warden:auth";

export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}
export function setToken(t: string | null): void {
  try {
    if (t) localStorage.setItem(TOKEN_KEY, t);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage blocked: the token only lives for this call */
  }
  window.dispatchEvent(new CustomEvent(AUTH_EVENT, { detail: { type: "changed" } }));
}
export function requestToken(): void {
  window.dispatchEvent(new CustomEvent(AUTH_EVENT, { detail: { type: "open" } }));
}

/** The API's absolute origin for text a user copies (curl commands). With a same-origin build (`NEXT_PUBLIC_API_BASE=""`,
 * the hosted image) that is the page's own origin. */
export function publicBase(): string {
  return API_BASE || (typeof window !== "undefined" ? window.location.origin : "");
}

export function verifyCommand(runId: string): string {
  const base = publicBase();
  return `curl -s ${base}/api/trust-root > tr.json && curl -sOJ ${base}/api/runs/${encodeURIComponent(runId)}/bundle && warden verify --require exact --trust-root tr.json warden-${runId.slice(0, 8)}.bundle.json`;
}

export class ApiError extends Error {
  constructor(
    public readonly kind: "offline" | "http",
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly retryAfter: number | null = null,
  ) {
    super(message);
    this.name = "ApiError";
  }
  get offline(): boolean {
    return this.kind === "offline";
  }
  get unauthorized(): boolean {
    return this.status === 401;
  }
  get notFound(): boolean {
    return this.status === 404;
  }
}

/* ------------------------------------------------------------ cold starts
 * A free-tier backend (Render Free) sleeps after 15 idle minutes and takes about a minute to wake. While it wakes, the
 * platform's router may hold the request, fail it at the network level, or answer 502/503/504 without WARDEN's JSON
 * error body. Idempotent GETs are retried through that window (up to WAKE_BUDGET_MS); a run submission (POST) is not,
 * so a click never starts two runs. `WAKE_EVENT` tells the banner what is happening. */

export const WAKE_EVENT = "warden:wake";
const WAKE_BUDGET_MS = 100_000;
export type WakeState = "waking" | "awake";
let wakeState: WakeState = "awake";
function setWake(s: WakeState): void {
  if (s === wakeState || typeof window === "undefined") return;
  wakeState = s;
  window.dispatchEvent(new CustomEvent(WAKE_EVENT, { detail: { state: s } }));
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function isWardenError(res: Response): Promise<boolean> {
  try {
    const body: unknown = await res.clone().json();
    return !!body && typeof body === "object" && "error" in body;
  } catch {
    return false;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const idempotent = !init?.method || init.method === "GET";
  const started = Date.now();
  let res: Response | null = null;
  for (let attempt = 0; ; attempt++) {
    try {
      res = await fetch(`${API_BASE}${path}`, {
        ...init,
        headers: { Accept: "application/json", ...(init?.body ? { "Content-Type": "application/json" } : {}), ...init?.headers },
        cache: "no-store",
      });
    } catch {
      res = null;
    }
    // 503 is transient by definition (also WARDEN's own "database unavailable" while a suspended Neon compute
    // resumes); 502/504 only when they come from the platform router rather than from WARDEN
    const waking = res === null || res.status === 503 || ([502, 504].includes(res.status) && !(await isWardenError(res)));
    if (!waking) break;
    if (!idempotent || Date.now() - started > WAKE_BUDGET_MS) break;
    setWake("waking");
    await sleep(Math.min(1000 * 2 ** attempt, 5000));
  }
  if (res === null) throw new ApiError("offline", 0, "offline", `API offline at ${API_BASE || "this origin"}`);
  setWake("awake");
  if (!res.ok) {
    let code = "http_error";
    let message = `HTTP ${res.status}`;
    try {
      const body: unknown = await res.json();
      if (body && typeof body === "object" && "error" in body) {
        const e = (body as { error?: { code?: unknown; message?: unknown } }).error;
        if (e && typeof e.code === "string") code = e.code;
        if (e && typeof e.message === "string") message = e.message;
      }
    } catch {
      /* non-JSON error body */
    }
    const ra = Number(res.headers.get("Retry-After"));
    throw new ApiError("http", res.status, code, message, Number.isFinite(ra) && ra > 0 ? ra : null);
  }
  return (await res.json()) as T;
}

const post = <T>(path: string, body: unknown, headers?: Record<string, string>) =>
  request<T>(path, { method: "POST", body: JSON.stringify(body), headers });
const bearer = (): Record<string, string> => {
  const t = getToken();
  return t ? { Authorization: `Bearer ${t}` } : {};
};
const q = encodeURIComponent;

export const api = {
  health: () => request<Health>("/api/health"),
  scenarios: () => request<ScenarioSummary[]>("/api/scenarios"),
  createRun: (body: CreateRun) => post<CreateRunResp>("/api/runs", body, bearer()),
  me: () => request<MeResp>("/api/me", { headers: bearer() }),
  tasks: () => request<TaskInfo[]>("/api/tasks"),
  workbench: (task: string) => request<Workbench>(`/api/tasks/${q(task)}/workbench`),
  preview: (task: string, files: Record<string, string>) => post<WorkbenchPreview>(`/api/tasks/${q(task)}/preview`, { files }),
  attempts: (id: string) => request<AttemptOut[]>(`/api/runs/${q(id)}/attempts`),
  steps: (id: string) => request<StepOut[]>(`/api/runs/${q(id)}/steps`),
  bundle: (id: string) => request<Bundle>(`/api/runs/${q(id)}/bundle`),
  bundleUrl: (id: string) => `${API_BASE}/api/runs/${q(id)}/bundle`,
  runs: (limit = 50, f: { state?: string; verdict?: string; mode?: string } = {}) => {
    const p = new URLSearchParams({ limit: String(limit) });
    for (const [k, v] of Object.entries(f)) if (v) p.set(k, v);
    return request<RunSummary[]>(`/api/runs?${p.toString()}`);
  },
  run: (id: string) => request<RunDetail>(`/api/runs/${q(id)}`),
  events: (id: string, after = 0, limit = 1000) =>
    request<EventOut[]>(`/api/runs/${q(id)}/events?after=${after}&limit=${limit}`),
  patches: (id: string) => request<PatchOut[]>(`/api/runs/${q(id)}/patches`),
  transcript: (id: string, patch: number) => request<TranscriptResp>(`/api/runs/${q(id)}/transcript?patch=${patch}`),
  certificate: (id: string) => request<CertificateResp>(`/api/runs/${q(id)}/certificate`),
  chain: (id: string) => request<ChainResp>(`/api/runs/${q(id)}/chain`),
  verify: (body: VerifyReq) => post<VerifyReport>("/api/verify", body),
  tamper: (body: TamperReq) => post<TamperResp>("/api/verify/tamper", body),
  benchmark: () => request<Scorecard>("/api/benchmark"),
  liveSweep: () => request<LiveSweep>("/api/benchmark/live-llm"),
  trustRoot: () => request<TrustRoot>("/api/trust-root"),
  streamUrl: (id: string) => `${API_BASE}/api/runs/${q(id)}/stream`,
};
