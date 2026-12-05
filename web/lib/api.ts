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

export function verifyCommand(runId: string): string {
  return `curl -s ${API_BASE}/api/trust-root > tr.json && curl -sOJ ${API_BASE}/api/runs/${encodeURIComponent(runId)}/bundle && warden verify --require exact --trust-root tr.json warden-${runId.slice(0, 8)}.bundle.json`;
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

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { Accept: "application/json", ...(init?.body ? { "Content-Type": "application/json" } : {}), ...init?.headers },
      cache: "no-store",
    });
  } catch {
    throw new ApiError("offline", 0, "offline", `API offline at ${API_BASE}`);
  }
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
