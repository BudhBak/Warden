import type {
  CertificateResp,
  ChainResp,
  CreateRun,
  CreateRunResp,
  EventOut,
  Health,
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

export class ApiError extends Error {
  constructor(
    public readonly kind: "offline" | "http",
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
  get offline(): boolean {
    return this.kind === "offline";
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
    throw new ApiError("http", res.status, code, message);
  }
  return (await res.json()) as T;
}

const post = <T>(path: string, body: unknown) => request<T>(path, { method: "POST", body: JSON.stringify(body) });
const q = encodeURIComponent;

export const api = {
  health: () => request<Health>("/api/health"),
  scenarios: () => request<ScenarioSummary[]>("/api/scenarios"),
  createRun: (body: CreateRun) => post<CreateRunResp>("/api/runs", body),
  runs: (limit = 50) => request<RunSummary[]>(`/api/runs?limit=${limit}`),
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
  trustRoot: () => request<TrustRoot>("/api/trust-root"),
  streamUrl: (id: string) => `${API_BASE}/api/runs/${q(id)}/stream`,
};
