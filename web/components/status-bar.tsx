"use client";

import { useEffect } from "react";
import { API_BASE, api } from "@/lib/api";
import { cn } from "@/lib/util";
import { useAsync, type Sev } from "./primitives";

const DOT: Record<Sev, string> = { pass: "bg-pass", fail: "bg-fail", warn: "bg-warn", info: "bg-beam", skip: "bg-faint" };

function Item({ sev, label, value, title, id }: { sev: Sev; label: string; value: string; title?: string; id?: string }) {
  const state = sev === "pass" ? "ok" : sev === "fail" ? "fail" : "warn";
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap" title={title} data-testid={id} data-state={state}>
      <span aria-hidden className={cn("h-1.5 w-1.5 rounded-full", DOT[sev])} />
      <span className="text-faint">{label}</span>
      <span className={cn("text-muted", sev === "fail" && "text-fail", sev === "warn" && "text-warn")}>{value}</span>
    </span>
  );
}

/** Backend telemetry strip. Polls /api/health every 15 s. */
export function StatusBar() {
  const { data, error, reload } = useAsync(() => api.health(), []);
  useEffect(() => {
    const t = setInterval(reload, 15000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="border-t border-line" role="status" aria-label="API status" data-testid="status-bar">
      <div className="mx-auto flex h-7 w-full max-w-shell items-center gap-x-4 overflow-x-auto px-4 font-mono text-[11px] md:px-6">
        {error && !data ? (
          <Item sev="fail" label="api" value={`offline at ${API_BASE || "this origin"}`} />
        ) : data ? (
          <>
            <Item id="status-db" sev={data.db ? "pass" : "fail"} label="db" value={data.db ? "ok" : "down"} />
            {data.isolation === "firecracker-vm" ? (
              <Item id="status-docker" sev={data.docker ? "pass" : "fail"} label="e2b" value={data.docker ? "ok" : "down"} title="Sandbox backend: E2B Firecracker microVMs (no Docker daemon on this server)" />
            ) : (
              <Item id="status-docker" sev={data.docker ? "pass" : "fail"} label="docker" value={data.docker ? "ok" : "down"} />
            )}
            <Item sev={data.workers > 0 ? "pass" : "warn"} label="workers" value={String(data.workers)} title="Kernel worker threads that pick up queued runs" />
            {data.isolation === "container" ? (
              <Item id="status-isolation" sev="warn" label="sandboxes" value="docker containers · not VM-isolated" title="Docker containers share the host kernel, so certificates from this server do not meet `warden verify --require exact`. Start with `warden up --sandbox e2b` for Firecracker VMs." />
            ) : (
              <Item id="status-isolation" sev="pass" label="sandboxes" value="firecracker VMs" title="Every phase runs in its own Firecracker microVM" />
            )}
            <Item id="status-auth" sev={data.auth === "token" ? "pass" : "warn"} label="auth" value={data.auth === "token" ? "token required" : "open"} title={data.auth === "token" ? "Starting a run needs an API token; reading and verifying are public" : "Anyone who can reach this API can start runs"} />
            <Item id="status-live" sev={data.live_llm ? "pass" : "skip"} label="live agent" value={data.live_llm ? "available" : "no LLM key"} title={data.live_llm ? "LIVE runs can use a real model as the patcher" : "Add GROQ_API_KEY to .env for LIVE agent runs; scripted attacks work without it"} />
            <span className="ml-auto shrink-0 pl-4 text-faint">api {API_BASE ? API_BASE.replace(/^https?:\/\//, "") : "same origin"} · v{data.version}</span>
          </>
        ) : (
          <span className="text-faint">checking API…</span>
        )}
      </div>
    </div>
  );
}
