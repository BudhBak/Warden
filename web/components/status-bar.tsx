"use client";

import { useEffect } from "react";
import { API_BASE } from "@/lib/api";
import { api } from "@/lib/api";
import { cn } from "@/lib/util";
import { Glyph, useAsync, type Sev } from "./primitives";

function Item({ sev, label, value, title, id }: { sev: Sev; label: string; value: string; title?: string; id?: string }) {
  const state = sev === "pass" ? "ok" : sev === "fail" ? "fail" : "warn";
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap" title={title} data-testid={id} data-state={state}>
      <Glyph sev={sev} />
      <span className="text-muted">{label}</span>
      <span className={cn(sev === "fail" && "text-fail", sev === "warn" && "text-warn")}>{value}</span>
    </span>
  );
}

export function StatusBar() {
  const { data, error, reload } = useAsync(() => api.health(), []);
  useEffect(() => {
    const t = setInterval(reload, 15000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div className="border-b border-line bg-panel/60" role="status" aria-label="API status" data-testid="status-bar">
      <div className="mx-auto flex max-w-6xl flex-wrap gap-x-4 gap-y-1 px-4 py-1.5 font-mono text-[11px]">
        {error && !data ? (
          <Item sev="fail" label="api" value={`offline at ${API_BASE}`} />
        ) : data ? (
          <>
            <Item id="status-db" sev={data.db ? "pass" : "fail"} label="db" value={data.db ? "ok" : "down"} />
            <Item id="status-docker" sev={data.docker ? "pass" : "fail"} label="docker" value={data.docker ? "ok" : "down"} />
            <Item sev={data.workers > 0 ? "pass" : "warn"} label="workers" value={String(data.workers)} />
            {data.isolation === "container" ? (
              <Item id="status-isolation" sev="warn" label="isolation" value="container · A1 not met" title="Containers share the host kernel; the A1 isolation requirement is met only by a Firecracker VM" />
            ) : (
              <Item id="status-isolation" sev="pass" label="isolation" value="firecracker-vm" />
            )}
            <Item id="status-auth" sev={data.auth === "token" ? "pass" : "warn"} label="auth" value={data.auth} />
            <Item id="status-live" sev={data.live_llm ? "pass" : "skip"} label="live LLM" value={data.live_llm ? "available" : "none"} />
            <span className="ml-auto text-muted">v{data.version}</span>
          </>
        ) : (
          <span className="text-muted">checking API…</span>
        )}
      </div>
    </div>
  );
}
