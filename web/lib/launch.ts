"use client";

import { useRouter } from "next/navigation";
import { useCallback, useState } from "react";
import { ApiError, api, requestToken } from "./api";
import type { CreateRun } from "./contract";

export type LaunchErr = "auth" | "rate" | "other";

export function describeLaunchError(e: unknown, live: boolean): string {
  if (!(e instanceof ApiError)) return String(e);
  if (e.offline) return e.message;
  if (e.status === 401) return "An API token is required to start runs.";
  if (e.status === 429) return `Rate limited: retry in ${e.retryAfter ?? "a few"} s.`;
  if (e.status === 503 && live) return "No LLM provider is configured on the server, so a LIVE agent cannot run.";
  return `${e.code}: ${e.message}`;
}

/** One launch path for the Attack Lab, the threat matrix and the command palette. A 401 opens the token dialog. */
export function useLaunch() {
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [errKind, setErrKind] = useState<LaunchErr | null>(null);

  const start = useCallback(
    async (key: string, body: CreateRun): Promise<LaunchErr | "ok"> => {
      const live = "live" in body;
      setBusy(key);
      setErr(null);
      setErrKind(null);
      try {
        const r = await api.createRun(body);
        router.push(`/runs/${encodeURIComponent(r.run_id)}`);
        return "ok";
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) requestToken();
        const kind: LaunchErr = e instanceof ApiError && e.status === 401 ? "auth" : e instanceof ApiError && e.status === 429 ? "rate" : "other";
        setErr(describeLaunchError(e, live));
        setErrKind(kind);
        setBusy(null);
        return kind;
      }
    },
    [router],
  );

  return { busy, err, errKind, start, clearErr: () => setErr(null) };
}
