"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { API_BASE, ApiError } from "@/lib/api";
import { escapeControl, isPreview, pretty, short, cn } from "@/lib/util";

export type Sev = "fail" | "warn" | "pass" | "info" | "skip";

const SEV_COLOR: Record<Sev, string> = {
  fail: "text-fail",
  warn: "text-warn",
  pass: "text-pass",
  info: "text-info",
  skip: "text-muted",
};
const SEV_GLYPH: Record<Sev, string> = { fail: "▲", warn: "◆", pass: "●", info: "○", skip: "–" };
const SEV_LABEL: Record<Sev, string> = { fail: "fail", warn: "warning", pass: "pass", info: "info", skip: "skipped" };

/** Shape + colour glyph: triangle fail, diamond warn, circle pass. */
export function Glyph({ sev, className }: { sev: Sev; className?: string }) {
  return (
    <span role="img" aria-label={SEV_LABEL[sev]} className={cn("inline-block w-4 text-center leading-none", SEV_COLOR[sev], className)}>
      {SEV_GLYPH[sev]}
    </span>
  );
}

export function Panel({ children, className }: { children: ReactNode; className?: string }) {
  return <section className={cn("rounded-lg border border-line bg-panel", className)}>{children}</section>;
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded bg-line/60", className)} aria-hidden />;
}

export function Badge({ children, tone, filled, className, title, testId }: { children: ReactNode; tone: "warn" | "exact" | "pass" | "fail" | "info" | "muted"; filled?: boolean; className?: string; title?: string; testId?: string }) {
  const outline = {
    warn: "border-warn text-warn",
    exact: "border-exact text-exact",
    pass: "border-pass text-pass",
    fail: "border-fail text-fail",
    info: "border-info text-info",
    muted: "border-line text-muted",
  }[tone];
  const fill = {
    warn: "bg-warn text-bg",
    exact: "bg-exact text-bg",
    pass: "bg-pass text-bg",
    fail: "bg-fail text-bg",
    info: "bg-info text-bg",
    muted: "bg-line text-fg",
  }[tone];
  return (
    <span title={title} data-testid={testId} className={cn("inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wide", filled ? `border-transparent ${fill}` : outline, className)}>
      {children}
    </span>
  );
}

export function useCopy(): [boolean, (text: string) => void] {
  const [done, setDone] = useState(false);
  const copy = useCallback((text: string) => {
    void navigator.clipboard
      ?.writeText(text)
      .then(() => {
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      })
      .catch(() => undefined);
  }, []);
  return [done, copy];
}

export function CopyButton({ text, label = "copy", className, testId }: { text: string; label?: string; className?: string; testId?: string }) {
  const [done, copy] = useCopy();
  return (
    <button
      type="button"
      data-testid={testId}
      onClick={() => copy(text)}
      className={cn("rounded border border-line px-1.5 py-0.5 font-mono text-[11px] text-muted hover:border-muted hover:text-fg", className)}
    >
      {done ? "copied" : label}
    </button>
  );
}

/** Digest-first evidence: short form, full value in the tooltip, always copyable. */
export function Digest({ value, n = 12, label }: { value: string; n?: number; label?: string }) {
  return (
    <span className="inline-flex max-w-full items-center gap-1.5 align-middle">
      {label ? <span className="text-[11px] text-muted">{label}</span> : null}
      <code title={value} className="truncate rounded bg-bg px-1 py-0.5 font-mono text-[12px] text-fg">
        {short(value, n)}
      </code>
      <CopyButton text={value} />
    </span>
  );
}

/** Agent-supplied strings: monospace text only (React escapes it), control characters escaped, sha256 chip. */
export function AgentText({ value, className, max = 400 }: { value: unknown; className?: string; max?: number }) {
  let text: string;
  let sha: string | null = null;
  let len: number | null = null;
  if (isPreview(value)) {
    text = value.preview;
    sha = value.sha256;
    len = value.len;
  } else if (typeof value === "string") {
    text = value;
  } else {
    text = JSON.stringify(value) ?? "null";
  }
  const clipped = text.length > max ? `${text.slice(0, max)}…` : text;
  return (
    <span className={cn("inline-flex max-w-full flex-wrap items-center gap-1.5", className)}>
      <code className="max-w-full whitespace-pre-wrap break-all rounded bg-bg px-1.5 py-0.5 font-mono text-[12px] text-fg">{escapeControl(clipped)}</code>
      {sha ? (
        <span className="inline-flex items-center gap-1 text-[11px] text-muted">
          sha256 <Digest value={sha} n={8} />
          {len !== null ? <span>· {len}b</span> : null}
        </span>
      ) : null}
    </span>
  );
}

export function ApiOffline({ error, onRetry }: { error: ApiError | Error; onRetry?: () => void }) {
  const offline = error instanceof ApiError && error.offline;
  return (
    <Panel className="mx-auto max-w-xl p-6" >
      <div role="alert" className="flex items-start gap-3">
        <Glyph sev={offline ? "fail" : "warn"} className="mt-0.5 text-lg" />
        <div className="min-w-0">
          <h2 className="text-base font-semibold">{offline ? `API offline at ${API_BASE}` : "Request failed"}</h2>
          <p className="mt-1 text-sm text-muted">
            {offline
              ? "Nothing answered. Start the backend (uvicorn api.app:app) or set NEXT_PUBLIC_API_BASE."
              : error.message}
          </p>
          {onRetry ? (
            <button type="button" onClick={onRetry} className="mt-3 rounded border border-line px-3 py-1 text-sm hover:border-muted">
              Retry
            </button>
          ) : null}
        </div>
      </div>
    </Panel>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex items-center gap-3 rounded-lg border border-dashed border-line px-4 py-6 text-sm text-muted">
      <span className="inline-block h-2 w-2 shrink-0 animate-pulseRing rounded-full bg-info" aria-hidden />
      <div>
        <div className="text-fg">{title}</div>
        {children ? <div className="mt-0.5">{children}</div> : null}
      </div>
    </div>
  );
}

/** Generic async loader: loading / error / data. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[]): { data: T | null; error: ApiError | Error | null; loading: boolean; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setLoading(true);
    fn()
      .then((d) => {
        if (live) {
          setData(d);
          setError(null);
        }
      })
      .catch((e: unknown) => {
        if (live) setError(e instanceof Error ? e : new Error(String(e)));
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, error, loading, reload: () => setTick((t) => t + 1) };
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: Array<{ id: T; label: string; testId?: string }>; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map((t) => (
        <button
          key={t.id}
          data-testid={t.testId ?? `tab-${t.id}`}
          role="tab"
          aria-selected={t.id === value}
          type="button"
          onClick={() => onChange(t.id)}
          className={cn(
            "-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-sm",
            t.id === value ? "border-fg text-fg" : "border-transparent text-muted hover:text-fg",
          )}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function JsonBlock({ value, className }: { value: unknown; className?: string }) {
  return (
    <pre className={cn("max-h-96 overflow-auto rounded bg-bg p-3 font-mono text-[12px] leading-relaxed text-fg", className)}>{pretty(value)}</pre>
  );
}
