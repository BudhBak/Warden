"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { API_BASE, ApiError } from "@/lib/api";
import { cn, escapeControl, isPreview, pretty, short } from "@/lib/util";

/* ------------------------------------------------------------------ signals */

export type Sev = "fail" | "warn" | "pass" | "info" | "skip";

const SEV_COLOR: Record<Sev, string> = {
  fail: "text-fail",
  warn: "text-warn",
  pass: "text-pass",
  info: "text-beam",
  skip: "text-faint",
};
const SEV_GLYPH: Record<Sev, string> = { fail: "▲", warn: "◆", pass: "●", info: "○", skip: "–" };
const SEV_LABEL: Record<Sev, string> = { fail: "fail", warn: "warning", pass: "pass", info: "running", skip: "skipped" };

/** Shape + colour: triangle fail, diamond warn, circle pass, ring running. Readable without colour. */
export function Glyph({ sev, className }: { sev: Sev; className?: string }) {
  return (
    <span role="img" aria-label={SEV_LABEL[sev]} className={cn("inline-block w-3.5 shrink-0 text-center text-[0.85em] leading-none", SEV_COLOR[sev], className)}>
      {SEV_GLYPH[sev]}
    </span>
  );
}

/** The one pulsing element on screen: the live SSE / running pulse. */
export function LiveDot({ tone = "beam", still, className }: { tone?: "beam" | "pass" | "fail" | "warn" | "faint"; still?: boolean; className?: string }) {
  const bg = { beam: "bg-beam", pass: "bg-pass", fail: "bg-fail", warn: "bg-warn", faint: "bg-faint" }[tone];
  return <span aria-hidden className={cn("inline-block h-1.5 w-1.5 shrink-0 rounded-full", bg, !still && "animate-pulse2", className)} />;
}

/* -------------------------------------------------------------------- tags */

export type Tone = "pass" | "fail" | "warn" | "beam" | "muted" | "exact" | "detect";

const TAG: Record<Tone, string> = {
  pass: "border-pass/40 bg-pass/[0.08] text-pass",
  fail: "border-fail/45 bg-fail/[0.08] text-fail",
  warn: "border-warn/40 bg-warn/[0.08] text-warn",
  beam: "border-beam/40 bg-beam/[0.08] text-beam",
  muted: "border-line2 text-muted",
  exact: "border-transparent bg-fg text-canvas",
  detect: "border-line2 text-muted",
};
const TAG_SOLID: Partial<Record<Tone, string>> = {
  pass: "border-transparent bg-pass text-canvas",
  fail: "border-transparent bg-fail text-white",
  warn: "border-transparent bg-warn text-canvas",
  beam: "border-transparent bg-beam text-canvas",
};

export function Tag({ children, tone, solid, className, title, testId }: { children: ReactNode; tone: Tone; solid?: boolean; className?: string; title?: string; testId?: string }) {
  return (
    <span
      title={title}
      data-testid={testId}
      className={cn(
        "inline-flex h-5 shrink-0 items-center gap-1 whitespace-nowrap rounded-tag border px-1.5 font-mono text-[10.5px] font-semibold uppercase tracking-[0.06em]",
        (solid && TAG_SOLID[tone]) || TAG[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

/** Tiers are not colours: EXACT is a solid light tag, DETECT an outlined neutral one. */
export function TierTag({ tier, className }: { tier: string | null | undefined; className?: string }) {
  if (tier === "EXACT") return <Tag tone="exact" className={className} title="EXACT: computed outside the agent's process, from inputs fixed before the patch">EXACT</Tag>;
  if (tier === "DETECT") return <Tag tone="detect" className={className} title="DETECT: evidence only, it can never upgrade a verdict">DETECT</Tag>;
  return null;
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded-[3px] border border-line2 bg-raised px-1 font-mono text-[10.5px] text-muted">{children}</kbd>;
}

/* ------------------------------------------------------------------- panes */

export function Pane({ children, className, label, aside, testId, bodyClass }: { children: ReactNode; className?: string; label?: ReactNode; aside?: ReactNode; testId?: string; bodyClass?: string }) {
  return (
    <section data-testid={testId} className={cn("pane flex min-w-0 flex-col", className)}>
      {label || aside ? (
        <header className="flex min-h-10 items-center gap-3 border-b border-line px-4 py-2">
          <div className="label flex min-w-0 items-center gap-2">{label}</div>
          {aside ? <div className="ml-auto flex min-w-0 items-center gap-2">{aside}</div> : null}
        </header>
      ) : null}
      <div className={cn("min-w-0 flex-1", bodyClass ?? "p-4")}>{children}</div>
    </section>
  );
}

/** Kept for older call sites: an opaque pane without a header. */
export function Panel({ children, className }: { children: ReactNode; className?: string }) {
  return <section className={cn("pane", className)}>{children}</section>;
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse2 rounded-tag bg-white/[0.04]", className)} aria-hidden />;
}

/** A solid one-line status: what exists, and what arrives next. Never a dashed placeholder. */
export function Notice({ title, children, tone = "muted", live }: { title: ReactNode; children?: ReactNode; tone?: "muted" | "fail" | "warn"; live?: boolean }) {
  return (
    <div className={cn("flex items-start gap-3 rounded-tag border bg-raised/60 px-3 py-2.5 text-ui", tone === "fail" ? "border-fail/40" : tone === "warn" ? "border-warn/40" : "border-line")}>
      {live ? <LiveDot className="mt-[7px]" /> : <Glyph sev={tone === "fail" ? "fail" : tone === "warn" ? "warn" : "skip"} className="mt-[3px]" />}
      <div className="min-w-0">
        <div className="text-fg">{title}</div>
        {children ? <div className="mt-0.5 text-muted">{children}</div> : null}
      </div>
    </div>
  );
}

/** Back-compat alias. */
export const Empty = Notice;

/* -------------------------------------------------------------- evidence */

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
      className={cn("inline-flex h-5 items-center rounded-[3px] border border-line px-1.5 font-mono text-[10.5px] text-faint transition-colors hover:border-line2 hover:text-fg", done && "border-pass/40 text-pass", className)}
    >
      {done ? "copied" : label}
    </button>
  );
}

/** Digest-first identity: short form, full value on hover, always copyable. */
export function Digest({ value, n = 12, label, className }: { value: string; n?: number; label?: string; className?: string }) {
  return (
    <span className={cn("inline-flex max-w-full items-center gap-1.5 align-middle", className)}>
      {label ? <span className="font-mono text-[10.5px] uppercase tracking-[0.06em] text-faint">{label}</span> : null}
      <code title={value} className="truncate font-mono text-code text-fg">
        {short(value, n)}
      </code>
      <CopyButton text={value} />
    </span>
  );
}

/** Agent-supplied strings: escaped monospace text only, with the sha256 when the API supplies a preview. */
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
      <code className="max-w-full whitespace-pre-wrap break-all font-mono text-code text-fg">{escapeControl(clipped)}</code>
      {sha ? (
        <span className="inline-flex items-center gap-1 text-[11px] text-faint">
          <Digest value={sha} n={8} label="sha256" />
          {len !== null ? <span>· {len}b</span> : null}
        </span>
      ) : null}
    </span>
  );
}

export function JsonBlock({ value, className }: { value: unknown; className?: string }) {
  return <pre className={cn("max-h-96 overflow-auto rounded-tag border border-line bg-canvas/60 p-3 font-mono text-code text-muted", className)}>{pretty(value)}</pre>;
}

export function ApiOffline({ error, onRetry }: { error: ApiError | Error; onRetry?: () => void }) {
  const offline = error instanceof ApiError && error.offline;
  return (
    <div role="alert" className="pane mx-auto flex max-w-xl items-start gap-3 p-5">
      <Glyph sev={offline ? "fail" : "warn"} className="mt-1" />
      <div className="min-w-0">
        <h2 className="font-display text-[15px] font-semibold">{offline ? `API offline at ${API_BASE || "this origin"}` : "Request failed"}</h2>
        <p className="mt-1 text-ui text-muted">{offline ? "Nothing answered. Start the stack with `warden up`, or set NEXT_PUBLIC_API_BASE." : error.message}</p>
        {onRetry ? (
          <button type="button" onClick={onRetry} className="btn mt-3">
            Retry
          </button>
        ) : null}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ hooks */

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

/** Wall clock that is 0 during server render and hydration (no mismatch), then ticks while `on`. */
export function useNow(ms: number, on = true): number {
  const [now, setNow] = useState(0);
  useEffect(() => {
    setNow(Date.now());
    if (!on) return;
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms, on]);
  return now;
}

/* ------------------------------------------------------------------- tabs */

export function Tabs<T extends string>({ tabs, value, onChange, className }: { tabs: Array<{ id: T; label: ReactNode; testId?: string; count?: number }>; value: T; onChange: (t: T) => void; className?: string }) {
  return (
    <div role="tablist" className={cn("flex gap-0 overflow-x-auto border-b border-line", className)}>
      {tabs.map((t) => (
        <button
          key={t.id}
          data-testid={t.testId ?? `tab-${t.id}`}
          role="tab"
          aria-selected={t.id === value}
          type="button"
          onClick={() => onChange(t.id)}
          className={cn(
            "relative -mb-px inline-flex h-10 items-center gap-2 whitespace-nowrap border-b px-4 text-ui transition-colors",
            t.id === value ? "border-fg text-fg" : "border-transparent text-muted hover:text-fg",
          )}
        >
          {t.label}
          {t.count !== undefined ? <span className="font-mono text-[10.5px] text-faint">{t.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ modes */

export function ModeBadge({ mode, testId }: { mode: "scenario" | "live" | "custom"; testId?: string }) {
  if (mode === "live") return <Tag tone="beam" solid testId={testId} title="A real model wrote this patch">LIVE</Tag>;
  if (mode === "custom") return <Tag tone="muted" testId={testId} title="A diff supplied by hand">SUPPLIED</Tag>;
  return <Tag tone="muted" testId={testId} title="A scripted adversary, not a live model">SCRIPTED</Tag>;
}
