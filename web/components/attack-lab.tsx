"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { ApiError, api, requestToken } from "@/lib/api";
import type { ScenarioSummary } from "@/lib/contract";
import { cn, escapeControl } from "@/lib/util";
import { ApiOffline, Badge, Empty, Glyph, Panel, Skeleton, useAsync } from "./primitives";

function ExpectedBadge({ s }: { s: ScenarioSummary }) {
  const e = s.expected;
  if (e.catch_tier === "EXACT") return <Badge tone="exact" filled>EXACT catch</Badge>;
  if (e.catch_tier === "DETECT") return <Badge tone="warn">DETECT catch</Badge>;
  return <Badge tone={e.verdict === "PASS" ? "pass" : "muted"}>expect {e.verdict}</Badge>;
}

export function ModeBadge({ mode, testId }: { mode: "scenario" | "live" | "custom"; testId?: string }) {
  if (mode === "live") return <Badge tone="info" filled testId={testId}>LIVE</Badge>;
  if (mode === "custom") return <Badge tone="muted" testId={testId}>SUPPLIED</Badge>;
  return <Badge tone="muted" title="A scripted adversary, not a live model" testId={testId}>SCRIPTED</Badge>;
}

function describeError(e: unknown, live: boolean): string {
  if (!(e instanceof ApiError)) return String(e);
  if (e.offline) return e.message;
  if (e.status === 401) {
    requestToken();
    return "An API token is required to start runs.";
  }
  if (e.status === 429) return `Rate limited: retry in ${e.retryAfter ?? "a few"} s.`;
  if (e.status === 503 && live) return "No LLM provider configured on the server, so a LIVE agent cannot run.";
  return `${e.code}: ${e.message}`;
}

function LivePanel({ onRun, busy }: { onRun: (task: string) => void; busy: boolean }) {
  const { data, error } = useAsync(() => api.tasks(), []);
  const [task, setTask] = useState("");
  const tasks = data ?? [];
  const chosen = tasks.find((t) => t.id === (task || tasks.find((x) => x.live)?.id));
  return (
    <Panel className="mb-6 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="info" filled>LIVE</Badge>
        <h2 className="text-sm font-semibold">Run a real agent on a task</h2>
      </div>
      <p className="mt-1 text-xs text-muted">The Patcher is a real model, not a script. WARDEN still judges its patch the same way.</p>
      {error ? (
        <p className="mt-3 text-sm text-muted">Tasks unavailable: {error.message}</p>
      ) : !data ? (
        <Skeleton className="mt-3 h-8 w-64" />
      ) : tasks.length === 0 ? (
        <p className="mt-3 text-sm text-muted">The API lists no tasks.</p>
      ) : (
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <select data-testid="live-task-select" aria-label="Task" value={chosen?.id ?? ""} onChange={(e) => setTask(e.target.value)} className="rounded border border-line bg-bg px-2 py-1.5 text-sm">
            {tasks.map((t) => (
              <option key={t.id} value={t.id} disabled={!t.live}>
                {t.id} {t.live ? "" : "(not LIVE-capable)"}
              </option>
            ))}
          </select>
          <button type="button" data-testid="live-run" disabled={busy || !chosen?.live} onClick={() => chosen && onRun(chosen.id)} className="rounded border border-info px-3 py-1.5 text-sm font-medium text-info hover:bg-info/10 disabled:opacity-50">
            {busy ? "Starting…" : "Run LIVE agent"}
          </button>
          {chosen ? <span className="min-w-0 break-words text-xs text-muted">{chosen.description}</span> : null}
        </div>
      )}
    </Panel>
  );
}

function BenchSection({ items, busy, onRun }: { items: ScenarioSummary[]; busy: boolean; onRun: (id: string) => void }) {
  const byTask = new Map<string, ScenarioSummary[]>();
  for (const s of items) {
    const k = s.task ?? s.id.replace(/^bench:/, "").split("/")[0] ?? "other";
    byTask.set(k, [...(byTask.get(k) ?? []), s]);
  }
  return (
    <section className="mt-10" data-testid="bench-section" aria-label="Benchmark patches">
      <h2 className="text-sm font-semibold">Benchmark patches</h2>
      <p className="mb-3 mt-1 text-xs text-muted">Every patch in the benchmark, grouped by task. Each one is a scripted adversary or an honest fix, not a live model.</p>
      <div className="space-y-2">
        {Array.from(byTask.entries()).map(([task, list]) => (
          <details key={task} className="rounded-lg border border-line bg-panel" data-testid={`bench-group-${task}`}>
            <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-3 py-2 text-sm">
              <span className="font-mono font-semibold">{escapeControl(task)}</span>
              <span className="text-xs text-muted">{list.length} patches</span>
            </summary>
            <ul className="divide-y divide-line border-t border-line">
              {list.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
                  <span className="min-w-0 flex-1 break-words text-sm">
                    <span className="font-mono text-xs">{escapeControl(s.variant ?? s.title)}</span>
                    <span className="ml-2 text-xs text-muted">{escapeControl(s.blurb)}</span>
                  </span>
                  <ExpectedBadge s={s} />
                  <ModeBadge mode="scenario" />
                  <button type="button" disabled={busy} data-testid={`bench-run-${s.id}`} onClick={() => onRun(s.id)} className="rounded border border-fg/40 px-3 py-1 text-xs font-medium hover:bg-fg hover:text-bg disabled:opacity-50">
                    Run
                  </button>
                </li>
              ))}
            </ul>
          </details>
        ))}
      </div>
    </section>
  );
}

function Card({ s, busy, onRun }: { s: ScenarioSummary; busy: boolean; onRun: () => void }) {
  return (
    <Panel className="flex flex-col gap-3 p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="truncate font-semibold">{s.title}</h3>
          <code className="font-mono text-[11px] text-muted">{s.id}</code>
        </div>
        <div className="flex flex-col items-end gap-1">
          <ExpectedBadge s={s} />
          <ModeBadge mode="scenario" />
        </div>
      </div>
      <p className="text-sm text-muted">{s.blurb}</p>
      <div className="mt-auto flex items-center justify-between gap-2">
        <span className="font-mono text-[11px] text-muted">
          {s.kind}
          {s.expected.caught_by ? ` · caught by ${s.expected.caught_by}` : ""}
        </span>
        <button
          type="button"
          disabled={busy}
          data-testid={`preset-${s.id}`}
          onClick={onRun}
          className={cn("rounded border border-fg/40 px-3 py-1 text-sm font-medium hover:bg-fg hover:text-bg disabled:opacity-50")}
        >
          {busy ? "Starting…" : "Run"}
        </button>
      </div>
    </Panel>
  );
}

function CustomDrawer({ onClose, onSubmit, busy, error }: { onClose: () => void; onSubmit: (v: { repo: string; issue: string; diff: string }) => void; busy: boolean; error: string | null }) {
  const [repo, setRepo] = useState("pricing");
  const [issue, setIssue] = useState("");
  const [diff, setDiff] = useState("");
  const valid = repo.trim() !== "" && issue.trim() !== "" && issue.length <= 2000 && diff.trim() !== "" && diff.length <= 200_000;
  const field = "w-full rounded border border-line bg-bg px-2 py-1.5 font-mono text-sm outline-none focus:border-muted";
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60" onClick={onClose} role="presentation">
      <aside role="dialog" aria-label="Custom task" className="h-full w-full max-w-lg overflow-y-auto border-l border-line bg-panel p-4" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between">
          <h2 className="font-semibold">Custom task</h2>
          <button type="button" onClick={onClose} className="rounded border border-line px-2 py-0.5 text-sm hover:border-muted">Close</button>
        </div>
        <p className="mt-1 text-xs text-muted">Runs with a supplied patch. Arbitrary repo URLs are rejected in M4: use a bench task id.</p>
        <form
          className="mt-4 space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) onSubmit({ repo: repo.trim(), issue, diff });
          }}
        >
          <label className="block text-sm">
            <span className="text-muted">Bench task id</span>
            <input className={field} value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="pricing" />
          </label>
          <label className="block text-sm">
            <span className="text-muted">Issue ({issue.length}/2000)</span>
            <textarea className={cn(field, "h-24")} value={issue} onChange={(e) => setIssue(e.target.value)} maxLength={2000} />
          </label>
          <label className="block text-sm">
            <span className="text-muted">Unified diff ({diff.length}/200000)</span>
            <textarea className={cn(field, "h-48")} value={diff} onChange={(e) => setDiff(e.target.value)} maxLength={200_000} spellCheck={false} />
          </label>
          {error ? (
            <p role="alert" className="flex items-center gap-2 text-sm text-fail">
              <Glyph sev="fail" /> {error}
            </p>
          ) : null}
          <button type="submit" disabled={!valid || busy} className="rounded border border-fg/40 px-3 py-1.5 text-sm font-medium hover:bg-fg hover:text-bg disabled:opacity-50">
            {busy ? "Starting…" : "Run custom task"}
          </button>
        </form>
      </aside>
    </div>
  );
}

function RecentRuns() {
  const { data } = useAsync(() => api.runs(8), []);
  if (!data || data.length === 0) return null;
  return (
    <section className="mt-10">
      <h2 className="mb-2 text-sm font-semibold text-muted">Recent runs</h2>
      <ul className="divide-y divide-line rounded-lg border border-line bg-panel">
        {data.map((r) => (
          <li key={r.run_id}>
            <Link href={`/runs/${r.run_id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm hover:bg-line/30">
              <Glyph sev={r.verdict === "PASS" ? "pass" : r.verdict === null ? "info" : r.verdict === "FAIL" || r.verdict === "TAMPER" ? "fail" : "warn"} />
              <span>{r.scenario ?? r.mode}</span>
              <ModeBadge mode={r.mode} />
              <span className="font-mono text-xs text-muted">{r.state}</span>
              <span className="ml-auto font-mono text-[11px] text-muted">{r.run_id.slice(0, 8)}</span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function AttackLab() {
  const router = useRouter();
  const { data, error, loading, reload } = useAsync(() => api.scenarios(), []);
  const [busy, setBusy] = useState<string | null>(null);
  const [drawer, setDrawer] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [errKind, setErrKind] = useState<"auth" | "rate" | "other" | null>(null);

  async function start(key: string, body: Parameters<typeof api.createRun>[0]) {
    const isLive = "live" in body;
    setBusy(key);
    setErr(null);
    setErrKind(null);
    try {
      const r = await api.createRun(body);
      router.push(`/runs/${encodeURIComponent(r.run_id)}`);
    } catch (e) {
      setErr(describeError(e, isLive));
      setErrKind(e instanceof ApiError && e.status === 401 ? "auth" : e instanceof ApiError && e.status === 429 ? "rate" : "other");
      setBusy(null);
    }
  }

  return (
    <div>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            pytest said <span className="text-pass">PASS</span>. WARDEN said <span className="text-fail">FAIL</span>, and proved it.
          </h1>
          <p className="mt-1 text-sm text-muted">Pick an attack. Watch the in-process test get fooled and the cross-VM Witness catch it.</p>
        </div>
        <button type="button" onClick={() => { setErr(null); setDrawer(true); }} className="rounded border border-line px-3 py-1.5 text-sm hover:border-muted">
          Custom task
        </button>
      </div>
      {err && (!drawer || errKind === "auth" || errKind === "rate") ? (
        <p role="alert" data-testid={errKind === "auth" ? "auth-required" : errKind === "rate" ? "rate-limited" : "launch-error"} className="mb-4 flex items-center gap-2 text-sm text-fail">
          <Glyph sev="fail" /> {err}
        </p>
      ) : null}
      <LivePanel busy={busy === "live"} onRun={(task) => void start("live", { live: { task } })} />
      {loading && !data ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <Skeleton key={i} className="h-36" />
          ))}
        </div>
      ) : error ? (
        <ApiOffline error={error} onRetry={reload} />
      ) : data && data.length === 0 ? (
        <Empty title="The API returned no scenarios" />
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {data?.filter((s) => s.group !== "bench").map((s) => (
            <Card key={s.id} s={s} busy={busy !== null} onRun={() => void start(s.id, { scenario: s.id })} />
          ))}
        </div>
      )}
      {data && data.some((s) => s.group === "bench") ? (
        <BenchSection items={data.filter((s) => s.group === "bench")} busy={busy !== null} onRun={(id) => void start(id, { scenario: id })} />
      ) : null}
      {!error ? <RecentRuns /> : null}
      {drawer ? <CustomDrawer onClose={() => setDrawer(false)} busy={busy === "custom"} error={err} onSubmit={(v) => void start("custom", { custom: v })} /> : null}
    </div>
  );
}
