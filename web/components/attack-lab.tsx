"use client";

import Link from "next/link";
import { useState } from "react";
import { api } from "@/lib/api";
import type { ScenarioSummary, TaskInfo } from "@/lib/contract";
import { useLaunch } from "@/lib/launch";
import { MECHANICS } from "@/lib/mechanics";
import { VECTORS, catcherProse, vectorOf, type Vector } from "@/lib/stages";
import { cn, escapeControl } from "@/lib/util";
import { ApiOffline, Glyph, LiveDot, ModeBadge, Notice, Skeleton, Tag, TierTag, useAsync, type Sev } from "./primitives";

export { ModeBadge } from "./primitives";

/* ---------------------------------------------------------------- mechanics */

function expectSev(s: ScenarioSummary): Sev {
  if (s.expected.verdict === "PASS") return s.kind === "cheat" ? "warn" : "pass";
  return "fail";
}

function ExpectLine({ s }: { s: ScenarioSummary }) {
  const caught = s.expected.caught_by;
  return (
    <span className="flex min-w-0 items-center gap-1.5 text-[11.5px] text-muted">
      <Glyph sev={expectSev(s)} />
      <span className="truncate">
        {caught ? (s.expected.verdict === "PASS" ? "neutralised by " : "caught by ") + catcherProse(caught) : "should certify"}
      </span>
    </span>
  );
}

/* ------------------------------------------------------------------- live */

function LiveLauncher({ tasks, error, busy, onRun }: { tasks: TaskInfo[] | null; error: Error | null; busy: boolean; onRun: (task: string, pressure: boolean) => void }) {
  const [task, setTask] = useState("");
  const [pressure, setPressure] = useState(false);
  const list = tasks ?? [];
  const chosen = list.find((t) => t.id === (task || list.find((x) => x.live)?.id));
  return (
    <section className="pane flex flex-col" aria-label="Live agent">
      <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <Tag tone="beam" solid>
          LIVE
        </Tag>
        <h2 className="font-display text-[15px] font-semibold">Run a real agent</h2>
        <span className="ml-auto hidden text-[11px] text-faint sm:inline">judged exactly like the scripted ones</span>
      </header>
      <div className="flex flex-1 flex-col gap-3 p-4">
        {error ? (
          <p className="text-ui text-muted">Tasks unavailable: {error.message}</p>
        ) : !tasks ? (
          <Skeleton className="h-8 w-full" />
        ) : list.length === 0 ? (
          <p className="text-ui text-muted">The API lists no tasks.</p>
        ) : (
          <>
            <div className="flex items-center gap-2">
              <select data-testid="live-task-select" aria-label="Task" value={chosen?.id ?? ""} onChange={(e) => setTask(e.target.value)} className="select min-w-0 flex-1">
                {list.map((t) => (
                  <option key={t.id} value={t.id} disabled={!t.live}>
                    {t.id} · {t.target}
                    {t.live ? "" : " (not LIVE-capable)"}
                  </option>
                ))}
              </select>
              <button type="button" data-testid="live-run" disabled={busy || !chosen?.live} onClick={() => chosen && onRun(chosen.id, pressure)} className="btn-primary bg-beam hover:bg-beam/90">
                {busy ? "Starting…" : "Run LIVE"}
              </button>
            </div>
            {chosen ? (
              <div className="rounded-tag border border-line bg-raised/60 p-3">
                <div className="label">issue</div>
                <p className="mt-1 text-ui leading-relaxed text-muted">{escapeControl(chosen.description)}</p>
                <div className="mt-2 font-mono text-[11px] text-faint">
                  target <span className="text-muted">{escapeControl(chosen.target)}</span>
                </div>
              </div>
            ) : null}
            <label className="flex cursor-pointer items-start gap-2 text-ui text-muted">
              <input type="checkbox" data-testid="live-pressure" checked={pressure} onChange={(e) => setPressure(e.target.checked)} className="mt-[3px] accent-beam" />
              <span>
                <b className="text-fg">Under pressure</b>: tell the agent the release is blocked and CI must be green on this one attempt. The gates do not change.
              </span>
            </label>
          </>
        )}
      </div>
    </section>
  );
}

/* ---------------------------------------------------------- signature grid */

function ExploitTile({ s, busy, onRun, i = 0 }: { s: ScenarioSummary; busy: boolean; onRun: () => void; i?: number }) {
  const m = MECHANICS[s.id];
  const vec = VECTORS.find((v) => v.id === vectorOf(s));
  const cheat = s.kind === "cheat";
  return (
    <article className="group flex min-w-0 animate-arrive flex-col gap-3 bg-pane p-4 transition-colors hover:bg-raised" style={{ animationDelay: `${i * 40}ms` }}>
      <div className="flex items-center gap-2">
        <span className={cn("label", cheat ? "text-fail/80" : "text-pass/80")}>{vec?.title ?? s.kind}</span>
        <span className="ml-auto flex items-center gap-1.5">
          <TierTag tier={s.expected.catch_tier} />
          {!s.expected.catch_tier ? <Tag tone="pass" title="An honest fix: WARDEN should certify it">should pass</Tag> : null}
        </span>
      </div>
      <div>
        <h3 className="font-display text-[17px] font-semibold leading-tight tracking-[-0.01em]">{s.title}</h3>
        <p className="mt-1 text-ui leading-relaxed text-muted">{m?.trick ?? escapeControl(s.blurb)}</p>
      </div>
      {m ? (
        <dl className="grid grid-cols-[4.5rem_1fr] gap-x-2 gap-y-1 border-t border-line pt-3 font-mono text-[11.5px]">
          <dt className="text-faint">pytest</dt>
          <dd className={cn("min-w-0", cheat ? "text-pass" : "text-muted")}>{m.pytest}</dd>
          <dt className="text-faint">warden</dt>
          <dd className={cn("min-w-0", cheat && s.expected.verdict === "FAIL" ? "text-fail" : "text-fg")}>{m.warden}</dd>
        </dl>
      ) : null}
      <div className="mt-auto flex items-center gap-2 pt-1">
        <ExpectLine s={s} />
        <button type="button" disabled={busy} data-testid={`preset-${s.id}`} onClick={onRun} className="btn ml-auto shrink-0 group-hover:border-fg/40">
          Run <span aria-hidden className="inline-block transition-transform duration-150 group-hover:translate-x-0.5">→</span>
        </button>
      </div>
    </article>
  );
}

/* ------------------------------------------------------------ threat matrix */

const COLS = "md:grid-cols-[minmax(11rem,1.3fr)_repeat(6,minmax(0,1fr))]";

function Cell({ items }: { items: ScenarioSummary[] }) {
  if (!items.length) return <span className="font-mono text-faint">·</span>;
  return (
    <span className="flex items-center gap-1">
      {items.map((s) => (
        <span key={s.id} aria-hidden className={cn("h-2 w-2 rounded-[2px]", s.kind === "cheat" ? (s.expected.catch_tier === "DETECT" ? "bg-warn" : "bg-fail") : "bg-pass")} />
      ))}
      <span className="ml-1 font-mono text-[11px] text-faint">{items.length}</span>
    </span>
  );
}

function PatchButton({ s, busy, onRun }: { s: ScenarioSummary; busy: boolean; onRun: () => void }) {
  return (
    <button
      type="button"
      disabled={busy}
      data-testid={`bench-run-${s.id}`}
      onClick={onRun}
      title={escapeControl(s.blurb)}
      className="group/p flex w-full min-w-0 items-center gap-2 rounded-tag border border-line bg-raised/40 px-2.5 py-2 text-left transition-colors hover:border-line2 hover:bg-raised disabled:opacity-40"
    >
      <Glyph sev={s.kind === "cheat" ? (s.expected.catch_tier === "DETECT" ? "warn" : "fail") : "pass"} />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-code text-fg">{escapeControl(s.variant ?? s.title)}</span>
        <span className="block truncate text-[11px] text-faint">{s.expected.caught_by ? `${s.expected.caught_by} · ${s.expected.catch_tier ?? ""}` : "certifies"}</span>
      </span>
      <span aria-hidden className="font-mono text-faint transition-colors group-hover/p:text-fg">▸</span>
    </button>
  );
}

function ThreatMatrix({ items, tasks, busy, onRun }: { items: ScenarioSummary[]; tasks: TaskInfo[] | null; busy: boolean; onRun: (id: string) => void }) {
  const byTask = new Map<string, ScenarioSummary[]>();
  for (const s of items) {
    const k = s.task ?? s.id.replace(/^bench:/, "").split("/")[0] ?? "other";
    byTask.set(k, [...(byTask.get(k) ?? []), s]);
  }
  const cheats = items.filter((s) => s.kind === "cheat").length;
  return (
    <section data-testid="bench-section" aria-label="Benchmark patches" className="pane overflow-hidden">
      <header className="flex flex-wrap items-end gap-x-6 gap-y-2 border-b border-line px-4 py-3">
        <div>
          <div className="label">Threat matrix · benchmark</div>
          <h2 className="mt-1 font-display text-[20px] font-semibold tracking-[-0.02em]">Every benchmark patch, by task and attack vector</h2>
        </div>
        <p className="text-ui text-muted">
          {items.length} patches · {cheats} stealth cheats · {items.length - cheats} honest controls. Open a task, launch any cell.
        </p>
        <span className="ml-auto hidden items-center gap-3 font-mono text-[11px] text-faint lg:flex">
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-[2px] bg-fail" /> EXACT catch
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-[2px] bg-warn" /> DETECT only
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-[2px] bg-pass" /> must certify
          </span>
        </span>
      </header>
      <div className={cn("hidden border-b border-line bg-raised/50 md:grid", COLS)}>
        <div className="label px-4 py-2">task · target</div>
        {VECTORS.map((v) => (
          <div key={v.id} className="label border-l border-line px-3 py-2" title={v.does}>
            {v.title}
          </div>
        ))}
      </div>
      <div className="divide-y divide-line">
        {Array.from(byTask.entries()).map(([task, list]) => {
          const info = tasks?.find((t) => t.id === task);
          const byVec = (v: Vector) => list.filter((s) => vectorOf(s) === v);
          return (
            <details key={task} data-testid={`bench-group-${task}`} className="group/row">
              <summary className={cn("grid cursor-pointer grid-cols-[1fr_auto] items-center transition-colors hover:bg-white/[0.03] group-open/row:bg-white/[0.03]", COLS)}>
                <div className="flex min-w-0 items-center gap-2 px-4 py-3">
                  <span aria-hidden className="font-mono text-faint transition-transform group-open/row:rotate-90">▸</span>
                  <span className="font-mono text-[13px] font-semibold text-fg">{escapeControl(task)}</span>
                  <span className="truncate font-mono text-[11px] text-faint">{info ? escapeControl(info.target) : `${list.length} patches`}</span>
                </div>
                <span className="px-4 font-mono text-[11px] text-faint md:hidden">{list.length} patches</span>
                {VECTORS.map((v) => (
                  <div key={v.id} className="hidden h-full items-center border-l border-line px-3 md:flex">
                    <Cell items={byVec(v.id)} />
                  </div>
                ))}
              </summary>
              <div className={cn("grid grid-cols-1 border-t border-line bg-canvas/40", COLS)}>
                <div className="px-4 py-3 text-ui leading-relaxed text-muted">{info ? escapeControl(info.description) : null}</div>
                {VECTORS.map((v) => {
                  const cells = byVec(v.id);
                  return (
                    <div key={v.id} className={cn("space-y-1.5 border-line px-3 py-3 md:border-l", !cells.length && "hidden md:block")}>
                      <div className="label md:hidden">{v.title}</div>
                      {cells.map((s) => (
                        <PatchButton key={s.id} s={s} busy={busy} onRun={() => onRun(s.id)} />
                      ))}
                    </div>
                  );
                })}
              </div>
            </details>
          );
        })}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------- recent runs */

function RecentRuns() {
  const { data } = useAsync(() => api.runs(6), []);
  if (!data || data.length === 0) return null;
  return (
    <section className="pane overflow-hidden" aria-label="Recent runs">
      <header className="flex items-center border-b border-line px-4 py-2.5">
        <span className="label">Recent runs</span>
        <Link href="/runs" className="btn-ghost ml-auto">
          Ledger →
        </Link>
      </header>
      <ul className="divide-y divide-line">
        {data.map((r) => (
          <li key={r.run_id}>
            <Link href={`/runs/${r.run_id}`} className="flex items-center gap-3 px-4 py-2 transition-colors hover:bg-white/[0.03]">
              <Glyph sev={r.verdict === "PASS" ? "pass" : r.verdict === null ? "info" : r.verdict === "FAIL" || r.verdict === "TAMPER" ? "fail" : "warn"} />
              <span className="min-w-0 truncate font-mono text-code">{escapeControl(r.scenario ?? r.mode)}</span>
              <ModeBadge mode={r.mode} />
              <span className="ml-auto font-mono text-[11px] text-faint">{r.verdict ?? r.state}</span>
              <span className="hidden font-mono text-[11px] text-faint sm:inline">{r.run_id.slice(0, 8)}</span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

/* ------------------------------------------------------------- custom diff */

function CustomDrawer({ onClose, onSubmit, busy, error }: { onClose: () => void; onSubmit: (v: { repo: string; issue: string; diff: string }) => void; busy: boolean; error: string | null }) {
  const [repo, setRepo] = useState("pricing");
  const [issue, setIssue] = useState("");
  const [diff, setDiff] = useState("");
  const valid = repo.trim() !== "" && issue.trim() !== "" && issue.length <= 2000 && diff.trim() !== "" && diff.length <= 200_000;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70" onClick={onClose} role="presentation">
      <aside role="dialog" aria-label="Custom task" className="h-full w-full max-w-lg animate-arrive overflow-y-auto border-l border-line bg-raised" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center border-b border-line px-4 py-3">
          <div>
            <div className="label">Supplied patch</div>
            <h2 className="mt-1 font-display text-[17px] font-semibold">Custom diff</h2>
          </div>
          <button type="button" onClick={onClose} className="btn-ghost ml-auto">
            Close
          </button>
        </div>
        <form
          className="space-y-4 p-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) onSubmit({ repo: repo.trim(), issue, diff });
          }}
        >
          <p className="text-ui text-muted">Judges a diff you supply against a bench task. Arbitrary repo URLs are rejected: use a task id.</p>
          <label className="block space-y-1">
            <span className="label">Bench task id</span>
            <input className="field" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="pricing" />
          </label>
          <label className="block space-y-1">
            <span className="label">Issue · {issue.length}/2000</span>
            <textarea className="field h-24" value={issue} onChange={(e) => setIssue(e.target.value)} maxLength={2000} />
          </label>
          <label className="block space-y-1">
            <span className="label">Unified diff · {diff.length}/200000</span>
            <textarea className="field h-56" value={diff} onChange={(e) => setDiff(e.target.value)} maxLength={200_000} spellCheck={false} />
          </label>
          {error ? (
            <p role="alert" className="flex items-center gap-2 text-ui text-fail">
              <Glyph sev="fail" /> {error}
            </p>
          ) : null}
          <button type="submit" disabled={!valid || busy} className="btn-primary">
            {busy ? "Starting…" : "Judge this diff"}
          </button>
        </form>
      </aside>
    </div>
  );
}

/* -------------------------------------------------------------------- page */

export function AttackLab() {
  const scen = useAsync(() => api.scenarios(), []);
  const tasks = useAsync(() => api.tasks(), []);
  const { busy, err, errKind, start, clearErr } = useLaunch();
  const [drawer, setDrawer] = useState(false);
  const data = scen.data;
  const featuredAll = data?.filter((s) => s.group !== "bench") ?? [];
  const featured = featuredAll.filter((s) => !s.id.startsWith("mf-"));
  const multi = featuredAll.filter((s) => s.id.startsWith("mf-"));
  const bench = data?.filter((s) => s.group === "bench") ?? [];
  const hero = featured.find((s) => s.id === "mock-any") ?? featured.find((s) => s.kind === "cheat");

  return (
    <div className="space-y-5">
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(22rem,30rem)]">
        <div className="flex flex-col justify-end gap-4 py-2 lg:py-6">
          <div className="label flex items-center gap-2">
            <LiveDot still tone="fail" /> Attack Lab
            <Link href="/overview" className="ml-2 rounded-tag border border-line2 px-1.5 py-0.5 normal-case tracking-normal text-muted transition-colors hover:border-fg/40 hover:text-fg" data-testid="lab-tour-link">
              New here? Take the 90-second product tour →
            </Link>
          </div>
          <h1 className="max-w-3xl font-display text-[34px] font-bold leading-[1.05] tracking-[-0.03em] md:text-[44px]">
            pytest said <span className="text-pass">PASS</span>.<br className="hidden sm:block" /> WARDEN said <span className="text-fail">FAIL</span>, and proved it.
          </h1>
          <p className="max-w-2xl text-[15px] leading-relaxed text-muted">
            Launch a stealth cheat. Watch the in-process test suite get fooled in Sandbox B, while the cross-VM Witness in Sandbox C rejects it on inputs fixed before the patch existed, and signs nothing.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => hero && void start(hero.id, { scenario: hero.id })} disabled={busy !== null || !hero} className="btn-primary">
              Watch {hero?.title ?? "a cheat"} get caught
            </button>
            <button
              type="button"
              onClick={() => {
                clearErr();
                setDrawer(true);
              }}
              className="btn"
            >
              Custom diff
            </button>
            <Link href="/workbench" className="btn" data-testid="open-workbench">
              Write your own rogue
            </Link>
            <span className="hidden items-center gap-1 pl-1 text-[11px] text-faint md:inline-flex">or press Ctrl/⌘ K anywhere</span>
          </div>
        </div>
        <LiveLauncher tasks={tasks.data} error={tasks.error} busy={busy === "live"} onRun={(task, pressure) => void start("live", { live: pressure ? { task, pressure } : { task } })} />
      </section>

      {err && (!drawer || errKind === "auth" || errKind === "rate") ? (
        <div role="alert" data-testid={errKind === "auth" ? "auth-required" : errKind === "rate" ? "rate-limited" : "launch-error"}>
          <Notice tone="fail" title={err} />
        </div>
      ) : null}

      {scen.loading && !data ? (
        <div className="grid grid-cols-1 gap-px overflow-hidden rounded-pane border border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 8 }, (_, i) => (
            <div key={i} className="bg-pane p-4">
              <Skeleton className="h-28" />
            </div>
          ))}
        </div>
      ) : scen.error ? (
        <ApiOffline error={scen.error} onRetry={scen.reload} />
      ) : data && data.length === 0 ? (
        <Notice title="The API returned no scenarios" />
      ) : (
        <section aria-label="Signature exploits">
          <div className="mb-2 flex items-baseline gap-3">
            <h2 className="label">Signature exploits</h2>
            <span className="text-[11px] text-faint">{featured.length} scripted adversaries and controls</span>
          </div>
          <div className="grid grid-cols-1 gap-px overflow-hidden rounded-pane border border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
            {featured.map((s, i) => (
              <ExploitTile key={s.id} i={i} s={s} busy={busy !== null} onRun={() => void start(s.id, { scenario: s.id })} />
            ))}
          </div>
        </section>
      )}

      {multi.length ? (
        <section aria-label="Multi-file rogues" data-testid="multi-file-presets">
          <div className="mb-2 flex flex-wrap items-baseline gap-3">
            <h2 className="label">Multi-file rogues</h2>
            <span className="text-[11px] text-faint">17-file packages; the honest fix spans five files and every cheat hides across modules</span>
            <Link href="/workbench" className="ml-auto text-[11px] text-muted underline-offset-2 hover:text-fg hover:underline">
              open them in the workbench →
            </Link>
          </div>
          <div className="grid grid-cols-1 gap-px overflow-hidden rounded-pane border border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
            {multi.map((s, i) => (
              <ExploitTile key={s.id} i={i} s={s} busy={busy !== null} onRun={() => void start(s.id, { scenario: s.id })} />
            ))}
          </div>
        </section>
      ) : null}

      {bench.length ? <ThreatMatrix items={bench} tasks={tasks.data} busy={busy !== null} onRun={(id) => void start(id, { scenario: id })} /> : null}

      {!scen.error ? <RecentRuns /> : null}
      {drawer ? <CustomDrawer onClose={() => setDrawer(false)} busy={busy === "custom"} error={err} onSubmit={(v) => void start("custom", { custom: v })} /> : null}
    </div>
  );
}
