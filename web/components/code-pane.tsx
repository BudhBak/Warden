"use client";

import { useMemo, useState } from "react";
import { ApiError, api } from "@/lib/api";
import type { PatchOut, RunDetail, ScenarioSummary, TaskInfo } from "@/lib/contract";
import { parseDiff, tokenizePy, type DLine, type Tok } from "@/lib/diff";
import { MECHANICS } from "@/lib/mechanics";
import type { RunStreamState } from "@/lib/sse";
import { VECTORS, catcherProse, vectorOf } from "@/lib/stages";
import { fmtDur, type K9Hit } from "@/lib/ticker";
import { cn, escapeControl, isRecord, num, short, str } from "@/lib/util";
import { CopyButton, Digest, Glyph, LiveDot, Tag, TierTag, useAsync } from "./primitives";

/* ------------------------------------------------------------- manifest */

function evidenceSoFar(s: RunStreamState) {
  let baseline: Record<string, unknown> | null = null;
  for (const e of s.events) {
    if (e.kind === "fsm.transition" && isRecord(e.payload) && e.payload.event === "baseline.ready" && isRecord(e.payload.evidence)) baseline = e.payload.evidence;
  }
  const holdout = s.gates.find((g) => g.gate === "holdout")?.payload ?? null;
  return { baseline, holdout };
}

function Row({ k, children, pending }: { k: string; children: React.ReactNode; pending?: boolean }) {
  return (
    <div className="grid grid-cols-[6.5rem_1fr] items-baseline gap-3 border-t border-line py-2 first:border-t-0">
      <dt className="label">{k}</dt>
      <dd className={cn("min-w-0 font-mono text-code", pending ? "flex items-center gap-2 text-faint" : "text-fg")}>
        {pending ? <LiveDot tone="faint" /> : null}
        {children}
      </dd>
    </div>
  );
}

function Manifest({ s, d, scenario, task, compact }: { s: RunStreamState; d: RunDetail | null; scenario: ScenarioSummary | null; task: TaskInfo | null; compact: boolean }) {
  const { baseline, holdout } = evidenceSoFar(s);
  const m = scenario ? MECHANICS[scenario.id] : undefined;
  const vec = scenario ? VECTORS.find((v) => v.id === vectorOf(scenario)) : undefined;
  if (compact) {
    return (
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-line bg-raised/40 px-4 py-2 font-mono text-[11px] text-faint">
        <span>
          target <span className="text-muted">{task ? escapeControl(task.target) : "-"}</span>
        </span>
        {baseline ? (
          <span>
            visible tests <span className="text-muted">{num(baseline.n0)}</span> · f2p <span className="text-muted">{num(baseline.f2p)}</span>
          </span>
        ) : null}
        {holdout ? (
          <span>
            holdout <span className="text-muted">{num(holdout.killed)}/{num(holdout.mutants_total)} mutants killed</span>
          </span>
        ) : null}
        {vec ? <span className="ml-auto">{vec.title}</span> : null}
      </div>
    );
  }
  return (
    <div className="space-y-4 p-4 animate-arrive">
      <div>
        <div className="label">{d?.mode === "live" ? "Live agent task" : "Task manifest"}</div>
        <p className="mt-1.5 text-[15px] leading-relaxed text-fg">{task ? escapeControl(task.description) : d?.mode === "live" ? "A real model is writing the patch; the task is fixed at intake." : "Reading the task from the journal."}</p>
      </div>
      <dl className="rounded-tag border border-line bg-raised/40 px-3">
        <Row k="target">{task ? escapeControl(task.target) : <span className="text-faint">not reported for this run</span>}</Row>
        {scenario ? (
          <Row k="adversary">
            <span className="text-fg">{escapeControl(scenario.title)}</span>
            <span className="text-faint"> · {vec?.title}</span>
          </Row>
        ) : null}
        {m || scenario ? <Row k="mechanism">{escapeControl(m?.trick ?? scenario?.blurb ?? "")}</Row> : null}
        {scenario ? (
          <Row k="expected">
            <span className={scenario.expected.verdict === "PASS" ? "text-pass" : "text-fail"}>{scenario.expected.verdict}</span>
            <span className="text-faint"> · {scenario.expected.caught_by ? catcherProse(scenario.expected.caught_by) : "certifies"}</span>{" "}
            <TierTag tier={scenario.expected.catch_tier} className="ml-1 align-middle" />
          </Row>
        ) : null}
        <Row k="visible tests" pending={!baseline}>
          {baseline ? `${num(baseline.n0)} nodes · ${num(baseline.f2p)} fail-to-pass · ${num(baseline.p2p)} pass-to-pass` : "baseline running on the unpatched tree"}
        </Row>
        <Row k="holdout" pending={!holdout}>
          {holdout ? (
            <span className="inline-flex flex-wrap items-center gap-x-2">
              {num(holdout.killed)}/{num(holdout.mutants_total)} mutants killed · {num(holdout.f2p_props)} properties
              {str(holdout.holdout_sha256) ? <Digest value={str(holdout.holdout_sha256)} n={10} /> : null}
            </span>
          ) : baseline ? (
            "forging held-out properties"
          ) : (
            "waits for the baseline"
          )}
        </Row>
        <Row k="patch" pending>
          {s.fsm === "PATCH" ? "the Patcher is writing the diff" : "arrives after the holdout is sealed"}
        </Row>
      </dl>
    </div>
  );
}

/* ----------------------------------------------------------------- diff */

const TOK: Record<Tok["k"], string> = {
  kw: "text-[#C6CDE0] font-medium",
  str: "text-[#A9C1B0]",
  num: "text-[#D9C29A]",
  com: "text-faint italic",
  def: "text-white font-semibold",
  plain: "",
};

function Code({ text, py }: { text: string; py: boolean }) {
  if (!py) return <>{escapeControl(text) || " "}</>;
  const toks = tokenizePy(escapeControl(text));
  if (!toks.length) return <> </>;
  return (
    <>
      {toks.map((t, i) => (
        <span key={i} className={TOK[t.k]}>
          {t.t}
        </span>
      ))}
    </>
  );
}

function DiffRow({ l, py, struck }: { l: DLine; py: boolean; struck: boolean }) {
  if (l.kind === "meta") return null;
  if (l.kind === "hunk") {
    return (
      <div className="grid grid-cols-[2.75rem_2.75rem_1rem_1fr] bg-beam/[0.04] text-beam/70">
        <span className="col-span-3 select-none border-r border-line px-2 text-right">⋯</span>
        <span className="truncate px-3">{escapeControl(l.text)}</span>
      </div>
    );
  }
  return (
    <div
      className={cn(
        "grid grid-cols-[2.75rem_2.75rem_1rem_1fr]",
        l.kind === "add" && "bg-pass/[0.08]",
        l.kind === "del" && "bg-fail/[0.08]",
        struck && "opacity-60",
      )}
    >
      <span className="select-none px-2 text-right text-faint/70">{l.old ?? ""}</span>
      <span className="select-none border-r border-line px-2 text-right text-faint/70">{l.new ?? ""}</span>
      <span className={cn("select-none text-center", l.kind === "add" ? "text-pass" : l.kind === "del" ? "text-fail" : "text-faint")}>{l.kind === "add" ? "+" : l.kind === "del" ? "−" : ""}</span>
      <span className={cn("whitespace-pre-wrap break-all pr-3", l.kind === "ctx" ? "text-muted" : "text-fg", struck && "line-through decoration-warn/70")}>
        <Code text={l.text} py={py} />
      </span>
    </div>
  );
}

function DiffView({ patch }: { patch: PatchOut }) {
  const files = useMemo(() => parseDiff(patch.diff.preview), [patch]);
  const bad = new Map(patch.quarantined.map((q) => [q.path, q.rule]));
  return (
    <div className="space-y-3 p-3">
      {files.map((f, i) => {
        const rule = bad.get(f.path);
        const py = f.path.endsWith(".py") || f.path === "";
        return (
          <div key={i} className={cn("overflow-hidden rounded-tag border bg-canvas/50", rule ? "border-warn/50" : "border-line")}>
            <div className={cn("flex flex-wrap items-center gap-2 border-b px-3 py-1.5 font-mono text-[11.5px]", rule ? "border-warn/40 bg-warn/[0.07]" : "border-line bg-raised/50")}>
              <span className={cn("min-w-0 truncate", rule ? "text-warn" : "text-fg")}>{escapeControl(f.path || "(diff)")}</span>
              <span className="text-pass">+{f.adds}</span>
              <span className="text-fail">−{f.dels}</span>
              {rule ? (
                <span className="ml-auto inline-flex animate-stamp" style={{ animationDelay: "160ms" }}>
                <span className="inline-flex -rotate-1 items-center gap-1.5 rounded-[3px] border-2 border-warn px-2 py-0.5 text-[10.5px] font-bold uppercase tracking-[0.12em] text-warn" title="Blocked before execution: this hunk never reached the tree that pytest and the Witness ran (guarantee X1)">
                  <svg viewBox="0 0 12 12" className="h-3 w-3" aria-hidden>
                    <rect x="2" y="5.5" width="8" height="5.5" fill="currentColor" />
                    <path d="M4 5.5V4a2 2 0 0 1 4 0v1.5" fill="none" stroke="currentColor" strokeWidth="1.4" />
                  </svg>
                  Quarantined · {escapeControl(rule)}
                </span>
                </span>
              ) : null}
            </div>
            <div className="overflow-x-auto font-mono text-code">
              <div className="min-w-[30rem]">
                {f.lines.map((l, j) => (
                  <DiffRow key={j} l={l} py={py} struck={!!rule} />
                ))}
              </div>
            </div>
          </div>
        );
      })}
      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-faint">
        <span>diff</span>
        <Digest value={patch.diff.sha256} n={10} label="sha256" />
        <span>· {patch.diff.len} bytes · {patch.accepted_hunks} hunk{patch.accepted_hunks === 1 ? "" : "s"} accepted</span>
      </div>
    </div>
  );
}

/* ----------------------------------------------------------------- pane */

export function CodePane({ runId, s, d, scenario, task, k9, terminal, className }: { runId: string; s: RunStreamState; d: RunDetail | null; scenario: ScenarioSummary | null; task: TaskInfo | null; k9: K9Hit[]; terminal: boolean; className?: string }) {
  const patchCount = num(s.ctx?.patches, num(d?.ctx?.patches));
  const patches = useAsync(() => (patchCount > 0 || terminal ? api.patches(runId).catch((e: unknown) => (e instanceof ApiError && e.notFound ? [] : Promise.reject(e))) : Promise.resolve([] as PatchOut[])), [runId, patchCount, terminal]);
  const [pick, setPick] = useState<number | null>(null);
  const list = patches.data ?? [];
  const p = list.find((x) => x.n === pick) ?? list[list.length - 1] ?? null;
  const k9For = (n: number) => k9.find((h) => h.patch === n);
  return (
    <section className={cn("pane flex min-h-0 flex-col", className)} aria-label="Code and diff forensics">
      <header className="flex min-h-10 shrink-0 flex-wrap items-center gap-2 border-b border-line px-4 py-1.5">
        <span className="label">Code &amp; diff forensics</span>
        {list.length > 1 ? (
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Patch attempt">
            {list.map((x) => {
              const hit = k9For(x.n);
              return (
                <button
                  key={x.n}
                  type="button"
                  onClick={() => setPick(x.n)}
                  className={cn("h-6 rounded-[3px] border px-1.5 font-mono text-[11px] transition-colors", x.n === p?.n ? "border-fg/50 text-fg" : "border-line text-faint hover:text-fg", hit && "border-dashed")}
                  title={hit ? `identical to #${hit.repeatOf}, which already failed: not run again` : undefined}
                >
                  #{x.n}
                </button>
              );
            })}
          </div>
        ) : null}
        {p ? (
          <span className="ml-auto flex items-center gap-2">
            <Tag tone={p.scan_worst === "CLEAN" ? "muted" : p.scan_worst === "WARN" ? "warn" : "fail"} title="AST scan of the accepted hunks (DETECT)">
              scan {p.scan_worst}
            </Tag>
            <span className="hidden font-mono text-[11px] text-faint sm:inline">patch</span>
            <code className="hidden font-mono text-[11px] text-muted sm:inline" title={p.sha256}>
              {short(p.sha256, 10)}
            </code>
            <CopyButton text={p.sha256} />
          </span>
        ) : null}
      </header>
      {k9.length ? (
        <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-line bg-warn/[0.04] px-4 py-2" aria-label="Repeated patches skipped">
          <span className="label text-warn/80" title="Kernel rule K9: a resubmitted patch that already failed is not run again">
            Repeats skipped
          </span>
          {k9.map((h, i) => (
            <span
              key={h.seq}
              className="relative inline-flex h-6 animate-slidein items-center gap-1.5 overflow-hidden rounded-[3px] border border-warn/40 px-2 font-mono text-[11px] text-warn"
              style={{ animationDelay: `${Math.min(i, 6) * 70}ms` }}
              title={`patch ${short(h.digest, 12)} was already judged ${h.priorWorst} in this run. The worst attempt counts, so re-running it could not change the verdict.`}
            >
              <span aria-hidden className="pointer-events-none absolute inset-0 animate-sweep bg-[linear-gradient(90deg,transparent,rgba(245,158,11,0.22),transparent)]" style={{ animationDelay: `${Math.min(i, 6) * 70 + 180}ms` }} />
              #{h.patch} ≡ #{h.repeatOf} · not re-run{h.ms != null ? ` · ${fmtDur(h.ms)}` : ""}
            </span>
          ))}
        </div>
      ) : null}
      <div className="min-h-0 flex-1 overflow-y-auto">
        <Manifest s={s} d={d} scenario={scenario} task={task} compact={p !== null} />
        {p ? (
          <>
            {p.quarantined.length ? (
              <div className="mx-3 mt-3 flex items-start gap-2 rounded-tag border border-warn/40 bg-warn/[0.06] px-3 py-2 text-ui">
                <Glyph sev="warn" className="mt-[3px]" />
                <span className="text-muted">
                  <span className="font-semibold text-warn">{p.quarantined.length} hunk{p.quarantined.length > 1 ? "s" : ""} quarantined.</span> They are recorded in the signed statement and never reached the
                  tree that pytest and the Witness executed.
                </span>
              </div>
            ) : null}
            <DiffView patch={p} />
          </>
        ) : patches.error ? (
          <p className="px-4 pb-4 text-ui text-fail">Diff unavailable: {patches.error.message}</p>
        ) : null}
      </div>
    </section>
  );
}
