"use client";

import { useMemo, useState } from "react";
import { API_BASE, ApiError, api, verifyCommand } from "@/lib/api";
import type { Verdict } from "@/lib/contract";
import { useDerived, useRunStream } from "@/lib/sse";
import { STATE_PROSE } from "@/lib/stages";
import { buildTicker, fmtDur } from "@/lib/ticker";
import { cn, escapeControl, num, plural } from "@/lib/util";
import { CodePane } from "./code-pane";
import { EscalationTimeline } from "./escalation-timeline";
import { ChainTable, ForensicDeck } from "./evidence";
import { PipelineBar } from "./pipeline";
import { ApiOffline, CopyButton, Glyph, LiveDot, ModeBadge, Notice, Skeleton, useAsync, useNow, type Sev } from "./primitives";
import { JournalTicker } from "./telemetry";
import { FaceOff } from "./trap-view";

const VERDICT_SEV: Record<Verdict, Sev> = { PASS: "pass", DEGRADED: "warn", INCONCLUSIVE: "warn", FAIL: "fail", TAMPER: "fail" };
const VERDICT_BOX: Record<Sev, string> = {
  pass: "border-pass/50 bg-pass/[0.08] text-pass",
  fail: "border-fail/50 bg-fail/[0.08] text-fail",
  warn: "border-warn/50 bg-warn/[0.08] text-warn",
  info: "border-beam/40 bg-beam/[0.06] text-beam",
  skip: "border-line text-muted",
};

export function RunConsole({ runId }: { runId: string }) {
  const s = useRunStream(runId);
  const { strikes, attempts, hero } = useDerived(s);
  const detail = useAsync(() => api.run(runId), [runId, s.ended, s.cert?.certificate_id]);
  const terminal = s.ended !== null || detail.data?.terminal === true;
  const now = useNow(250, !terminal);
  const scenarios = useAsync(() => api.scenarios(), []);
  const tasks = useAsync(() => api.tasks(), []);
  const chain = useAsync(() => (terminal ? api.chain(runId) : Promise.resolve(null)), [runId, terminal, s.maxSeq]);
  const [showChain, setShowChain] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const [focus, setFocus] = useState<{ seq: number; n: number } | null>(null);
  const { lines, k9 } = useMemo(() => buildTicker(s.events), [s.events]);

  if (detail.error && !detail.data) {
    if (detail.error instanceof ApiError && detail.error.notFound) {
      return <Notice tone="warn" title={`Run ${runId} not found`}>It may have been created against a different API than {API_BASE || "this origin"}.</Notice>;
    }
    return <ApiOffline error={detail.error} onRetry={detail.reload} />;
  }

  const d = detail.data;
  const scenario = scenarios.data?.find((x) => x.id === d?.scenario) ?? null;
  const task = tasks.data?.find((t) => t.id === (scenario?.task ?? "")) ?? null;
  const verdict: Verdict | null = d?.verdict ?? (s.cert ? "PASS" : null);
  const state = s.fsm ?? d?.state ?? null;
  const certId = d?.certificate_id ?? s.cert?.certificate_id ?? null;
  const verifyCmd = certId ? verifyCommand(runId) : null;
  const first = s.events[0];
  const lastEv = s.events[s.events.length - 1];
  const elapsed = first ? (terminal && lastEv ? Date.parse(lastEv.created_at) - Date.parse(first.created_at) : now > 0 ? now - Date.parse(first.created_at) : 0) : 0;
  const vSev: Sev = verdict ? VERDICT_SEV[verdict] : terminal ? "skip" : "info";

  return (
    <div className="space-y-3">
      <div className="flex flex-col gap-3 lg:h-[calc(100dvh-7.75rem)] lg:min-h-[46rem]">
        {/* command bar */}
        <section className="pane shrink-0 px-4 pb-3 pt-3" aria-label="Run">
          <div className="flex flex-wrap items-start gap-x-6 gap-y-3">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 font-mono text-[11px] text-faint">
                <span className="label">Run</span>
                <code title={runId}>{runId.slice(0, 8)}</code>
                <CopyButton text={runId} label="copy id" />
                {d ? <ModeBadge mode={d.mode} testId="run-mode" /> : null}
              </div>
              <h1 className="mt-1 truncate font-display text-[24px] font-bold leading-tight tracking-[-0.02em] md:text-[28px]">
                {d ? escapeControl(scenario?.title ?? d.scenario ?? (d.mode === "live" ? "LIVE agent run" : "custom diff")) : <Skeleton className="h-8 w-64" />}
              </h1>
              {scenario && scenario.title !== d?.scenario ? <div className="mt-0.5 truncate font-mono text-[11px] text-faint">{escapeControl(d?.scenario ?? "")}</div> : null}
            </div>

            <div className="flex flex-wrap items-stretch gap-2">
              <div className={cn("relative flex min-w-[9.5rem] flex-col justify-center overflow-hidden rounded-tag border px-3 py-1.5 transition-colors duration-500", VERDICT_BOX[vSev])} aria-live="polite">
                {verdict ? <span key={`wash-${verdict}`} aria-hidden className="flash-wash" /> : null}
                <span className="label text-current opacity-70">verdict</span>
                <span key={verdict ?? (terminal ? "none" : "running")} className={cn("flex origin-left items-center gap-2 font-display text-[22px] font-bold leading-none tracking-[-0.02em]", verdict ? "animate-stamp" : "animate-arrive")}>
                  {verdict ? (
                    <>
                      <Glyph sev={vSev} className="text-[16px]" />
                      <span data-testid="run-verdict">{verdict}</span>
                    </>
                  ) : terminal ? (
                    "NONE"
                  ) : (
                    <>
                      <LiveDot /> RUNNING
                    </>
                  )}
                </span>
              </div>
              <div className="flex min-w-[9.5rem] flex-col justify-center rounded-tag border border-line px-3 py-1.5">
                <span className="label">state</span>
                <span className="font-mono text-[13px] font-semibold text-fg">
                  <span data-testid="run-state" data-terminal={String(terminal)}>
                    {state ?? ""}
                  </span>
                </span>
                <span className="max-w-[14rem] truncate text-[11px] text-faint">{state && !terminal ? STATE_PROSE[state] : terminal ? plural(num(d?.attempts ?? s.ctx?.attempts), "patch attempt") : "connecting"}</span>
              </div>
              <div className="flex min-w-[6.5rem] flex-col justify-center rounded-tag border border-line px-3 py-1.5">
                <span className="label">{terminal ? "took" : "elapsed"}</span>
                <span className={cn("font-mono text-[18px] font-semibold leading-tight", terminal ? "text-fg" : "text-beam")}>{fmtDur(Math.max(0, elapsed)) || "0 ms"}</span>
              </div>
            </div>
          </div>

          <div className="mt-3">
            <PipelineBar s={s} now={now} terminal={terminal} strikes={strikes || num(d?.strikes)} attempts={attempts || num(d?.attempts)} />
          </div>

          <div className="mt-2 flex flex-wrap items-center gap-2 border-t border-line pt-2">
            <button type="button" onClick={() => setShowChain((v) => !v)} aria-expanded={showChain} className="btn-ghost h-6 font-mono text-[11px]">
              {chain.data ? (
                <>
                  <Glyph sev={chain.data.ok ? "pass" : "fail"} /> hash chain {chain.data.ok ? "intact" : `broken at event ${chain.data.first_bad_seq ?? "?"}`}
                </>
              ) : (
                <>
                  <Glyph sev="skip" /> hash chain {terminal ? "checking…" : "checked when the run ends"}
                </>
              )}
            </button>
            <span className="ml-auto flex items-center gap-2">
              {verifyCmd ? (
                <>
                  <span className="hidden animate-arrive font-mono text-[11px] text-pass sm:inline">● signed · {certId?.slice(0, 12)}</span>
                  <CopyButton text={verifyCmd} label="copy offline verify command" className="h-6 px-2" />
                </>
              ) : terminal && verdict !== "PASS" ? (
                <span className="font-mono text-[11px] text-faint" data-testid="no-certificate">
                  no certificate: only PASS runs are signed
                </span>
              ) : null}
            </span>
          </div>
          {showChain && chain.data ? (
            <div className="mt-3 animate-arrive">
              <ChainTable chain={chain.data} />
            </div>
          ) : null}
        </section>

        {/* trap arena */}
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
          <div className="flex min-h-0 flex-col gap-3">
            <CodePane runId={runId} s={s} d={d} scenario={scenario} task={task} k9={k9} terminal={terminal} className="min-h-[24rem] lg:min-h-0 lg:flex-1" />
            <JournalTicker lines={lines} now={now} live={!terminal} className="h-72 shrink-0 lg:h-[36%]" />
          </div>
          <div className="order-first min-h-0 lg:order-none lg:overflow-y-auto">
            <FaceOff s={s} hero={hero} terminal={terminal} d={d} />
          </div>
        </div>
      </div>

      <EscalationTimeline runId={runId} tick={s.maxSeq} terminal={terminal} />

      <ForensicDeck
        runId={runId}
        s={s}
        hasCert={certId !== null}
        terminal={terminal}
        focus={focus}
        sel={sel}
        onFocus={(key, gate) => {
          setSel(key);
          if (gate) setFocus((f) => ({ seq: gate.seq, n: (f?.n ?? 0) + 1 }));
        }}
      />
    </div>
  );
}
