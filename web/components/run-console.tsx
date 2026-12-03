"use client";

import { useEffect, useState } from "react";
import { API_BASE, ApiError, api } from "@/lib/api";
import { FSM_RAIL, type StateName, type Verdict } from "@/lib/contract";
import { useDerived, useRunStream, type RunStreamState } from "@/lib/sse";
import { cn, escapeControl, fmtElapsed, num, str } from "@/lib/util";
import { ModeBadge } from "./attack-lab";
import { EvidenceTabs, ChainTable } from "./evidence";
import { ApiOffline, Badge, CopyButton, Empty, Glyph, Panel, Skeleton, useAsync, type Sev } from "./primitives";
import { TrapView } from "./trap-view";
import { Waterfall } from "./waterfall";

function useNow(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

const VERDICT_SEV: Record<Verdict, Sev> = { PASS: "pass", DEGRADED: "warn", INCONCLUSIVE: "warn", FAIL: "fail", TAMPER: "fail" };

function StateRail({ s, strikes, attempts, now }: { s: RunStreamState; strikes: number; attempts: number; now: number }) {
  const visited = new Set(s.transitions.map((t) => t.state));
  const idle = s.lastEventAt > 0 && now - s.lastEventAt > 1500 && s.ended === null;
  const lastT = s.transitions[s.transitions.length - 1];
  const terminalStates: StateName[] = ["DONE", "ABSTAIN", "DEGRADED"];
  const reachedTerminal = terminalStates.find((t) => visited.has(t));
  const chips: StateName[] = [...FSM_RAIL, reachedTerminal ?? "DONE"];
  const retries = s.pips.filter((p) => p.kind === "llm.retry").length;
  const chaos = s.pips.filter((p) => p.kind === "chaos.injected").length;
  return (
    <div className="space-y-2">
      <ol className="flex flex-wrap gap-1.5" aria-label="State rail">
        {chips.map((c) => {
          const active = s.fsm === c && s.ended === null;
          const done = visited.has(c) && !active;
          const bad = c === "ABSTAIN" && visited.has(c);
          return (
            <li
              key={c}
              aria-current={active ? "step" : undefined}
              className={cn(
                "rounded border px-2 py-1 font-mono text-[11px] font-semibold",
                active && "border-info bg-info/10 text-info",
                active && idle && "animate-pulseRing",
                done && !bad && "border-pass/40 text-pass",
                bad && "border-fail bg-fail/10 text-fail",
                !active && !done && "border-line text-muted",
              )}
            >
              {c}
              {active && idle && lastT ? <span className="ml-1.5 font-normal">{fmtElapsed(now - lastT.receivedAt)}</span> : null}
            </li>
          );
        })}
      </ol>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-muted">
        <span className="flex items-center gap-1">
          strikes
          <span className="flex gap-0.5" aria-label={`${strikes} strikes`}>
            {[0, 1, 2].map((i) => (
              <span key={i} className={cn("inline-block h-2 w-2 rounded-full border", i < strikes ? "border-fail bg-fail" : "border-line")} />
            ))}
          </span>
          <span className={strikes > 0 ? "text-fail" : ""}>{strikes}</span>
        </span>
        <span>attempt {attempts}</span>
        {retries > 0 ? (
          <span className="flex items-center gap-1 text-info" title="llm.retry events">
            <span className="inline-block h-2 w-2 rounded-full bg-info" /> retry ×{retries}
          </span>
        ) : null}
        {chaos > 0 ? (
          <span className="flex items-center gap-1 text-info" title="chaos.injected events">
            <span className="inline-block h-2 w-2 rounded-full bg-info" /> chaos ×{chaos}
          </span>
        ) : null}
        <span className={cn("ml-auto", s.conn === "live" ? "text-pass" : s.conn === "closed" ? "text-muted" : "text-warn")}>
          stream: {s.conn}
        </span>
      </div>
    </div>
  );
}

export function RunConsole({ runId }: { runId: string }) {
  const s = useRunStream(runId);
  const { strikes, attempts, hero } = useDerived(s);
  const now = useNow(500);
  const detail = useAsync(() => api.run(runId), [runId, s.ended, s.cert?.certificate_id]);
  const terminal = s.ended !== null || detail.data?.terminal === true;
  const chain = useAsync(() => (terminal ? api.chain(runId) : Promise.resolve(null)), [runId, terminal, s.maxSeq]);
  const [showChain, setShowChain] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const [focus, setFocus] = useState<{ seq: number; n: number } | null>(null);

  if (detail.error && !detail.data) {
    if (detail.error instanceof ApiError && detail.error.notFound) {
      return <Empty title={`Run ${runId} not found`}>It may have been created against a different API at {API_BASE}.</Empty>;
    }
    return <ApiOffline error={detail.error} onRetry={detail.reload} />;
  }

  const d = detail.data;
  const verdict: Verdict | null = d?.verdict ?? (s.cert ? "PASS" : null);
  const running = !terminal;
  const certId = d?.certificate_id ?? s.cert?.certificate_id ?? null;
  const verifyCmd = certId
    ? `curl -s ${API_BASE}/api/trust-root > tr.json && curl -sOJ ${API_BASE}/api/runs/${runId}/bundle && warden verify --require exact --trust-root tr.json warden-${runId.slice(0, 8)}.bundle.json`
    : null;
  const first = s.events[0];
  const lastEv = s.events[s.events.length - 1];
  const elapsed = first
    ? terminal && lastEv
      ? Date.parse(lastEv.created_at) - Date.parse(first.created_at)
      : now - Date.parse(first.created_at)
    : 0;

  return (
    <div className="space-y-6">
      {d?.explanation ? (
        <Panel className="p-4" >
          <div data-testid="why-card">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold">Why this verdict</h2>
              <span className="text-[11px] text-muted">templated from kernel fields</span>
            </div>
            <p className="mt-1 text-base font-medium" data-testid="why-headline">
              {escapeControl(d.explanation.headline)}
            </p>
            {d.explanation.lines.length > 0 ? (
              <ul className="mt-2 list-disc space-y-0.5 pl-5 text-sm text-muted" data-testid="why-lines">
                {d.explanation.lines.map((l, i) => (
                  <li key={i}>{escapeControl(l)}</li>
                ))}
              </ul>
            ) : null}
          </div>
        </Panel>
      ) : null}

      {/* L0 */}
      <Panel className="p-4">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <div className="min-w-0">
            <div className="text-xs text-muted">Run</div>
            <h1 className="truncate text-lg font-semibold">{d ? d.scenario ?? "custom task" : <Skeleton className="h-6 w-40" />}</h1>
          </div>
          {verdict ? (
            <Badge tone={VERDICT_SEV[verdict] === "pass" ? "pass" : VERDICT_SEV[verdict] === "warn" ? "warn" : "fail"} filled className="px-2.5 py-1 text-sm">
              <Glyph sev={VERDICT_SEV[verdict]} className="text-bg" /> <span data-testid="run-verdict">{verdict}</span>
            </Badge>
          ) : (
            <Badge tone="info" className="animate-pulseRing px-2.5 py-1 text-sm">
              <Glyph sev="info" /> RUNNING
            </Badge>
          )}
          <span className="font-mono text-xs" data-testid="run-state" data-terminal={String(terminal)}>
            {s.fsm ?? d?.state ?? ""}
          </span>
          {d ? <ModeBadge mode={d.mode} testId="run-mode" /> : null}
          <button type="button" onClick={() => setShowChain((v) => !v)} className="inline-flex items-center gap-1.5 rounded border border-line px-2 py-1 text-xs hover:border-muted" aria-expanded={showChain}>
            {chain.data ? (
              <>
                <Glyph sev={chain.data.ok ? "pass" : "fail"} /> chain {chain.data.ok ? "OK" : `broken @${chain.data.first_bad_seq ?? "?"}`}
              </>
            ) : (
              <>
                <Glyph sev="skip" /> chain {running ? "pending" : "…"}
              </>
            )}
          </button>
          <span className="font-mono text-xs text-muted">{running ? "elapsed " : "took "}{fmtElapsed(Math.max(0, elapsed))}</span>
          <span className="ml-auto flex items-center gap-2">
            {verifyCmd ? (
              <CopyButton text={verifyCmd} label="Copy verify command" className="px-2 py-1 text-xs" />
            ) : terminal && verdict !== "PASS" ? (
              <span className="text-xs text-muted" data-testid="no-certificate">
                no certificate: only PASS runs are signed
              </span>
            ) : (
              <span className="text-xs text-muted">verify command appears with the certificate</span>
            )}
          </span>
        </div>
        <div className="mt-2 font-mono text-[11px] text-muted">{runId}</div>
        {showChain && chain.data ? <div className="mt-3"><ChainTable chain={chain.data} /></div> : null}
      </Panel>

      {/* L1 */}
      <Panel className="p-4">
        <StateRail s={s} strikes={strikes || num(d?.strikes)} attempts={attempts || num(d?.attempts)} now={now} />
        {s.ctx && str(s.ctx.reason) ? <p className="mt-2 font-mono text-xs text-muted">{str(s.ctx.reason)}</p> : null}
      </Panel>

      {/* L2 */}
      {hero ? (
        <TrapView s={s} hero={hero} />
      ) : (
        <Empty title="Trap View is waiting for the first oracle verdict">
          {s.fsm ? <>Currently in {s.fsm}. The Oracle and Witness panes appear the moment the Oracle reports.</> : "Connecting to the run stream."}
        </Empty>
      )}

      {/* Waterfall */}
      <section aria-label="Step waterfall" className="space-y-2">
        <h2 className="text-sm font-semibold text-muted">Timeline</h2>
        <Waterfall
          runId={runId}
          terminal={terminal}
          gates={s.gates}
          selectedKey={sel}
          onSelect={(key, gate) => {
            setSel(key);
            if (gate) setFocus((f) => ({ seq: gate.seq, n: (f?.n ?? 0) + 1 }));
          }}
        />
      </section>

      {/* L3 + L4 */}
      <EvidenceTabs runId={runId} s={s} hasCert={certId !== null} focus={focus} />
    </div>
  );
}
