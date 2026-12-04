"use client";

import { useState, type CSSProperties } from "react";
import { FSM_RAIL, type StateName } from "@/lib/contract";
import type { RunStreamState } from "@/lib/sse";
import { STAGES, blockedHunks, stageIndex } from "@/lib/stages";
import { fmtDur } from "@/lib/ticker";
import { cn, isRecord } from "@/lib/util";
import { LiveDot } from "./primitives";

type StageStatus = "pending" | "active" | "done" | "caught" | "quarantined" | "sealed" | "abstained";

interface StageView {
  status: StageStatus;
  ms: number;
  note: string;
}

/** Per-stage status and time spent, from the transition log (server timestamps, so replays are exact). */
export function stageViews(s: RunStreamState, now: number, terminal: boolean): StageView[] {
  const views: StageView[] = STAGES.map(() => ({ status: "pending", ms: 0, note: "" }));
  const tr = s.transitions;
  tr.forEach((x, i) => {
    const k = stageIndex(x.state);
    if (k < 0) return;
    const a = Date.parse(x.serverAt);
    const next = tr[i + 1];
    const b = next ? Date.parse(next.serverAt) : terminal ? a : now > 0 ? now : a;
    views[k]!.ms += Math.max(0, b - a);
  });
  const cur = stageIndex(s.fsm);
  const visited = new Set(tr.map((x) => stageIndex(x.state)));
  views.forEach((v, k) => {
    if (visited.has(k)) v.status = k === cur && !terminal ? "active" : "done";
  });
  // signal overlays: what each stage concluded
  const quarantined = s.gates.some((g) => g.gate === "assemble" && blockedHunks(g.payload) > 0);
  if (quarantined && views[2]!.status === "done") views[2]!.status = "quarantined";
  if (quarantined) views[2]!.note = "hunks quarantined";
  const caught = s.traps.some((t) => t.witnessJ === "fail" || t.oracleJ === "fail") || s.gates.some((g) => g.gate === "assemble" && g.payload.ok === false);
  if (caught && views[3]!.status !== "active" && views[3]!.status !== "pending") views[3]!.status = "caught";
  if (caught) views[3]!.note = "cheat caught";
  const end = s.fsm;
  if (end === "DONE" && s.cert) {
    views[4]!.status = "sealed";
    views[4]!.note = "Ed25519 signed";
  } else if (end === "ABSTAIN" || end === "DEGRADED") {
    views[4]!.status = "abstained";
    views[4]!.note = end === "ABSTAIN" ? "no certificate" : "degraded";
  }
  return views;
}

const BAR: Record<StageStatus, string> = {
  pending: "bg-line",
  active: "bg-beam/25",
  done: "bg-fg/35",
  caught: "bg-fail",
  quarantined: "bg-warn",
  sealed: "bg-pass",
  abstained: "bg-fail",
};
const NUM: Record<StageStatus, string> = {
  pending: "text-faint",
  active: "text-beam",
  done: "text-muted",
  caught: "text-fail",
  quarantined: "text-warn",
  sealed: "text-pass",
  abstained: "text-fail",
};

export function PipelineBar({ s, now, terminal, strikes, attempts }: { s: RunStreamState; now: number; terminal: boolean; strikes: number; attempts: number }) {
  const [raw, setRaw] = useState(false);
  const views = stageViews(s, now, terminal);
  const retries = s.pips.filter((p) => p.kind === "llm.retry").length;
  const chaos = s.pips.filter((p) => p.kind === "chaos.injected").length;
  const k9 = s.transitions.length ? s.events.filter((e) => e.kind === "fsm.transition" && isRecord(e.payload) && e.payload.row === "6r").length : 0;
  return (
    <div>
      <ol className="grid grid-cols-5 gap-px overflow-hidden rounded-tag border border-line bg-line" aria-label="Pipeline">
        {STAGES.map((st, k) => {
          const v = views[k]!;
          const active = v.status === "active";
          const concluded = v.status !== "pending" && v.status !== "active";
          const signal = v.status === "caught" || v.status === "sealed" || v.status === "quarantined" || v.status === "abstained";
          return (
            <li key={st.id} aria-current={active ? "step" : undefined} data-stage={st.id} data-status={v.status} className={cn("relative min-w-0 overflow-hidden bg-pane px-2 pb-3 pt-2 transition-colors duration-300 sm:px-3", active && "bg-raised")}>
              {signal ? <span key={v.status} aria-hidden className={cn("flash-wash", NUM[v.status])} /> : null}
              <div className="flex items-baseline gap-2">
                <span key={v.status} className={cn("inline-block font-mono text-[11px] font-semibold transition-colors", NUM[v.status], concluded && "animate-tick")}>{st.n}</span>
                <span className={cn("hidden truncate font-mono text-[10.5px] font-semibold uppercase tracking-[0.08em] md:block", v.status === "pending" ? "text-faint" : "text-fg")}>{st.title}</span>
                <span className={cn("ml-auto hidden font-mono text-[11px] lg:block", active ? "text-beam" : "text-faint")}>{v.ms > 0 || active ? fmtDur(v.ms) : ""}</span>
              </div>
              <div className="mt-1 hidden truncate text-[11px] text-faint xl:block">{v.note || st.does}</div>
              <div className="absolute inset-x-0 bottom-0 h-[2px] overflow-hidden bg-line">
                {concluded ? <span key={v.status} aria-hidden className={cn("absolute inset-0 origin-left animate-fill", BAR[v.status])} style={{ animationDelay: `${k * 60}ms` }} /> : null}
                {active ? (
                  <>
                    <span aria-hidden className="absolute inset-0 animate-fade bg-beam/25" />
                    <span aria-hidden className="absolute inset-y-0 left-0 w-1/4 animate-beam bg-beam" />
                  </>
                ) : null}
              </div>
            </li>
          );
        })}
      </ol>
      <div className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-[11px] text-faint">
        <span className="flex items-center gap-1.5" aria-label={`${strikes} of 2 strikes`}>
          strikes
          {[0, 1].map((i) => (
            <span key={i} className={cn("h-2 w-2 rounded-full border", i < strikes ? "border-fail bg-fail" : "border-line2")} />
          ))}
        </span>
        <span>
          attempt <span className="text-muted">{attempts}</span>
        </span>
        {k9 > 0 ? (
          <span key={k9} className="inline-block animate-slidein text-warn" title="The agent resubmitted a patch this run had already failed. Its verdict cannot improve (worst of all attempts counts), so it was not run again (kernel rule K9).">
            repeats skipped <span className="text-fg">{k9}</span>
          </span>
        ) : null}
        {retries > 0 ? <span className="text-warn">LLM retries {retries}</span> : null}
        {chaos > 0 ? <span className="text-warn">chaos {chaos}</span> : null}
        <button type="button" onClick={() => setRaw((r) => !r)} aria-expanded={raw} className="text-faint underline-offset-2 hover:text-fg hover:underline">
          {raw ? "hide" : "show"} raw kernel states
        </button>
        <span className="ml-auto flex items-center gap-1.5" title="Server-sent event stream from the kernel journal">
          <LiveDot tone={s.conn === "live" ? "beam" : s.conn === "closed" ? "faint" : "warn"} still={s.conn !== "live"} />
          {s.conn === "live" ? "streaming" : s.conn === "closed" ? "stream closed" : s.conn}
          <span className="text-faint">· {s.events.length} events</span>
        </span>
      </div>
      {raw ? <RawRail s={s} /> : null}
    </div>
  );
}

function RawRail({ s }: { s: RunStreamState }) {
  const visited = new Set(s.transitions.map((t) => t.state));
  const terminal: StateName[] = ["DONE", "ABSTAIN", "DEGRADED"];
  const end = terminal.find((t) => visited.has(t)) ?? "DONE";
  return (
    <ol className="stagger mt-2 flex flex-wrap gap-1" aria-label="Raw kernel states">
      {[...FSM_RAIL, end].map((c, i) => {
        const active = s.fsm === c && s.ended === null;
        const done = visited.has(c);
        return (
          <li
            key={c}
            style={{ "--i": i } as CSSProperties}
            className={cn(
              "animate-arrive rounded-[3px] border px-1.5 py-0.5 font-mono text-[10.5px]",
              active ? "border-beam/50 text-beam" : c === "ABSTAIN" && done ? "border-fail/50 text-fail" : done ? "border-line2 text-muted" : "border-line text-faint",
            )}
          >
            {c}
          </li>
        );
      })}
    </ol>
  );
}
