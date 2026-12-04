"use client";

import { useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { StepOut } from "@/lib/contract";
import type { GateView } from "@/lib/sse";
import { judge } from "@/lib/sse";
import { fmtDur } from "@/lib/ticker";
import { cn, escapeControl } from "@/lib/util";
import { Notice, Skeleton } from "./primitives";

function ts(s: string | null): number | null {
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : t;
}

/** One chronological axis for every journaled step. Bars are neutral; colour appears only where a gate concluded
 * (pass / fail) or a step is running (beam). Running bars grow with the local clock. */
export function Waterfall({
  runId,
  terminal,
  gates,
  selectedKey,
  onSelect,
}: {
  runId: string;
  terminal: boolean;
  gates: GateView[];
  selectedKey: string | null;
  onSelect: (stepKey: string, gate: GateView | null) => void;
}) {
  const [steps, setSteps] = useState<StepOut[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const fetchedAt = useRef(0);
  const [now, setNow] = useState(0);

  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      try {
        const s = await api.steps(runId);
        if (!live) return;
        fetchedAt.current = Date.now();
        setNow(Date.now());
        setSteps(s);
        setErr(null);
      } catch (e) {
        if (live) setErr(e instanceof Error ? e.message : String(e));
      }
      if (live && !terminal) timer = setTimeout(() => void load(), 1500);
    };
    void load();
    return () => {
      live = false;
      if (timer) clearTimeout(timer);
    };
  }, [runId, terminal]);

  const anyRunning = steps?.some((s) => s.status === "running") ?? false;
  useEffect(() => {
    if (!anyRunning) return;
    const t = setInterval(() => setNow(Date.now()), 200);
    return () => clearInterval(t);
  }, [anyRunning]);

  if (err && !steps) return <Notice tone="warn" title="Timeline unavailable">{err}</Notice>;
  if (!steps) return <Skeleton className="h-32 w-full" />;
  if (steps.length === 0) return <Notice live title="No step journaled yet">The first row, intake/task, appears within a second of launch.</Notice>;

  const starts = steps.map((s) => ts(s.started_at)).filter((x): x is number => x !== null);
  const ends = steps.map((s) => ts(s.finished_at)).filter((x): x is number => x !== null);
  const t0 = Math.min(...starts);
  const serverNow = Math.max(...starts, ...ends) + (anyRunning && fetchedAt.current ? Math.max(0, now - fetchedAt.current) : 0);
  const span = Math.max(1, serverNow - t0);
  const gateFor = (key: string) => gates.find((g) => g.step === key) ?? null;
  const ticks = [0, 0.25, 0.5, 0.75, 1];

  return (
    <div className="overflow-x-auto">
      <div className="min-w-[40rem]">
        <div className="grid grid-cols-[13rem_1fr_5rem] gap-3 border-b border-line pb-1.5">
          <span className="label">step</span>
          <span className="relative h-4">
            {ticks.map((f) => (
              <span key={f} className="absolute top-0 -translate-x-1/2 font-mono text-[10.5px] text-faint first:translate-x-0 last:-translate-x-full" style={{ left: `${f * 100}%` }}>
                {fmtDur(span * f) || "0"}
              </span>
            ))}
          </span>
          <span className="label text-right">duration</span>
        </div>
        <ul aria-label="Step waterfall" data-testid="waterfall">
          {steps.map((s) => {
            const a = ts(s.started_at) ?? t0;
            const b = s.status === "running" ? serverNow : ts(s.finished_at) ?? a + (s.ms ?? 0);
            const left = ((a - t0) / span) * 100;
            const width = Math.max(0.4, ((b - a) / span) * 100);
            const ms = s.status === "running" ? b - a : s.ms ?? b - a;
            const gate = gateFor(s.step_key);
            const j = gate ? (gate.payload.ok === false ? "fail" : judge(gate.payload.event)) : "unknown";
            const bar = s.status === "running" ? "bg-beam" : j === "fail" ? "bg-fail" : j === "pass" && (gate?.gate === "witness" || gate?.gate === "oracle") ? "bg-pass/70" : "bg-fg/25";
            return (
              <li key={`${s.step_key}-${s.started_at}`} data-testid="waterfall-row" data-step={s.step_key} data-ms={Math.round(ms)}>
                <button
                  type="button"
                  onClick={() => onSelect(s.step_key, gate)}
                  title={gate ? "Open the matching gate" : s.step_key}
                  className={cn("grid w-full grid-cols-[13rem_1fr_5rem] items-center gap-3 py-[3px] text-left transition-colors hover:bg-white/[0.03]", selectedKey === s.step_key && "bg-white/[0.05]")}
                >
                  <span className="flex min-w-0 items-center gap-1.5 font-mono text-[11.5px]">
                    <span className={cn("truncate", gate ? "text-fg" : "text-muted")}>{escapeControl(s.step_key)}</span>
                    {s.attempt !== null ? <span className="text-faint">#{s.attempt}</span> : null}
                  </span>
                  <span className="relative h-2.5">
                    {ticks.slice(1, -1).map((f) => (
                      <span key={f} className="absolute inset-y-[-3px] w-px bg-line" style={{ left: `${f * 100}%` }} />
                    ))}
                    <span className={cn("absolute top-0 h-2.5 rounded-[2px]", bar)} style={{ left: `${left}%`, width: `${Math.min(width, 100 - left)}%` }} />
                  </span>
                  <span className={cn("text-right font-mono text-[11.5px]", s.status === "running" ? "text-beam" : "text-faint")}>{fmtDur(ms)}</span>
                </button>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}
