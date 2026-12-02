"use client";

import { useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { StepOut } from "@/lib/contract";
import type { GateView } from "@/lib/sse";
import { cn, escapeControl, fmtMs } from "@/lib/util";
import { Empty, Skeleton } from "./primitives";

const PALETTE = ["#38bdf8", "#34d399", "#fbbf24", "#a78bfa", "#f472b6", "#2dd4bf", "#fb923c", "#94a3b8"];

function phaseColor(phase: string, order: string[]): string {
  const i = order.indexOf(phase);
  return PALETTE[(i < 0 ? 0 : i) % PALETTE.length] ?? "#94a3b8";
}

function ts(s: string | null): number | null {
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : t;
}

/** Gantt of journal steps. Running bars grow with the local clock, anchored to the latest server timestamp. */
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
  const fetchedAt = useRef(Date.now());
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      try {
        const s = await api.steps(runId);
        if (!live) return;
        fetchedAt.current = Date.now();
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

  if (err && !steps) return <Empty title="Waterfall unavailable">{err}</Empty>;
  if (!steps) return <Skeleton className="h-32 w-full" />;
  if (steps.length === 0) return <Empty title="No steps journaled yet">Rows appear as soon as the first step starts.</Empty>;

  const starts = steps.map((s) => ts(s.started_at)).filter((x): x is number => x !== null);
  const ends = steps.map((s) => ts(s.finished_at)).filter((x): x is number => x !== null);
  const t0 = Math.min(...starts);
  const serverNow = Math.max(...starts, ...ends) + (anyRunning ? now - fetchedAt.current : 0);
  const span = Math.max(1, serverNow - t0);
  const order = Array.from(new Set(steps.map((s) => s.phase)));
  const gateFor = (key: string) => gates.find((g) => g.step === key) ?? null;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px]">
        {order.map((p) => (
          <span key={p} className="inline-flex items-center gap-1 text-muted">
            <span className="inline-block h-2 w-3 rounded-sm" style={{ background: phaseColor(p, order) }} /> {escapeControl(p)}
          </span>
        ))}
      </div>
      {/* The chart scrolls inside its own box; the page never scrolls sideways. */}
      <div className="overflow-x-auto rounded border border-line">
        <ul className="min-w-[36rem]" aria-label="Step waterfall" data-testid="waterfall">
          {steps.map((s) => {
            const a = ts(s.started_at) ?? t0;
            const b = s.status === "running" ? serverNow : ts(s.finished_at) ?? a + (s.ms ?? 0);
            const left = ((a - t0) / span) * 100;
            const width = Math.max(0.6, ((b - a) / span) * 100);
            const ms = s.status === "running" ? b - a : s.ms ?? b - a;
            const gate = gateFor(s.step_key);
            return (
              <li key={`${s.step_key}-${s.started_at}`} data-testid="waterfall-row" data-step={s.step_key} data-ms={Math.round(ms)} className="border-t border-line first:border-t-0">
                <button
                  type="button"
                  onClick={() => onSelect(s.step_key, gate)}
                  title={gate ? "Show the matching gate" : "No gate for this step"}
                  className={cn("grid w-full grid-cols-[11rem_1fr_4.5rem] items-center gap-2 px-2 py-1 text-left hover:bg-line/30", selectedKey === s.step_key && "bg-line/50")}
                >
                  <span className="flex min-w-0 items-center gap-1 truncate font-mono text-[11px]">
                    <span className="truncate">{escapeControl(s.step_key)}</span>
                    {s.attempt !== null ? <span className="text-muted">#{s.attempt}</span> : null}
                  </span>
                  <span className="relative h-3 rounded-sm bg-bg">
                    <span
                      className={cn("absolute top-0 h-3 rounded-sm", s.status === "running" && "animate-pulseRing")}
                      style={{ left: `${left}%`, width: `${Math.min(width, 100 - left)}%`, background: phaseColor(s.phase, order) }}
                    />
                  </span>
                  <span className="text-right font-mono text-[11px] text-muted">
                    {fmtMs(ms)}
                    {s.status === "running" ? "…" : ""}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}
