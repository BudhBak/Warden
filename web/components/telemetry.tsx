"use client";

import { useEffect, useRef, useState } from "react";
import { fmtDur, fmtOffset, type TickLine } from "@/lib/ticker";
import { cn, escapeControl } from "@/lib/util";
import { Glyph, LiveDot } from "./primitives";

const TITLE: Record<TickLine["kind"], string> = {
  state: "text-fg",
  step: "text-muted",
  gate: "text-fg",
  k9: "text-warn",
  verdict: "text-fg",
  cert: "text-pass",
  retry: "text-warn",
  chaos: "text-warn",
  other: "text-muted",
};

/** Journal ticker: every SSE event as one fixed-width line. Running steps tick live; it follows the tail unless
 * the reader scrolls up. */
export function JournalTicker({ lines, now, live, className }: { lines: TickLine[]; now: number; live: boolean; className?: string }) {
  const box = useRef<HTMLDivElement>(null);
  const [follow, setFollow] = useState(true);
  useEffect(() => {
    const el = box.current;
    if (el && follow) el.scrollTop = el.scrollHeight;
  }, [lines.length, follow]);
  const running = lines.filter((l) => l.running).length;
  return (
    <section className={cn("pane flex min-h-0 flex-col", className)} aria-label="Journal ticker">
      <header className="flex h-10 shrink-0 items-center gap-2 border-b border-line px-4">
        <span className="label">Kernel journal</span>
        {live ? <LiveDot /> : null}
        <span className="font-mono text-[11px] text-faint">
          {lines.length} lines{running ? ` · ${running} running` : ""}
        </span>
        {!follow ? (
          <button type="button" onClick={() => setFollow(true)} className="btn-ghost ml-auto h-6 text-[11px]">
            follow tail ↓
          </button>
        ) : null}
      </header>
      <div
        ref={box}
        onScroll={(e) => {
          const el = e.currentTarget;
          setFollow(el.scrollHeight - el.scrollTop - el.clientHeight < 24);
        }}
        className="min-h-0 flex-1 overflow-y-auto py-1 font-mono text-[11.5px] leading-[20px]"
      >
        {lines.length === 0 ? (
          <div className="flex items-center gap-2 px-4 py-1 text-faint">
            <LiveDot /> opening the event stream…
          </div>
        ) : null}
        {lines.map((l) => {
          const ms = l.running && now > 0 ? Math.max(0, now - l.startedAt) : l.ms;
          return (
            <div key={l.key} className={cn("grid animate-arrive grid-cols-[4.6rem_1rem_minmax(0,auto)_1fr_auto] items-baseline gap-x-2 px-4 hover:bg-white/[0.03]", l.kind === "k9" && "bg-warn/[0.05]", l.kind === "verdict" && "bg-white/[0.03]")}>
              <span className="text-faint">{fmtOffset(l.at)}</span>
              {l.running ? <LiveDot className="mx-auto" /> : <Glyph sev={l.sev} />}
              <span className={cn("whitespace-nowrap", TITLE[l.kind], l.kind === "state" && "font-semibold", l.sev === "fail" && l.kind !== "step" && "text-fail")}>{escapeControl(l.title)}</span>
              <span className="min-w-0 truncate text-faint" title={l.detail}>
                {escapeControl(l.detail)}
              </span>
              <span className={cn("text-right", l.running ? "text-beam" : "text-faint")}>{ms != null ? fmtDur(ms) : ""}</span>
            </div>
          );
        })}
      </div>
    </section>
  );
}
