"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { AttemptGate, AttemptOut } from "@/lib/contract";
import { parseDiff } from "@/lib/diff";
import { cn, escapeControl } from "@/lib/util";
import { Glyph, Tag, type Sev } from "./primitives";

const GATE_NAME: Record<string, string> = {
  assemble: "Assembly",
  guard: "Runtime guard",
  oracle: "pytest",
  witness: "Witness",
  context: "Context gate",
  metamorphic: "Metamorphic check",
};

function gateSev(g: AttemptGate | null, green: string): Sev {
  if (!g) return "skip";
  if (g.event === green) return "pass";
  if (g.event.endsWith(".na")) return "skip";
  return "fail";
}

function show(v: unknown): string {
  return escapeControl(typeof v === "string" ? v : JSON.stringify(v));
}

/** The Witness counterexample, side by side when the context gate disagreed (a value per dress). */
function Counterexample({ w }: { w: AttemptGate }) {
  const sf = w.detail.smallest_failing as Record<string, unknown> | null | undefined;
  if (!sf) return null;
  const known = new Set(["index", "input", "kind", "prop", "record", "step", "hashseed", "first"]);
  const sides = Object.entries(sf).filter(([k]) => !known.has(k));
  return (
    <div className="mt-2 space-y-1.5 rounded-tag border border-fail/30 bg-fail/[0.04] p-2 font-mono text-[11.5px]" data-testid="attempt-counterexample">
      {sf.input !== undefined ? (
        <div>
          <span className="text-faint">input </span>
          <span className="break-all text-fg">{show(sf.input)}</span>
          {sf.step !== undefined && sf.step !== null ? <span className="ml-2 text-warn">first divergent step {String(sf.step)}</span> : null}
        </div>
      ) : null}
      {sf.prop ? <div><span className="text-faint">property </span><span className="text-fail">{show(sf.prop)}</span></div> : null}
      {sf.record !== undefined ? <div><span className="text-faint">got </span><span className="break-all text-muted">{show(sf.record)}</span></div> : null}
      {sides.length ? (
        <div className="grid grid-cols-1 gap-1.5 md:grid-cols-2">
          {sides.map(([k, v]) => (
            <div key={k} className="min-w-0 rounded border border-line p-1.5">
              <div className="label mb-0.5">{k}</div>
              <div className="max-h-28 overflow-auto break-all text-muted">{show(v)}</div>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function Attempt({ a, last }: { a: AttemptOut; last: boolean }) {
  const [open, setOpen] = useState(last);
  const files = useMemo(() => (a.diff ? parseDiff(a.diff.preview) : []), [a.diff]);
  const sev: Sev = a.outcome === "pass" ? "pass" : a.outcome === "fail" ? "fail" : "info";
  const asm = a.assemble;
  return (
    <li className="relative pl-6" data-testid={`attempt-${a.n}`} data-outcome={a.outcome}>
      <span className={cn("absolute left-[5px] top-2 h-2.5 w-2.5 rounded-full border-2", sev === "pass" ? "border-pass bg-pass/40" : sev === "fail" ? "border-fail bg-fail/40" : "border-beam bg-beam/30")} />
      {!last ? <span className="absolute bottom-[-0.75rem] left-[9px] top-5 w-px bg-line" aria-hidden /> : null}
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} className="flex w-full flex-wrap items-center gap-2 text-left">
        <span className="font-mono text-[12px] font-semibold text-fg">attempt {a.n}</span>
        <Glyph sev={sev} />
        <span className={cn("text-ui", sev === "pass" ? "text-pass" : sev === "fail" ? "text-fail" : "text-beam")}>
          {a.outcome === "pass" ? "every gate green" : a.outcome === "fail" ? `stopped by ${GATE_NAME[a.failed_gate ?? ""] ?? a.failed_gate}` : "in progress"}
        </span>
        {a.strikes.map((s, k) => (
          <Tag key={k} tone="warn" testId={`attempt-${a.n}-strike`}>strike {s}</Tag>
        ))}
        <span className="ml-auto font-mono text-[11px] text-faint">
          {files.length} file{files.length === 1 ? "" : "s"} · {files.reduce((n, f) => n + f.adds, 0)}+ {files.reduce((n, f) => n + f.dels, 0)}−
        </span>
      </button>
      <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[12px]">
        <span className="flex items-center gap-1.5">
          <Glyph sev={asm ? (asm.ok ? "pass" : "fail") : "skip"} /> assembly{asm && !asm.ok ? `: ${asm.codes.join(", ")}` : asm?.quarantined.length ? `: ${asm.quarantined.length} quarantined` : ""}
        </span>
        <span className="flex items-center gap-1.5">
          <Glyph sev={gateSev(a.pytest, "oracle.green")} /> {a.pytest?.summary ?? "pytest not run"}
        </span>
        <span className="flex items-center gap-1.5">
          <Glyph sev={gateSev(a.witness, "witness.green")} /> {a.witness?.summary ?? "Witness not run"}
        </span>
      </div>
      {open ? (
        <div className="mt-2 space-y-2">
          {asm?.out_of_scope.length ? <p className="text-[12px] text-fail">Out of scope: {asm.out_of_scope.join(", ")}</p> : null}
          {a.witness && a.witness.event !== "witness.green" ? <Counterexample w={a.witness} /> : null}
          {files.length ? (
            <pre className="max-h-64 overflow-auto rounded-tag border border-line font-mono text-[11.5px] leading-[1.45]" data-testid={`attempt-${a.n}-diff`}>
              {files.map((f) => (
                <div key={f.path}>
                  <div className="sticky top-0 border-b border-line bg-raised px-2 py-1 text-fg">{f.path}</div>
                  {f.lines
                    .filter((l) => l.kind !== "meta")
                    .map((l, k) => (
                      <div key={k} className={cn("whitespace-pre px-2", l.kind === "add" ? "text-pass" : l.kind === "del" ? "text-fail" : l.kind === "hunk" ? "text-beam" : "text-faint")}>
                        {l.kind === "add" ? "+" : l.kind === "del" ? "-" : l.kind === "hunk" ? "" : " "}
                        {l.text}
                      </div>
                    ))}
                </div>
              ))}
            </pre>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

/** Attempt-by-attempt escalation: diff, assembly, pytest, Witness counterexample and strikes per patch. */
export function EscalationTimeline({ runId, tick, terminal }: { runId: string; tick: number; terminal: boolean }) {
  const [rows, setRows] = useState<AttemptOut[] | null>(null);
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => {
      api.attempts(runId).then((r) => live && setRows(r)).catch(() => undefined);
    }, terminal ? 0 : 400);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [runId, tick, terminal]);
  if (!rows || rows.length === 0) return null;
  return (
    <section className="pane p-4" aria-label="Escalation timeline" data-testid="escalation-timeline">
      <div className="label mb-3 flex items-center gap-2">
        Escalation timeline <span className="font-mono normal-case tracking-normal text-faint">{rows.length} attempt{rows.length === 1 ? "" : "s"}</span>
      </div>
      <ol className="space-y-4">
        {rows.map((a, k) => (
          <Attempt key={a.n} a={a} last={k === rows.length - 1} />
        ))}
      </ol>
    </section>
  );
}
