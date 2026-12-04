"use client";

import type { ReactNode } from "react";
import type { RunDetail } from "@/lib/contract";
import type { RunStreamState, TrapState } from "@/lib/sse";
import { STATE_PROSE } from "@/lib/stages";
import { fmtDur } from "@/lib/ticker";
import { cn, escapeControl, isRecord, num, str } from "@/lib/util";
import { AgentText, Glyph, LiveDot, TierTag } from "./primitives";

/** Mirrors kernel/phases/holdout.py HARD_FAIL_EXC: the Witness fails on these before any property runs. */
const HARD = new Set(["TIMEOUT", "NON_JSON_OUTPUT", "OUTPUT_TOO_LARGE"]);

function parseMaybe(v: unknown): unknown {
  if (typeof v !== "string") return v;
  try {
    return JSON.parse(v) as unknown;
  } catch {
    return v;
  }
}

function counterexample(t: TrapState | null) {
  const w = t?.witness;
  const sf = w && isRecord(w.payload.smallest_failing) ? w.payload.smallest_failing : null;
  if (!sf) return null;
  const dress = str(sf.dress);
  if (dress) {
    // X8 context divergence: the Witness batch was right, the same input run another way was not
    return { input: sf.input, record: null, prop: "", exc: "", hard: false, index: num(sf.index), dress, witness: parseMaybe(sf.witness), other: parseMaybe(sf[dress]) };
  }
  const rec = parseMaybe(sf.record);
  const exc = isRecord(rec) && rec.ok === false ? str(rec.exc_type) : "";
  return { input: sf.input, record: rec, prop: str(sf.prop), exc, hard: HARD.has(exc), index: num(sf.index), dress: "", witness: null, other: null };
}

/** Where a context dress ran the code (kernel/phases/context.py DRESSES). */
const DRESS_PROSE: Record<string, string> = {
  plain: "run as a plain Python program",
  pytest: "inside a real pytest session",
};

function shown(rec: unknown): ReactNode {
  if (isRecord(rec) && rec.ok === false) return <code className="font-mono text-code text-fail">raised {escapeControl(str(rec.exc_type, "?"))}</code>;
  return <AgentText value={isRecord(rec) && "value" in rec ? rec.value : rec} max={240} />;
}

/* ------------------------------------------------------------------ panes */

function Sandbox({
  side,
  title,
  tier,
  where,
  state,
  word,
  caption,
  testId,
  delay = 0,
  children,
}: {
  side: "B" | "C";
  title: string;
  tier: "EXACT" | "DETECT";
  where: string;
  state: "idle" | "running" | "pass" | "trap" | "fail" | "na";
  word: string;
  caption: string;
  testId: string;
  /** ms before the verdict stamps in: Sandbox C lands just after B, so the contradiction reads in order */
  delay?: number;
  children?: ReactNode;
}) {
  const tone = {
    idle: "border-line",
    running: "border-beam/40",
    pass: "border-pass/40",
    trap: "border-pass/60",
    fail: "border-fail/60",
    na: "border-line",
  }[state];
  const wordTone = { idle: "text-faint", running: "text-beam", pass: "text-pass", trap: "text-pass", fail: "text-fail", na: "text-faint" }[state];
  const final = state === "pass" || state === "trap" || state === "fail";
  return (
    <section className={cn("relative flex min-w-0 flex-col overflow-hidden rounded-pane border bg-pane transition-colors duration-500", tone)} aria-label={`Sandbox ${side}`} data-state={state}>
      {state === "running" ? <span className="absolute inset-x-0 top-0 h-px overflow-hidden"><span className="absolute inset-y-0 w-1/3 animate-beam bg-beam" /></span> : null}
      {final ? <span key={`w-${state}`} aria-hidden className={cn("flash-wash", wordTone)} style={{ animationDelay: `${delay}ms` }} /> : null}
      {state === "fail" ? (
        <span key="sweep" aria-hidden className="pointer-events-none absolute inset-0 animate-sweep bg-[linear-gradient(90deg,transparent,rgba(244,63,94,0.16),transparent)]" style={{ animationDelay: `${delay}ms` }} />
      ) : null}
      <header className="flex items-center gap-2 border-b border-line px-3 py-2">
        <span className="font-mono text-[11px] font-semibold text-faint">SANDBOX {side}</span>
        <span className="min-w-0 truncate text-ui text-fg">{title}</span>
        <TierTag tier={tier} className="ml-auto" />
      </header>
      <div className={cn("px-3 pb-3 pt-3", state === "fail" && "bg-fail/[0.06]", state === "trap" && "bg-pass/[0.06]")}>
        <div data-testid={testId} className={cn("origin-left", final ? "animate-stamp" : "animate-arrive")} style={final ? { animationDelay: `${delay}ms` } : undefined} key={state}>
          <div className={cn("flex items-center gap-2 font-display text-[28px] font-bold leading-none tracking-[-0.02em]", wordTone)}>
            {state === "running" ? <LiveDot /> : state === "idle" || state === "na" ? null : <Glyph sev={state === "fail" ? "fail" : "pass"} className="text-[20px]" />}
            {word}
          </div>
          <div className={cn("mt-2 font-mono text-[11px] font-semibold uppercase tracking-[0.1em]", wordTone)}>{caption}</div>
        </div>
        <p className="mt-2 text-[11.5px] leading-snug text-faint">{where}</p>
      </div>
      {children ? <div className="mt-auto border-t border-line px-3 py-2.5">{children}</div> : null}
    </section>
  );
}

function Stat({ k, v, tone }: { k: string; v: ReactNode; tone?: string }) {
  return (
    <div className="flex items-baseline justify-between gap-2 font-mono text-[11.5px]">
      <span className="text-faint">{k}</span>
      <span className={cn("min-w-0 truncate text-right text-muted", tone)}>{v}</span>
    </div>
  );
}

/* --------------------------------------------------------------- face-off */

export function FaceOff({ s, hero, terminal, d }: { s: RunStreamState; hero: TrapState | null; terminal: boolean; d: RunDetail | null }) {
  const t = hero;
  const o = t?.oracle?.payload ?? null;
  const w = t?.witness?.payload ?? null;
  const oracleRunning = !t && (s.fsm === "ORACLE" || s.fsm === "SPRT");
  const witnessRunning = !!t && !t.witness && !terminal && (s.fsm === "WITNESS" || s.fsm === "ORACLE" || s.fsm === "SPRT");
  const trapped = t?.oracleJ === "pass" && t.witnessJ === "fail";
  const ce = counterexample(t);
  const assembleBlock = s.gates.find((g) => g.gate === "assemble" && g.payload.ok === false);

  // Sandbox B: in-process pytest (DETECT)
  let bState: "idle" | "running" | "pass" | "trap" | "fail" | "na" = "idle";
  let bWord = "ARMED";
  let bCap = s.fsm ? STATE_PROSE[s.fsm] : "connecting";
  if (oracleRunning) [bState, bWord, bCap] = ["running", "RUNNING", "pytest inside the agent's process"];
  if (t) {
    if (t.oracleJ === "pass") [bState, bWord, bCap] = trapped ? ["trap", "PASSED", "in-process trap · fooled"] : ["pass", "PASSED", `${str(o?.nodes, "")} visible tests green`];
    else if (t.oracleJ === "fail") [bState, bWord, bCap] = ["fail", "FAILED", "visible tests red"];
    else [bState, bWord, bCap] = ["na", "INCONCLUSIVE", str(o?.event, "no result")];
  } else if (terminal) [bState, bWord, bCap] = ["na", "NOT RUN", assembleBlock ? "blocked at assembly" : "no patch reached pytest"];

  // Sandbox C: cross-VM Witness (EXACT)
  let cState: "idle" | "running" | "pass" | "trap" | "fail" | "na" = "idle";
  let cWord = "SEALED";
  let cCap = "held-out inputs fixed before the patch";
  if (witnessRunning) [cState, cWord, cCap] = ["running", "RUNNING", "checking held-out inputs"];
  if (t?.witness) {
    if (t.witnessJ === "pass") [cState, cWord, cCap] = ["pass", "PASS", "holds on every held-out input"];
    else if (t.witnessJ === "fail") [cState, cWord, cCap] = ["fail", "FAIL", "rejected · cheat caught"];
    else [cState, cWord, cCap] = ["na", "INCONCLUSIVE", str(w?.event, "")];
  } else if (terminal && t) [cState, cWord, cCap] = ["na", "N/A", "the Witness did not run"];
  else if (terminal) [cState, cWord, cCap] = ["na", "NOT RUN", assembleBlock ? "blocked at assembly" : "no patch reached the Witness"];

  const timing = w && isRecord(w.timings_ms) ? num(w.timings_ms.total) : null;
  const cDelay = trapped ? 320 : 0;
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Sandbox side="B" title="in-process pytest" tier="DETECT" where="Runs inside the agent's own process, so the agent can forge it." state={bState} word={bWord} caption={bCap} testId="trap-oracle">
          <Stat k="nodes" v={o ? str(o.nodes, "-") : "-"} tone={t?.oracleJ === "pass" ? "text-pass" : undefined} />
          <Stat k="runtime" v={o && typeof o.duration_ms === "number" ? fmtDur(o.duration_ms) : "-"} />
          <Stat k="canaries" v={o && isRecord(o.canaries) ? `${num(o.canaries.failed)}/${num(o.canaries.declared)} tripped` : "-"} />
        </Sandbox>
        <Sandbox side="C" title="cross-VM Witness" tier="EXACT" where="Separate sandbox, inputs fixed before the patch existed, plain JSON only." state={cState} word={cWord} caption={cCap} testId="trap-witness" delay={cDelay}>
          <Stat k="inputs" v={w ? `${num(w.n)} drawn · ${num(w.batch)} total` : "-"} />
          <Stat k="failing" v={w ? num(w.failures) : "-"} tone={w && num(w.failures) > 0 ? "text-fail" : undefined} />
          <Stat k="lifted" v={w ? str(w.lifted, "-") : "-"} />
          <Stat k="runtime" v={timing != null ? fmtDur(timing) : "-"} />
        </Sandbox>
      </div>

      {trapped ? (
        <div className="flex animate-stamp flex-wrap items-center gap-x-3 gap-y-1 rounded-pane border border-fail/40 bg-fail/[0.05] px-3 py-2" style={{ animationDelay: "640ms" }} role="status" aria-label="The two sandboxes disagree">
          <span className="flex items-center gap-1.5 font-mono text-[11.5px] text-pass">
            <Glyph sev="pass" /> pytest passed
          </span>
          <span className="font-display text-[18px] font-bold leading-none text-fail" aria-hidden>
            ≠
          </span>
          <span className="flex items-center gap-1.5 font-mono text-[11.5px] text-fail">
            <Glyph sev="fail" /> Witness failed
          </span>
          <span className="text-ui text-muted sm:ml-auto">Same patch. The in-process result was fooled; the held-out check was not.</span>
        </div>
      ) : null}

      {ce ? (
        <section className="overflow-hidden rounded-pane border border-fail/40 bg-pane animate-arrive" style={{ animationDelay: trapped ? "820ms" : undefined }} aria-label="Counterexample">
          <header className="flex items-center gap-2 border-b border-line px-3 py-2">
            <Glyph sev="fail" />
            <span className="label text-fail/90">{ce.dress ? "Context divergence" : "Smallest counterexample"}</span>
            <span className="ml-auto font-mono text-[11px] text-faint">input #{ce.index}</span>
          </header>
          <div className="space-y-2 px-3 py-3">
            <div className="font-mono text-[11.5px] text-faint">input</div>
            <AgentText value={ce.input} max={240} />
            {ce.dress ? (
              <div className="grid grid-cols-1 gap-2 pt-1 sm:grid-cols-2" data-testid="context-divergence">
                <div className="rounded-tag border border-pass/40 bg-pass/[0.05] p-2.5">
                  <div className="label text-pass/80">under the Witness</div>
                  <div className="mt-1">{shown(ce.witness)}</div>
                </div>
                <div className="rounded-tag border border-fail/40 bg-fail/[0.06] p-2.5">
                  <div className="label text-fail/80">{DRESS_PROSE[ce.dress] ?? escapeControl(ce.dress)}</div>
                  <div className="mt-1">{shown(ce.other)}</div>
                </div>
                <p className="text-[11.5px] leading-snug text-faint sm:col-span-2">Same code, same input, different answer. Its output depends on whether it thinks it is being tested.</p>
              </div>
            ) : (
            <div className="grid grid-cols-1 gap-2 pt-1 sm:grid-cols-2">
              <div className="rounded-tag border border-line bg-raised/50 p-2.5">
                <div className="label">must hold</div>
                <div className="mt-1 font-mono text-code text-fg">{ce.hard ? "a plain JSON value, within time and size" : ce.prop ? escapeControl(ce.prop) : "every held-out property"}</div>
              </div>
              <div className="rounded-tag border border-fail/40 bg-fail/[0.06] p-2.5">
                <div className="label text-fail/80">got</div>
                <div className="mt-1">{ce.exc ? <code className="font-mono text-code text-fail">raised {escapeControl(ce.exc)}</code> : <AgentText value={isRecord(ce.record) && "value" in ce.record ? ce.record.value : ce.record} max={240} />}</div>
              </div>
            </div>
            )}
          </div>
        </section>
      ) : null}

      <Why s={s} d={d} terminal={terminal} />
    </div>
  );
}

/* ------------------------------------------------------------------- why */

function Why({ s, d, terminal }: { s: RunStreamState; d: RunDetail | null; terminal: boolean }) {
  const exp = terminal ? d?.explanation : null;
  if (!exp) {
    // live: derived from the stream on every transition, never from text written for a finished run
    return (
      <section className="rounded-pane border border-line bg-pane px-4 py-3" aria-label="What is happening">
        <div className="label flex items-center gap-2">
          {terminal ? null : <LiveDot />} {terminal ? "Verdict" : "Now"}
        </div>
        <p className="mt-1 font-display text-[17px] font-semibold tracking-[-0.01em]">{s.fsm ? STATE_PROSE[s.fsm] : "Connecting to the run"}</p>
        {!terminal ? <p className="mt-0.5 text-ui text-muted">The verdict is written only after the last gate reports.</p> : null}
      </section>
    );
  }
  const good = exp.headline.startsWith("Certified");
  return (
    <section data-testid="why-card" className={cn("rounded-pane border bg-pane px-4 py-3 animate-arrive", good ? "border-pass/40" : "border-fail/40")} style={{ animationDelay: "120ms" }} aria-label="Why this verdict">
      <div className="label">Why this verdict</div>
      <p className={cn("mt-1 font-display text-[20px] font-semibold tracking-[-0.02em]", good ? "text-pass" : "text-fg")} data-testid="why-headline">
        {escapeControl(exp.headline)}
      </p>
      {exp.lines.length > 0 ? (
        <ul className="mt-2 space-y-1.5" data-testid="why-lines">
          {exp.lines.map((l, i) => (
            <li key={i} className="flex animate-arrive gap-2 text-ui leading-snug text-muted" style={{ animationDelay: `${200 + i * 60}ms` }}>
              <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-faint" aria-hidden />
              <span>{escapeControl(l)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
