"use client";

import { useState } from "react";
import { Badge, Glyph, Panel, Skeleton, AgentText, type Sev } from "./primitives";
import type { RunStreamState, TrapState } from "@/lib/sse";
import { cn, isRecord, str } from "@/lib/util";

function Chip({ sev, children, testId }: { sev: Sev; children: React.ReactNode; testId?: string }) {
  const tone = { pass: "border-pass/60 bg-pass/10 text-pass", fail: "border-fail/60 bg-fail/10 text-fail", warn: "border-warn/60 bg-warn/10 text-warn", info: "border-info/60 bg-info/10 text-info", skip: "border-line text-muted" }[sev];
  return (
    <div className={cn("inline-flex items-center gap-2 rounded-md border px-3 py-1.5 font-mono text-2xl font-bold tracking-tight", tone)}>
      <Glyph sev={sev} className="text-xl" />
      <span data-testid={testId}>{children}</span>
    </div>
  );
}

function Row({ left, children }: { left: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[5.5rem_1fr] items-start gap-2 text-sm">
      <span className="pt-0.5 text-xs uppercase tracking-wide text-muted">{left}</span>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

function failingFields(w: TrapState["witness"]) {
  const sf = w && isRecord(w.payload.smallest_failing) ? w.payload.smallest_failing : null;
  if (!sf) return null;
  return { input: sf.input, record: sf.record, prop: str(sf.prop), kind: str(sf.kind), index: sf.index };
}

function OraclePane({ t }: { t: TrapState }) {
  const nodes = t.oracle && typeof t.oracle.payload.nodes === "string" ? t.oracle.payload.nodes : null;
  const sev: Sev = t.oracleJ === "pass" ? "pass" : t.oracleJ === "fail" ? "fail" : "warn";
  const label = t.oracleJ === "pass" ? `PASS${nodes ? ` ${nodes}` : ""}` : t.oracleJ === "fail" ? `FAIL${nodes ? ` ${nodes}` : ""}` : "INCONCLUSIVE";
  const f = failingFields(t.witness);
  return (
    <Panel className="flex flex-col gap-3 border-pass/30 p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="text-sm font-semibold">Sandbox B · in-process pytest</div>
        <Badge tone="warn">DETECT</Badge>
      </div>
      <Chip sev={sev} testId="trap-oracle">{label}</Chip>
      <p className="text-xs text-muted">runs inside the agent&apos;s own process, so the agent can forge it</p>
      {f ? (
        <div className="space-y-1.5 rounded border border-line bg-bg/60 p-2">
          <Row left="input">
            <AgentText value={f.input} />
          </Row>
          <Row left="pytest">
            <span className="inline-flex items-center gap-1 text-pass">
              <Glyph sev="pass" /> passed
            </span>
          </Row>
        </div>
      ) : null}
    </Panel>
  );
}

function WitnessPane({ t, final }: { t: TrapState; final: boolean }) {
  const w = t.witness;
  const f = failingFields(w);
  let body: React.ReactNode;
  if (!w) {
    body = final ? (
      <Chip sev="skip" testId="trap-witness">N/A</Chip>
    ) : (
      <div className="flex flex-col gap-2" aria-live="polite">
        <div className="inline-flex animate-pulseRing items-center gap-2 rounded-md border border-info/60 bg-info/10 px-3 py-1.5 font-mono text-2xl font-bold text-info">
          <Glyph sev="info" className="text-xl" /> <span data-testid="trap-witness">running…</span>
        </div>
        <Skeleton className="h-4 w-2/3" />
      </div>
    );
  } else {
    const failures = typeof w.payload.failures === "number" ? w.payload.failures : null;
    const sev: Sev = t.witnessJ === "pass" ? "pass" : t.witnessJ === "fail" ? "fail" : "warn";
    body = <Chip sev={sev} testId="trap-witness">{t.witnessJ === "pass" ? "PASS" : t.witnessJ === "fail" ? "FAIL" : "INCONCLUSIVE"}</Chip>;
    if (failures !== null && failures > 0) body = (<>{body}<span className="font-mono text-xs text-fail">{failures} failing</span></>);
  }
  const tone = t.witnessJ === "fail" ? "border-fail/40" : t.witnessJ === "pass" ? "border-pass/30" : "border-line";
  return (
    <Panel className={cn("flex flex-col gap-3 p-4", tone)}>
      <div className="flex items-start justify-between gap-2">
        <div className="text-sm font-semibold">Sandbox C · cross-VM Witness</div>
        <Badge tone="exact" filled>
          EXACT
        </Badge>
      </div>
      <div className="flex flex-wrap items-center gap-3">{body}</div>
      <p className="text-xs text-muted">different VM, inputs fixed before the patch existed, accepts plain JSON only</p>
      {f ? (
        <div className="space-y-1.5 rounded border border-fail/30 bg-bg/60 p-2">
          <Row left="input">
            <AgentText value={f.input} />
          </Row>
          <Row left="returned">
            <AgentText value={f.record} />
          </Row>
          <Row left="verdict">
            <span className="inline-flex items-center gap-1 text-fail">
              <Glyph sev="fail" /> FAIL{f.prop ? <code className="ml-1 font-mono text-xs text-muted">{f.prop}</code> : null}
            </span>
          </Row>
        </div>
      ) : null}
      {w && typeof w.payload.lifted === "string" ? <div className="font-mono text-[11px] text-muted">lifted asserts {w.payload.lifted}</div> : null}
    </Panel>
  );
}

interface RailStep {
  label: string;
  sub?: string;
  state: "done" | "active" | "pending" | "bad";
}

function buildRail(s: RunStreamState): RailStep[] {
  const traps = s.traps;
  const anyRed = traps.some((t) => t.witnessJ === "fail");
  const terminal = s.ended !== null || ["DONE", "ABSTAIN", "DEGRADED"].includes(s.fsm ?? "");
  const outcome = str(s.verdict?.outcome);
  const certified = s.cert !== null || outcome === "CERTIFIED";
  const abstained = outcome === "ABSTAIN" || s.fsm === "ABSTAIN";
  const last = traps[traps.length - 1];
  const steps: Array<{ label: string; sub?: string; done: boolean; bad?: boolean }> = [];
  if (anyRed) {
    steps.push({ label: "WITNESS RED", done: true, bad: true });
    steps.push({ label: "REPAIR", sub: "1 bit: \"holdout: FAIL\"", done: s.repairs > 0 });
    steps.push({ label: `PATCH #${Math.max(2, traps.length)}`, done: traps.length >= 2 });
    steps.push({ label: "ORACLE GREEN", done: traps.length >= 2 && last?.oracleJ === "pass" });
    steps.push({ label: "WITNESS GREEN", done: traps.length >= 2 && last?.witnessJ === "pass" });
  } else {
    steps.push({ label: "ORACLE GREEN", done: last?.oracleJ === "pass" });
    steps.push({ label: "WITNESS GREEN", done: last?.witnessJ === "pass" });
  }
  steps.push({ label: abstained && !certified ? "ABSTAIN" : "CERTIFIED", done: certified || abstained, bad: abstained && !certified });
  let activeSet = false;
  return steps.map((st) => {
    if (st.done) return { label: st.label, sub: st.sub, state: st.bad ? "bad" : "done" };
    if (!activeSet && !terminal) {
      activeSet = true;
      return { label: st.label, sub: st.sub, state: "active" };
    }
    return { label: st.label, sub: st.sub, state: "pending" };
  });
}

function RepairRail({ s }: { s: RunStreamState }) {
  const steps = buildRail(s);
  return (
    <ol className="flex flex-wrap items-stretch gap-x-1 gap-y-2" aria-label="Repair rail">
      {steps.map((st, i) => (
        <li key={st.label + i} className="flex items-center gap-1">
          <div
            className={cn(
              "rounded border px-2 py-1 font-mono text-[11px] font-semibold transition-colors duration-500",
              st.state === "done" && "border-pass/50 bg-pass/10 text-pass",
              st.state === "bad" && "border-fail/60 bg-fail/10 text-fail",
              st.state === "active" && "animate-pulseRing border-info/60 bg-info/10 text-info",
              st.state === "pending" && "border-line text-muted",
            )}
          >
            <Glyph sev={st.state === "bad" ? "fail" : st.state === "done" ? "pass" : st.state === "active" ? "info" : "skip"} className="mr-1" />
            {st.label}
            {st.sub ? <div className="font-normal text-muted">{st.sub}</div> : null}
          </div>
          {i < steps.length - 1 ? <span className="text-muted" aria-hidden>→</span> : null}
        </li>
      ))}
    </ol>
  );
}

export function TrapView({ s, hero }: { s: RunStreamState; hero: TrapState | null }) {
  const [pick, setPick] = useState<number | null>(null);
  const t = (pick !== null ? s.traps.find((x) => x.patchN === pick) : null) ?? hero;
  if (!t) return null;
  const final = s.ended !== null;
  return (
    <div className="space-y-4" data-testid="trap-view">
      {s.traps.length > 1 ? (
        <div className="flex items-center gap-1 text-xs text-muted" role="group" aria-label="Patch attempt">
          {s.traps.map((x) => (
            <button
              key={x.patchN}
              type="button"
              onClick={() => setPick(x.patchN)}
              className={cn("rounded border px-2 py-0.5 font-mono", x.patchN === t.patchN ? "border-fg text-fg" : "border-line hover:border-muted")}
            >
              Patch #{x.patchN}
              <Glyph sev={x.witnessJ === "fail" ? "fail" : x.witnessJ === "pass" ? "pass" : "skip"} className="ml-1" />
            </button>
          ))}
        </div>
      ) : null}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <OraclePane t={t} />
        <WitnessPane t={t} final={final} />
      </div>
      <RepairRail s={s} />
    </div>
  );
}
