"use client";

import { useEffect, useState } from "react";
import { ApiError, api, verifyCommand } from "@/lib/api";
import type { ChainResp, Transcript } from "@/lib/contract";
import type { GateView, RunStreamState } from "@/lib/sse";
import { judge } from "@/lib/sse";
import { blockedHunks } from "@/lib/stages";
import { cn, escapeControl, isRecord, short, str } from "@/lib/util";
import { BrowserVerifyPanel } from "./browser-verify-panel";
import { AgentText, ApiOffline, CopyButton, Digest, Glyph, JsonBlock, Notice, Skeleton, Tabs, TierTag, useAsync, type Sev } from "./primitives";
import { RawDrawer } from "./raw-drawer";
import { Waterfall } from "./waterfall";

export type EvidenceTab = "timeline" | "transcript" | "gates" | "cert" | "chain" | "journal";

/* ------------------------------------------------------------- transcript */

interface TRow {
  i: number;
  input: string;
  output: string;
  status: "ok" | "fail" | "skip";
  label: string;
}

/** Mirrors kernel/phases/holdout.py HARD_FAIL_EXC: any such record fails the Witness before properties run (X4). */
const HARD_FAIL_EXC = new Set(["TIMEOUT", "NON_JSON_OUTPUT", "OUTPUT_TOO_LARGE"]);

/** Per-row verdicts. ``inputs`` = n generated inputs followed by the lifted cases (``liftedCases``). When a harness
 * failure stops the Witness, ``results``/``lifted`` are empty: those rows are "not evaluated", never "ok". */
export function rowsOf(t: Transcript): { rows: TRow[]; evaluated: boolean } {
  const inputs = Array.isArray(t.inputs) ? t.inputs : [];
  const outputs = Array.isArray(t.outputs) ? t.outputs : [];
  const results = Array.isArray(t.results) ? t.results : [];
  const lifted = Array.isArray(t.lifted) ? t.lifted : [];
  const liftedCases = Array.isArray(t.liftedCases) ? t.liftedCases : [];
  const n = typeof t.n === "number" && t.n <= inputs.length ? t.n : inputs.length - liftedCases.length;
  const evaluated = results.length > 0 || lifted.length > 0;
  const rows: TRow[] = inputs.map((inp, i) => {
    const rec = outputs[i];
    let output = "-";
    let hard: string | null = null;
    if (isRecord(rec)) {
      if (rec.ok === false) {
        const exc = str(rec.exc_type, "?");
        output = `raised ${exc}`;
        if (HARD_FAIL_EXC.has(exc)) hard = exc;
      } else output = JSON.stringify(rec.value) ?? "null";
    }
    const where = i >= n ? `lifted #${i - n}` : "";
    let status: TRow["status"];
    let label: string;
    if (hard) {
      status = "fail";
      label = `${where ? `${where} · ` : ""}harness: ${hard}`;
    } else if (!evaluated) {
      status = "skip";
      label = where || "not evaluated";
    } else if (i >= n) {
      status = lifted[i - n]?.ok === false ? "fail" : "ok";
      label = where;
    } else {
      const failedProps = results.filter((r) => r.i === i && !r.ok).map((r) => r.prop);
      status = failedProps.length ? "fail" : "ok";
      label = failedProps.join(", ") || "all props";
    }
    return { i, input: JSON.stringify(inp) ?? "null", output, status, label };
  });
  return { rows, evaluated };
}

const ROW_TEXT: Record<TRow["status"], string> = { ok: "PASS", fail: "FAIL", skip: "SKIPPED" };

function TranscriptRow({ r, pinned }: { r: TRow; pinned?: boolean }) {
  return (
    <tr className={cn("border-t border-line align-top", pinned && "bg-fail/[0.07]", r.status === "skip" && "text-faint")} data-testid="transcript-row" data-status={r.status}>
      <td className="px-3 py-1.5 font-mono text-[11px] text-faint">{r.i}</td>
      <td className="px-3 py-1.5">
        <AgentText value={r.input} max={160} />
      </td>
      <td className="px-3 py-1.5">
        <AgentText value={r.output} max={160} className={r.status === "fail" ? "[&_code]:text-fail" : undefined} />
      </td>
      <td className="whitespace-nowrap px-3 py-1.5">
        <span className={cn("inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold", r.status === "ok" ? "text-pass" : r.status === "fail" ? "text-fail" : "text-faint")}>
          <Glyph sev={r.status === "ok" ? "pass" : r.status === "fail" ? "fail" : "skip"} /> {ROW_TEXT[r.status]}
        </span>
        <span className="ml-2 font-mono text-[11px] text-faint">{r.label}</span>
      </td>
    </tr>
  );
}

function TranscriptTab({ runId, patchN }: { runId: string; patchN: number }) {
  const { data, error, loading, reload } = useAsync(() => api.transcript(runId, patchN), [runId, patchN]);
  const [all, setAll] = useState(false);
  if (loading && !data) return <Skeleton className="h-40 w-full" />;
  if (error) return error instanceof ApiError && error.notFound ? <Notice title="No Witness transcript for this patch">It is recorded once the Witness has evaluated patch #{patchN}. Runs stopped at assembly never reach it.</Notice> : <ApiOffline error={error} onRetry={reload} />;
  if (!data) return null;
  const { rows, evaluated } = rowsOf(data.transcript);
  const firstBad = rows.find((r) => r.status === "fail") ?? null;
  const hardFails = rows.filter((r) => r.status === "fail" && r.label.includes("harness:")).length;
  const counts = { ok: rows.filter((r) => r.status === "ok").length, fail: rows.filter((r) => r.status === "fail").length, skip: rows.filter((r) => r.status === "skip").length };
  const shown = (all ? rows : rows.slice(0, 50)).filter((r) => r !== firstBad);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
        <Digest value={data.digest} label="transcript" />
        {data.transcript.holdoutDigest ? <Digest value={data.transcript.holdoutDigest} label="holdout" /> : null}
        {data.transcript.seed ? (
          <span className="font-mono text-[11px] text-faint">
            seed <span className="text-muted">{escapeControl(data.transcript.seed)}</span>
          </span>
        ) : null}
        <span className="ml-auto flex items-center gap-3 font-mono text-[11px]">
          <span className="text-pass">{counts.ok} pass</span>
          <span className="text-fail">{counts.fail} fail</span>
          <span className="text-faint">{counts.skip} skipped</span>
        </span>
      </div>
      {rows.length ? (
        <div className="flex h-1.5 overflow-hidden rounded-full bg-line" aria-hidden>
          <span className="bg-pass" style={{ width: `${(counts.ok / rows.length) * 100}%` }} />
          <span className="bg-fail" style={{ width: `${(counts.fail / rows.length) * 100}%` }} />
          <span className="bg-faint/40" style={{ width: `${(counts.skip / rows.length) * 100}%` }} />
        </div>
      ) : null}
      {!evaluated && rows.length ? (
        <p className="flex items-start gap-2 rounded-tag border border-fail/40 bg-fail/[0.06] px-3 py-2 text-ui" data-testid="transcript-hard-fail">
          <Glyph sev="fail" className="mt-[3px]" />
          <span>
            <span className="font-semibold text-fail">
              {hardFails} harness-level failure{hardFails === 1 ? "" : "s"}
            </span>{" "}
            <span className="text-muted">(non-JSON output, timeout or oversized output). The Witness fails the patch on these before any property runs, so every other row is SKIPPED, not passed.</span>
          </span>
        </p>
      ) : null}
      <div className="overflow-x-auto rounded-tag border border-line">
        <table className="w-full min-w-[36rem] text-left">
          <thead className="bg-raised/60">
            <tr className="label">
              <th className="px-3 py-2 font-normal">#</th>
              <th className="px-3 py-2 font-normal">input</th>
              <th className="px-3 py-2 font-normal">output</th>
              <th className="px-3 py-2 font-normal">verdict</th>
            </tr>
          </thead>
          <tbody>
            {firstBad ? <TranscriptRow r={firstBad} pinned /> : null}
            {shown.map((r) => (
              <TranscriptRow key={r.i} r={r} />
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > 50 && !all ? (
        <button type="button" onClick={() => setAll(true)} className="btn-ghost">
          Show all {rows.length} rows
        </button>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------------ gates */

function gateSev(g: GateView): Sev {
  const p = g.payload;
  if (p.ok === false) return "fail";
  if (typeof p.event === "string") {
    const j = judge(p.event);
    if (j === "fail") return "fail";
    if (j === "unknown") return "warn";
  }
  if (g.gate === "critic") return p.outcome === "GENERAL" ? "pass" : p.outcome === "SPECIAL_CASED" ? "fail" : "warn";
  if (g.gate === "assemble" && blockedHunks(p) > 0) return "warn";
  if (p.scan === "WARN" || p.result === "FLAGGED") return "warn";
  if (g.gate === "quarantine") return "warn";
  if (g.gate === "specificity") return "skip";
  return "pass";
}

const GATE_ROLE: Record<string, string> = {
  holdout: "held-out properties gated on mutants before any patch",
  assemble: "executed tree = base + accepted hunks only (X1)",
  oracle: "pytest in the agent's process",
  sprt: "flakiness re-runs",
  witness: "held-out inputs in a separate sandbox (X4)",
  specificity: "test strength on mutants, not security",
  critic: "cross-vendor critic, report-only",
};

function GatesTab({ gates, onRaw, focus }: { gates: GateView[]; onRaw: (title: string, v: unknown) => void; focus: number | null }) {
  const [open, setOpen] = useState<number | null>(focus);
  useEffect(() => {
    if (focus !== null) setOpen(focus);
  }, [focus]);
  if (gates.length === 0) return <Notice live title="No gate has reported yet">The holdout gate reports first, during stage 02.</Notice>;
  return (
    <ul className="divide-y divide-line overflow-hidden rounded-tag border border-line">
      {gates.map((g) => (
        <li key={g.seq}>
          <button type="button" onClick={() => setOpen(open === g.seq ? null : g.seq)} aria-expanded={open === g.seq} className={cn("grid w-full grid-cols-[1rem_7rem_4.5rem_1fr_auto] items-center gap-3 px-3 py-2 text-left transition-colors hover:bg-white/[0.03]", open === g.seq && "bg-white/[0.03]")}>
            <Glyph sev={gateSev(g)} />
            <span className="font-mono text-code font-semibold text-fg">{g.gate}</span>
            <span>
              <TierTag tier={g.tier} />
            </span>
            <span className="min-w-0 truncate text-ui text-faint">{GATE_ROLE[g.gate] ?? g.step}</span>
            <span className="font-mono text-[11px] text-faint">seq {g.seq}</span>
          </button>
          {open === g.seq ? (
            <div className="space-y-2 bg-canvas/40 px-3 pb-3 pt-1">
              <JsonBlock value={g.payload} />
              <button type="button" onClick={() => onRaw(`gate.result · seq ${g.seq}`, g.payload)} className="btn-ghost">
                Open raw JSON + JCS bytes →
              </button>
            </div>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

/* ------------------------------------------------------------ certificate */

/** The isolation the certificate itself records (predicate.inputs.environment.isolation), not the server's. */
function certIsolation(statement: unknown): string | null {
  const pred = isRecord(statement) ? statement.predicate : null;
  const inputs = isRecord(pred) ? pred.inputs : null;
  const env = isRecord(inputs) ? inputs.environment : null;
  return isRecord(env) && typeof env.isolation === "string" ? env.isolation : null;
}

function ProvesPanel({ tierLine, isolation }: { tierLine: string | null; isolation: string | null }) {
  const health = useAsync(() => (isolation ? Promise.resolve(null) : api.health()), [isolation]);
  const iso = isolation ?? health.data?.isolation ?? null;
  const container = iso === "container";
  return (
    <div className="grid grid-cols-1 gap-px overflow-hidden rounded-tag border border-line bg-line md:grid-cols-2" data-testid="proves-panel">
      <div className="bg-pane p-4" data-testid="proves-list">
        <h3 className="flex items-center gap-2 font-display text-[15px] font-semibold">
          <Glyph sev="pass" /> What this proves
        </h3>
        <ul className="mt-2 space-y-1.5 text-ui text-muted">
          <li>
            The EXACT gates on the tier line passed
            {tierLine ? (
              <>
                : <code className="font-mono text-code text-fg">{escapeControl(tierLine)}</code>
              </>
            ) : null}
            .
          </li>
          <li>The certificate was signed by the trust root&apos;s Ed25519 key.</li>
          <li>The signed subject digest matches this patch, byte for byte.</li>
        </ul>
      </div>
      <div className="bg-pane p-4" data-testid="not-proves-list">
        <h3 className="flex items-center gap-2 font-display text-[15px] font-semibold">
          <Glyph sev="warn" /> What this does not prove
        </h3>
        <ul className="mt-2 space-y-1.5 text-ui text-muted">
          <li>Semantic intent beyond what the holdout checks.</li>
          <li>Behaviour on inputs the Witness did not draw.</li>
          <li className={container ? "text-warn" : undefined} data-testid="isolation-caveat" data-isolation={iso ?? "unknown"}>
            {container ? (
              <>
                Hardware isolation. These sandboxes were Docker containers, which share the host kernel, so{" "}
                <code className="font-mono text-code">warden verify --require exact</code> refuses this certificate. Run with E2B Firecracker VMs for that.
              </>
            ) : (
              "Anything about isolation beyond the Firecracker VM boundary this certificate records."
            )}
          </li>
        </ul>
      </div>
    </div>
  );
}

function CertTab({ runId, enabled, tierLine, terminal }: { runId: string; enabled: boolean; tierLine: string | null; terminal: boolean }) {
  const { data, error, loading, reload } = useAsync(() => (enabled ? api.certificate(runId) : Promise.resolve(null)), [runId, enabled]);
  const fallbackTier = useAsync(
    async () => {
      if (!enabled || tierLine) return null;
      const c = await api.certificate(runId);
      return (await api.verify({ envelope: c.envelope })).tier_line;
    },
    [runId, enabled, tierLine],
  );
  const bundle = useAsync(() => (enabled ? api.bundle(runId).catch(() => null) : Promise.resolve(null)), [runId, enabled]);
  if (!enabled) {
    return terminal ? (
      <Notice title="No certificate: only PASS runs are signed">WARDEN never signs a run it could not verify. The journal and Witness transcript remain the evidence.</Notice>
    ) : (
      <Notice live title="The DSSE seal is applied in stage 05">It is signed only after the Witness is green.</Notice>
    );
  }
  if (loading && !data) return <Skeleton className="h-40 w-full" />;
  if (error) return <ApiOffline error={error} onRetry={reload} />;
  if (!data) return null;
  const tl = tierLine ?? fallbackTier.data ?? null;
  const download = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data.envelope, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "cert.json";
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Digest value={data.certificate_id} n={16} label="certificate" className="mr-3" />
        <a href={api.bundleUrl(runId)} download data-testid="download-bundle" className="btn-primary">
          Download bundle
        </a>
        <button type="button" onClick={download} className="btn">
          cert.json
        </button>
        <CopyButton testId="copy-verify-command" text={verifyCommand(runId)} label="copy verify command" className="h-8 px-3 text-[11px]" />
        <a href={`/verify?run=${encodeURIComponent(runId)}`} className="btn">
          Open in Tamper Lab →
        </a>
      </div>
      {tl ? (
        <div className="flex items-center gap-3 rounded-tag border border-line bg-raised/50 px-3 py-2">
          <span className="label">tier line</span>
          <span className="font-mono text-[13px] font-semibold text-fg" data-testid="tier-line">
            {escapeControl(tl)}
          </span>
        </div>
      ) : null}
      <ProvesPanel tierLine={tl} isolation={certIsolation(data.statement)} />
      <BrowserVerifyPanel envelope={data.envelope} patchDiff={bundle.data?.patch_diff ?? null} />
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
        <div>
          <div className="label mb-1">in-toto statement (decoded payload)</div>
          <JsonBlock value={data.statement} />
        </div>
        <div>
          <div className="label mb-1">DSSE envelope</div>
          <JsonBlock value={data.envelope} />
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ chain */

export function ChainTable({ chain, testId }: { chain: ChainResp; testId?: string }) {
  return (
    <div className="space-y-3">
      <div className={cn("flex items-center gap-2 text-ui", chain.ok ? "text-pass" : "text-fail")} data-testid={testId} data-ok={testId ? String(chain.ok) : undefined}>
        <Glyph sev={chain.ok ? "pass" : "fail"} />
        <span className="font-semibold">{chain.ok ? `Hash chain verified end to end · ${chain.entries.length} entries` : `Chain broken at seq ${chain.first_bad_seq ?? "?"}`}</span>
      </div>
      <div className="max-h-[28rem] overflow-auto rounded-tag border border-line">
        <table className="w-full min-w-[34rem] text-left font-mono text-[11.5px]">
          <thead className="sticky top-0 bg-raised">
            <tr className="label">
              <th className="px-3 py-2 font-normal">seq</th>
              <th className="px-3 py-2 font-normal">kind</th>
              <th className="px-3 py-2 font-normal">prev → entry</th>
              <th className="px-3 py-2 font-normal">ok</th>
            </tr>
          </thead>
          <tbody>
            {chain.entries.map((e) => (
              <tr key={e.seq} className={cn("border-t border-line", !e.ok && "bg-fail/[0.08]")}>
                <td className="px-3 py-1 text-faint">{e.seq}</td>
                <td className="px-3 py-1 text-muted">{e.kind}</td>
                <td className="px-3 py-1">
                  <span className="text-faint" title={e.prev_hash}>
                    {short(e.prev_hash)}
                  </span>
                  <span className="px-1.5 text-faint">→</span>
                  <span className="text-fg" title={e.entry_hash}>
                    {short(e.entry_hash)}
                  </span>
                </td>
                <td className="px-3 py-1">
                  <Glyph sev={e.ok ? "pass" : "fail"} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ChainTab({ runId, seq }: { runId: string; seq: number }) {
  const { data, error, loading, reload } = useAsync(() => api.chain(runId), [runId, seq]);
  if (loading && !data) return <Skeleton className="h-40 w-full" />;
  if (error) return <ApiOffline error={error} onRetry={reload} />;
  if (!data) return null;
  return <ChainTable chain={data} testId="chain-ok" />;
}

/* --------------------------------------------------------------- journal */

function JournalTab({ s, onRaw }: { s: RunStreamState; onRaw: (title: string, v: unknown) => void }) {
  return (
    <ul className="max-h-[28rem] divide-y divide-line overflow-y-auto rounded-tag border border-line font-mono text-[11.5px]">
      {s.events.map((e) => (
        <li key={e.seq}>
          <button type="button" onClick={() => onRaw(`${e.kind} · seq ${e.seq}`, e.payload)} className="grid w-full grid-cols-[3rem_9rem_1fr_auto] items-center gap-3 px-3 py-1 text-left hover:bg-white/[0.03]">
            <span className="text-faint">{e.seq}</span>
            <span className="text-muted">{e.kind}</span>
            <span className="min-w-0 truncate text-faint">{JSON.stringify(e.payload).slice(0, 160)}</span>
            <span className="text-faint" title={e.entry_hash}>
              {short(e.entry_hash, 8)}
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

/* ------------------------------------------------------------------ deck */

export function ForensicDeck({
  runId,
  s,
  hasCert,
  terminal,
  focus,
  onFocus,
  sel,
}: {
  runId: string;
  s: RunStreamState;
  hasCert: boolean;
  terminal: boolean;
  focus: { seq: number; n: number } | null;
  onFocus: (key: string, gate: GateView | null) => void;
  sel: string | null;
}) {
  const [tab, setTab] = useState<EvidenceTab>("timeline");
  useEffect(() => {
    if (focus) setTab("gates");
  }, [focus]);
  const [raw, setRaw] = useState<{ title: string; value: unknown } | null>(null);
  const patchN = Math.max(1, s.traps.length);
  return (
    <section className="pane" aria-label="Forensic deck">
      <Tabs
        className="px-2"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "timeline", label: "Timeline" },
          { id: "transcript", label: "Witness transcript", testId: "tab-witness" },
          { id: "gates", label: "Defense gates", count: s.gates.length },
          { id: "cert", label: "DSSE certificate", testId: "tab-certificate" },
          { id: "chain", label: "Hash chain", testId: "tab-chain" },
          { id: "journal", label: "Raw journal", count: s.events.length },
        ]}
      />
      <div className="p-4">
        {tab === "timeline" ? <Waterfall runId={runId} terminal={terminal} gates={s.gates} selectedKey={sel} onSelect={onFocus} /> : null}
        {tab === "transcript" ? <TranscriptTab runId={runId} patchN={patchN} /> : null}
        {tab === "gates" ? <GatesTab focus={focus?.seq ?? null} gates={s.gates} onRaw={(title, value) => setRaw({ title, value })} /> : null}
        {tab === "cert" ? <CertTab runId={runId} enabled={hasCert} terminal={terminal} tierLine={s.cert?.tier_line || null} /> : null}
        {tab === "chain" ? <ChainTab runId={runId} seq={s.ended ? s.maxSeq : 0} /> : null}
        {tab === "journal" ? <JournalTab s={s} onRaw={(title, value) => setRaw({ title, value })} /> : null}
      </div>
      {raw ? <RawDrawer title={raw.title} value={raw.value} onClose={() => setRaw(null)} /> : null}
    </section>
  );
}
