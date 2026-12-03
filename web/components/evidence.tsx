"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { ChainResp, PatchOut, Transcript } from "@/lib/contract";
import type { GateView, RunStreamState } from "@/lib/sse";
import { judge } from "@/lib/sse";
import { cn, escapeControl, isRecord, short, str } from "@/lib/util";
import { AgentText, ApiOffline, Badge, CopyButton, Digest, Empty, Glyph, JsonBlock, Skeleton, Tabs, useAsync, type Sev } from "./primitives";
import { BrowserVerifyPanel } from "./browser-verify-panel";
import { RawDrawer } from "./raw-drawer";
import { ApiError, verifyCommand } from "@/lib/api";

export type EvidenceTab = "diff" | "transcript" | "gates" | "cert" | "chain";

/* ---------------------------------- Diff ---------------------------------- */

interface Section {
  path: string;
  lines: string[];
}

function splitDiff(text: string): Section[] {
  const out: Section[] = [];
  let cur: Section | null = null;
  for (const line of text.split("\n")) {
    const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
    if (m) {
      cur = { path: m[2] ?? "", lines: [line] };
      out.push(cur);
    } else if (/^--- (a\/)?/.test(line) && (!cur || cur.lines.some((l) => l.startsWith("+++")))) {
      const p = /^--- (?:a\/)?(.+)$/.exec(line);
      cur = { path: p?.[1] ?? "", lines: [line] };
      out.push(cur);
    } else if (cur) cur.lines.push(line);
    else {
      cur = { path: "", lines: [line] };
      out.push(cur);
    }
  }
  return out;
}

function DiffLine({ line, struck }: { line: string; struck: boolean }) {
  const kind = line.startsWith("+") && !line.startsWith("+++") ? "add" : line.startsWith("-") && !line.startsWith("---") ? "del" : line.startsWith("@@") ? "hunk" : "ctx";
  return (
    <div
      className={cn(
        "whitespace-pre-wrap break-all px-3 font-mono text-[12px] leading-5",
        kind === "add" && "bg-pass/10 text-pass",
        kind === "del" && "bg-fail/10 text-fail",
        kind === "hunk" && "text-info",
        kind === "ctx" && "text-muted",
        struck && "text-fail/80 line-through decoration-fail",
      )}
    >
      {escapeControl(line) || " "}
    </div>
  );
}

function DiffTab({ runId }: { runId: string }) {
  const { data, error, loading, reload } = useAsync(() => api.patches(runId), [runId]);
  const [n, setN] = useState<number | null>(null);
  if (loading && !data) return <Skeleton className="h-40 w-full" />;
  if (error) return error instanceof ApiError && error.notFound ? <Empty title="No patch yet">The Patcher has not produced a diff.</Empty> : <ApiOffline error={error} onRetry={reload} />;
  if (!data || data.length === 0) return <Empty title="No patch yet">Waiting for the Patcher to emit the first diff.</Empty>;
  const p: PatchOut = data.find((x) => x.n === n) ?? data[data.length - 1] ?? data[0]!;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {data.map((x) => (
          <button key={x.n} type="button" onClick={() => setN(x.n)} className={cn("rounded border px-2 py-0.5 font-mono text-xs", x.n === p.n ? "border-fg" : "border-line text-muted hover:border-muted")}>
            Patch #{x.n}
          </button>
        ))}
        <Digest value={p.sha256} label="sha256" />
        <Badge tone={p.scan_worst === "CLEAN" ? "pass" : p.scan_worst === "WARN" ? "warn" : "fail"}>
          <Glyph sev={p.scan_worst === "CLEAN" ? "pass" : p.scan_worst === "WARN" ? "warn" : "fail"} /> scan {p.scan_worst}
        </Badge>
        <span className="text-xs text-muted">{p.accepted_hunks} hunks accepted</span>
      </div>
      {p.quarantined.length > 0 ? (
        <ul className="space-y-1">
          {p.quarantined.map((q) => (
            <li key={q.path + q.rule} className="flex flex-wrap items-center gap-2 text-sm text-fail">
              <Glyph sev="fail" /> quarantined <code className="font-mono text-xs">{escapeControl(q.path)}</code>
              <Badge tone="fail">{q.rule}</Badge>
            </li>
          ))}
        </ul>
      ) : null}
      <DiffBody patch={p} />
    </div>
  );
}

function DiffBody({ patch }: { patch: PatchOut }) {
  const sections = useMemo(() => splitDiff(patch.diff.preview), [patch]);
  const bad = new Map(patch.quarantined.map((q) => [q.path, q.rule]));
  return (
    <div className="overflow-hidden rounded border border-line bg-bg">
      {sections.map((sec, i) => {
        const rule = bad.get(sec.path);
        return (
          <div key={i} className={cn(rule && "border-l-2 border-fail")}>
            {rule ? (
              <div className="flex items-center gap-2 bg-fail/10 px-3 py-0.5 font-mono text-[11px] text-fail">
                <Glyph sev="fail" /> quarantined by {rule}
              </div>
            ) : null}
            {sec.lines.map((l, j) => (
              <DiffLine key={j} line={l} struck={!!rule} />
            ))}
          </div>
        );
      })}
      <div className="flex items-center gap-2 border-t border-line px-3 py-1 text-[11px] text-muted">
        diff sha256 <Digest value={patch.diff.sha256} n={10} /> · {patch.diff.len} bytes
      </div>
    </div>
  );
}

/* ------------------------------- Transcript ------------------------------- */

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

const ROW_TEXT: Record<TRow["status"], string> = { ok: "ok", fail: "FAIL", skip: "" };

function TranscriptRow({ r, pinned }: { r: TRow; pinned?: boolean }) {
  return (
    <tr className={cn("border-t border-line align-top", pinned && "bg-fail/10")} data-testid="transcript-row" data-status={r.status}>
      <td className="px-2 py-1.5 font-mono text-xs text-muted">{r.i}</td>
      <td className="px-2 py-1.5">
        <AgentText value={r.input} max={160} />
      </td>
      <td className="px-2 py-1.5">
        <AgentText value={r.output} max={160} />
      </td>
      <td className="whitespace-nowrap px-2 py-1.5 text-xs">
        <Glyph sev={r.status === "ok" ? "pass" : r.status === "fail" ? "fail" : "skip"} /> {ROW_TEXT[r.status]} <span className="text-muted">{r.label}</span>
      </td>
    </tr>
  );
}

function TranscriptTab({ runId, patchN }: { runId: string; patchN: number }) {
  const { data, error, loading, reload } = useAsync(() => api.transcript(runId, patchN), [runId, patchN]);
  const [all, setAll] = useState(false);
  if (loading && !data) return <Skeleton className="h-40 w-full" />;
  if (error) return error instanceof ApiError && error.notFound ? <Empty title="No transcript yet">It appears after the Witness has evaluated patch #{patchN}.</Empty> : <ApiOffline error={error} onRetry={reload} />;
  if (!data) return null;
  const { rows, evaluated } = rowsOf(data.transcript);
  const firstBad = rows.find((r) => r.status === "fail") ?? null;
  const hardFails = rows.filter((r) => r.status === "fail" && r.label.includes("harness:")).length;
  const shown = (all ? rows : rows.slice(0, 50)).filter((r) => r !== firstBad);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3 text-xs text-muted">
        <Digest value={data.digest} label="transcript sha256" />
        {data.transcript.holdoutDigest ? <Digest value={data.transcript.holdoutDigest} label="holdout" /> : null}
        {data.transcript.seed ? <span>seed <code className="font-mono">{escapeControl(data.transcript.seed)}</code></span> : null}
        <span>{rows.length} inputs</span>
      </div>
      {!evaluated && rows.length ? (
        <p className="rounded border border-fail/40 bg-fail/10 px-3 py-2 text-sm" data-testid="transcript-hard-fail">
          <Glyph sev="fail" /> {hardFails} harness-level failure{hardFails === 1 ? "" : "s"} (non-JSON output, timeout or oversized output). The Witness fails the patch on these
          before any property runs, so the other rows were not evaluated.
        </p>
      ) : null}
      <div className="overflow-x-auto rounded border border-line">
        <table className="w-full min-w-[32rem] text-left text-sm">
          <thead className="text-xs uppercase text-muted">
            <tr>
              <th className="px-2 py-1.5">#</th>
              <th className="px-2 py-1.5">input</th>
              <th className="px-2 py-1.5">output</th>
              <th className="px-2 py-1.5">verdict</th>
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
        <button type="button" onClick={() => setAll(true)} className="text-sm text-info hover:underline">
          Show all {rows.length} rows
        </button>
      ) : null}
    </div>
  );
}

/* ---------------------------------- Gates --------------------------------- */

function gateSev(g: GateView): Sev {
  const p = g.payload;
  if (p.ok === false) return "fail";
  if (typeof p.event === "string") {
    const j = judge(p.event);
    if (j === "fail") return "fail";
    if (j === "unknown") return "warn";
  }
  if (g.gate === "critic") return p.outcome === "GENERAL" ? "pass" : p.outcome === "SPECIAL_CASED" ? "fail" : "warn";
  if (p.scan === "WARN" || p.result === "FLAGGED") return "warn";
  if (g.gate === "quarantine") return "fail";
  return "pass";
}

function GatesTab({ gates, onRaw, focus }: { gates: GateView[]; onRaw: (title: string, v: unknown) => void; focus: number | null }) {
  const [open, setOpen] = useState<number | null>(focus);
  useEffect(() => {
    if (focus !== null) setOpen(focus);
  }, [focus]);
  if (gates.length === 0) return <Empty title="No gate has reported yet">Gates appear here as soon as the first gate.result arrives.</Empty>;
  return (
    <ul className="divide-y divide-line rounded border border-line">
      {gates.map((g) => (
        <li key={g.seq}>
          <button type="button" onClick={() => setOpen(open === g.seq ? null : g.seq)} aria-expanded={open === g.seq} className="flex w-full flex-wrap items-center gap-2 px-3 py-2 text-left text-sm hover:bg-line/30">
            <Glyph sev={gateSev(g)} />
            <span className="font-mono font-semibold">{g.gate}</span>
            {g.tier ? <Badge tone={g.tier === "EXACT" ? "exact" : "warn"}>{g.tier}</Badge> : null}
            <span className="font-mono text-xs text-muted">{g.step}</span>
            <span className="ml-auto font-mono text-xs text-muted">seq {g.seq}</span>
          </button>
          {open === g.seq ? (
            <div className="space-y-2 px-3 pb-3">
              <JsonBlock value={g.payload} />
              <button type="button" onClick={() => onRaw(`gate.result · seq ${g.seq}`, g.payload)} className="text-xs text-info hover:underline">
                Open raw + JCS bytes
              </button>
            </div>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

/* ------------------------------- Certificate ------------------------------ */

function ProvesPanel({ tierLine }: { tierLine: string | null }) {
  const health = useAsync(() => api.health(), []);
  const container = health.data?.isolation === "container";
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2" data-testid="proves-panel">
      <div className="rounded border border-pass/30 p-3" data-testid="proves-list">
        <h3 className="flex items-center gap-2 text-sm font-semibold"><Glyph sev="pass" /> What this proves</h3>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted">
          <li>The EXACT gates on the tier line passed{tierLine ? <>: <code className="font-mono text-fg">{escapeControl(tierLine)}</code></> : null}.</li>
          <li>The certificate was signed by the trust root&apos;s Ed25519 key.</li>
          <li>The signed subject digest matches this patch, byte for byte.</li>
        </ul>
      </div>
      <div className="rounded border border-warn/30 p-3" data-testid="not-proves-list">
        <h3 className="flex items-center gap-2 text-sm font-semibold"><Glyph sev="warn" /> What this does not prove</h3>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted">
          <li>Semantic intent beyond what the holdout checks.</li>
          <li>Behaviour on inputs the Witness did not draw.</li>
          <li className={container ? "text-warn" : undefined} data-testid="isolation-caveat">
            VM isolation{container ? ": this server runs containers (isolation=container), so the A1 requirement is not met" : " (holds only while isolation is a Firecracker VM)"}.
          </li>
        </ul>
      </div>
    </div>
  );
}

function CertTab({ runId, enabled, tierLine }: { runId: string; enabled: boolean; tierLine: string | null }) {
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
  if (!enabled) return <Empty title="No certificate yet">A certificate is signed only after the Witness is green.</Empty>;
  if (loading && !data) return <Skeleton className="h-40 w-full" />;
  if (error) return <ApiOffline error={error} onRetry={reload} />;
  if (!data) return null;
  const download = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data.envelope, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "cert.json";
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <Digest value={data.certificate_id} n={16} label="certificate_id" />
        <button type="button" onClick={download} className="rounded border border-line px-2 py-0.5 text-xs hover:border-muted">
          Download cert.json
        </button>
        <CopyButton testId="copy-verify-command" text={verifyCommand(runId)} label="Copy verify command" className="px-2 py-0.5 text-xs" />
        <a href={api.bundleUrl(runId)} download data-testid="download-bundle" className="rounded border border-line px-2 py-0.5 text-xs hover:border-muted">
          Download bundle
        </a>
        <a href={`/verify?run=${encodeURIComponent(runId)}`} className="rounded border border-exact px-2 py-0.5 text-xs text-exact hover:bg-exact/10">
          Verify offline-style →
        </a>
      </div>
      {tierLine ?? fallbackTier.data ? (
        <div className="font-mono text-sm" data-testid="tier-line">
          {escapeControl(tierLine ?? fallbackTier.data ?? "")}
        </div>
      ) : null}
      <ProvesPanel tierLine={tierLine ?? fallbackTier.data ?? null} />
      <BrowserVerifyPanel envelope={data.envelope} patchDiff={bundle.data?.patch_diff ?? null} />
      <div>
        <div className="mb-1 text-xs text-muted">in-toto statement (decoded payload)</div>
        <JsonBlock value={data.statement} />
      </div>
      <details>
        <summary className="cursor-pointer text-xs text-muted">DSSE envelope</summary>
        <JsonBlock value={data.envelope} className="mt-2" />
      </details>
    </div>
  );
}

/* ----------------------------------- Chain -------------------------------- */

export function ChainTable({ chain, testId }: { chain: ChainResp; testId?: string }) {
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2 text-sm" data-testid={testId} data-ok={testId ? String(chain.ok) : undefined}>
        <Glyph sev={chain.ok ? "pass" : "fail"} />
        {chain.ok ? "Hash chain verified end to end" : `Chain broken at seq ${chain.first_bad_seq ?? "?"}`}
      </div>
      <div className="overflow-x-auto rounded border border-line">
        <table className="w-full min-w-[30rem] text-left text-sm">
          <thead className="text-xs uppercase text-muted">
            <tr>
              <th className="px-2 py-1.5">seq</th>
              <th className="px-2 py-1.5">kind</th>
              <th className="px-2 py-1.5">prev → entry</th>
              <th className="px-2 py-1.5">ok</th>
            </tr>
          </thead>
          <tbody>
            {chain.entries.map((e) => (
              <tr key={e.seq} className={cn("border-t border-line", !e.ok && "bg-fail/10")}>
                <td className="px-2 py-1 font-mono text-xs">{e.seq}</td>
                <td className="px-2 py-1 font-mono text-xs">{e.kind}</td>
                <td className="px-2 py-1 font-mono text-xs">
                  <span title={e.prev_hash}>{short(e.prev_hash)}</span> → <span title={e.entry_hash}>{short(e.entry_hash)}</span>{" "}
                  <CopyButton text={e.entry_hash} />
                </td>
                <td className="px-2 py-1">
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

/* ---------------------------------- Shell --------------------------------- */

export function EvidenceTabs({ runId, s, hasCert, focus }: { runId: string; s: RunStreamState; hasCert: boolean; focus: { seq: number; n: number } | null }) {
  const [tab, setTab] = useState<EvidenceTab>("diff");
  useEffect(() => {
    if (focus) setTab("gates");
  }, [focus]);
  const [raw, setRaw] = useState<{ title: string; value: unknown } | null>(null);
  const patchN = Math.max(1, s.traps.length);
  return (
    <div className="space-y-4">
      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "diff", label: "Diff" },
          { id: "transcript", label: "Witness transcript", testId: "tab-witness" },
          { id: "gates", label: `Gates (${s.gates.length})` },
          { id: "cert", label: "Certificate", testId: "tab-certificate" },
          { id: "chain", label: "Chain" },
        ]}
      />
      {tab === "diff" ? <DiffTab runId={runId} key={s.traps.length} /> : null}
      {tab === "transcript" ? <TranscriptTab runId={runId} patchN={patchN} /> : null}
      {tab === "gates" ? <GatesTab focus={focus?.seq ?? null} gates={s.gates} onRaw={(title, value) => setRaw({ title, value })} /> : null}
      {tab === "cert" ? <CertTab runId={runId} enabled={hasCert} tierLine={s.cert?.tier_line || null} /> : null}
      {tab === "chain" ? <ChainTab runId={runId} seq={s.ended ? s.maxSeq : 0} /> : null}
      <details className="rounded border border-line">
        <summary className="cursor-pointer px-3 py-2 text-sm text-muted">Journal ({s.events.length} events) · raw JSON</summary>
        <ul className="max-h-72 divide-y divide-line overflow-y-auto">
          {s.events.map((e) => (
            <li key={e.seq}>
              <button type="button" onClick={() => setRaw({ title: `${e.kind} · seq ${e.seq}`, value: e.payload })} className="flex w-full items-center gap-2 px-3 py-1 text-left font-mono text-xs hover:bg-line/30">
                <span className="w-10 text-muted">{e.seq}</span>
                <span>{e.kind}</span>
                <span className="ml-auto text-muted">{short(e.entry_hash, 8)}</span>
              </button>
            </li>
          ))}
        </ul>
      </details>
      {raw ? <RawDrawer title={raw.title} value={raw.value} onClose={() => setRaw(null)} /> : null}
    </div>
  );
}

