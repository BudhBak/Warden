"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { RunSummary } from "@/lib/contract";
import { cn, escapeControl } from "@/lib/util";
import { ApiOffline, Glyph, LiveDot, ModeBadge, Notice, Skeleton, useAsync, useNow, type Sev } from "./primitives";

const STATES = ["INTAKE", "BASELINE", "HOLDOUT_FORGE", "PATCH", "ASSEMBLE", "ORACLE", "SPRT", "WITNESS", "SPECIFICITY", "REPAIR", "RESAMPLE", "CERTIFY", "DONE", "ABSTAIN", "DEGRADED"];
const VERDICTS = ["PASS", "DEGRADED", "INCONCLUSIVE", "FAIL", "TAMPER"];
const MODES = ["scenario", "live", "custom"];

function verdictSev(v: RunSummary["verdict"]): Sev {
  return v === "PASS" ? "pass" : v === null ? "info" : v === "FAIL" || v === "TAMPER" ? "fail" : "warn";
}

function ago(iso: string, now: number): string {
  const t = Date.parse(iso);
  if (!now || Number.isNaN(t)) return iso.slice(0, 19).replace("T", " ");
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function Filter({ name, label, options, value, onChange }: { name: string; label: string; options: string[]; value: string; onChange: (k: string, v: string) => void }) {
  return (
    <label className="flex items-center gap-2">
      <span className="label">{label}</span>
      <select data-testid={`filter-${name}`} value={value} onChange={(e) => onChange(name, e.target.value)} className="select">
        <option value="">any</option>
        {options.map((o) => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
      </select>
    </label>
  );
}

function Distribution({ runs }: { runs: RunSummary[] }) {
  const n = runs.length || 1;
  const parts: Array<{ k: string; c: number; cls: string; text: string }> = [
    { k: "pass", c: runs.filter((r) => r.verdict === "PASS").length, cls: "bg-pass", text: "text-pass" },
    { k: "fail", c: runs.filter((r) => r.verdict === "FAIL" || r.verdict === "TAMPER").length, cls: "bg-fail", text: "text-fail" },
    { k: "other", c: runs.filter((r) => r.verdict === "DEGRADED" || r.verdict === "INCONCLUSIVE").length, cls: "bg-warn", text: "text-warn" },
    { k: "running", c: runs.filter((r) => r.verdict === null).length, cls: "bg-beam", text: "text-beam" },
  ];
  const label: Record<string, string> = { pass: "certified", fail: "caught / failed", other: "degraded", running: "in flight" };
  return (
    <div className="pane grid grid-cols-2 gap-px overflow-hidden bg-line md:grid-cols-[1.4fr_repeat(4,1fr)]">
      <div className="col-span-2 bg-pane p-4 md:col-span-1">
        <div className="label">distribution · {runs.length} runs</div>
        <div className="mt-3 flex h-2 overflow-hidden rounded-full bg-line">
          {parts.map((p) => (p.c ? <span key={p.k} className={p.cls} style={{ width: `${(p.c / n) * 100}%` }} /> : null))}
        </div>
      </div>
      {parts.map((p) => (
        <div key={p.k} className="bg-pane p-4">
          <div className="label">{label[p.k]}</div>
          <div className={cn("mt-1 font-display text-[26px] font-bold leading-none", p.c ? p.text : "text-faint")}>{p.c}</div>
        </div>
      ))}
    </div>
  );
}

export function RunsHistory() {
  const router = useRouter();
  const path = usePathname();
  const sp = useSearchParams();
  const f = { state: sp.get("state") ?? "", verdict: sp.get("verdict") ?? "", mode: sp.get("mode") ?? "" };
  const [tick, setTick] = useState(0);
  const now = useNow(5000);
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), 5000);
    return () => clearInterval(t);
  }, []);
  const { data, error, loading, reload } = useAsync(() => api.runs(100, f), [f.state, f.verdict, f.mode, tick]);

  const setFilter = (k: string, v: string) => {
    const p = new URLSearchParams(sp.toString());
    if (v) p.set(k, v);
    else p.delete(k);
    const qs = p.toString();
    router.replace(qs ? `${path}?${qs}` : path);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
        <div>
          <div className="label flex items-center gap-2">
            <LiveDot /> refreshes every 5 s
          </div>
          <h1 className="mt-1.5 font-display text-[32px] font-bold leading-[1.1] tracking-[-0.03em]">Runs ledger</h1>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-4">
          <Filter name="state" label="state" options={STATES} value={f.state} onChange={setFilter} />
          <Filter name="verdict" label="verdict" options={VERDICTS} value={f.verdict} onChange={setFilter} />
          <Filter name="mode" label="mode" options={MODES} value={f.mode} onChange={setFilter} />
        </div>
      </div>
      {data && data.length ? <Distribution runs={data} /> : null}
      {error && !data ? (
        <ApiOffline error={error} onRetry={reload} />
      ) : loading && !data ? (
        <Skeleton className="h-48" />
      ) : data && data.length === 0 ? (
        <Notice title="No runs match these filters">Clear a filter, or launch one from the Attack Lab (Ctrl/⌘ K).</Notice>
      ) : (
        <div className="pane overflow-x-auto" data-testid="runs-table">
          <table className="w-full min-w-[52rem] text-left">
            <thead className="border-b border-line bg-raised/50">
              <tr className="label">
                <th className="px-4 py-2 font-normal">verdict</th>
                <th className="px-3 py-2 font-normal">scenario</th>
                <th className="px-3 py-2 font-normal">mode</th>
                <th className="px-3 py-2 font-normal">state</th>
                <th className="px-3 py-2 font-normal">strikes</th>
                <th className="px-3 py-2 font-normal">attempts</th>
                <th className="px-3 py-2 font-normal">by</th>
                <th className="px-3 py-2 font-normal">created</th>
                <th className="px-4 py-2 text-right font-normal">run</th>
              </tr>
            </thead>
            <tbody>
              {data?.map((r) => {
                const href = `/runs/${encodeURIComponent(r.run_id)}`;
                return (
                  <tr
                    key={r.run_id}
                    data-testid="runs-row"
                    data-run-id={r.run_id}
                    data-state={r.state}
                    data-verdict={r.verdict ?? ""}
                    data-mode={r.mode}
                    onClick={() => router.push(href)}
                    className="cursor-pointer border-t border-line transition-colors first:border-t-0 hover:bg-white/[0.03]"
                  >
                    <td className="px-4 py-2">
                      <span className={cn("inline-flex items-center gap-1.5 font-mono text-[11.5px] font-semibold", r.verdict === "PASS" ? "text-pass" : r.verdict === null ? "text-beam" : verdictSev(r.verdict) === "fail" ? "text-fail" : "text-warn")}>
                        {r.verdict === null ? <LiveDot /> : <Glyph sev={verdictSev(r.verdict)} />}
                        {r.verdict ?? "RUNNING"}
                      </span>
                    </td>
                    <td className="max-w-[18rem] truncate px-3 py-2 font-mono text-code text-fg">{escapeControl(r.scenario ?? "-")}</td>
                    <td className="px-3 py-2">
                      <ModeBadge mode={r.mode} />
                    </td>
                    <td className="px-3 py-2 font-mono text-[11.5px] text-muted">{r.state}</td>
                    <td className="px-3 py-2">
                      <span className="flex items-center gap-1" aria-label={`${r.strikes} strikes`}>
                        {[0, 1].map((i) => (
                          <span key={i} className={cn("h-1.5 w-1.5 rounded-full border", i < r.strikes ? "border-fail bg-fail" : "border-line2")} />
                        ))}
                        {r.strikes > 2 ? <span className="ml-1 font-mono text-[11px] text-fail">{r.strikes}</span> : null}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11.5px] text-muted">{r.attempts}</td>
                    <td className="max-w-[9rem] truncate px-3 py-2 font-mono text-[11.5px] text-faint">{r.submitted_by ? escapeControl(r.submitted_by) : "-"}</td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11.5px] text-faint" title={r.created_at}>
                      {ago(r.created_at, now)}
                    </td>
                    <td className="px-4 py-2 text-right">
                      <Link href={href} onClick={(e) => e.stopPropagation()} className="font-mono text-[11.5px] text-muted underline-offset-2 hover:text-fg hover:underline">
                        {r.run_id.slice(0, 8)}
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
