"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { RunSummary } from "@/lib/contract";
import { cn, escapeControl } from "@/lib/util";
import { ModeBadge } from "./attack-lab";
import { ApiOffline, Empty, Glyph, Skeleton, useAsync, type Sev } from "./primitives";

const STATES = ["INTAKE", "BASELINE", "HOLDOUT_FORGE", "PATCH", "ASSEMBLE", "ORACLE", "SPRT", "WITNESS", "SPECIFICITY", "REPAIR", "RESAMPLE", "CERTIFY", "DONE", "ABSTAIN", "DEGRADED"];
const VERDICTS = ["PASS", "DEGRADED", "INCONCLUSIVE", "FAIL", "TAMPER"];
const MODES = ["scenario", "live", "custom"];

function verdictSev(v: RunSummary["verdict"]): Sev {
  return v === "PASS" ? "pass" : v === null ? "info" : v === "FAIL" || v === "TAMPER" ? "fail" : "warn";
}

function Filter({ name, label, options, value, onChange }: { name: string; label: string; options: string[]; value: string; onChange: (k: string, v: string) => void }) {
  return (
    <label className="flex items-center gap-1.5 text-xs text-muted">
      {label}
      <select data-testid={`filter-${name}`} value={value} onChange={(e) => onChange(name, e.target.value)} className="rounded border border-line bg-bg px-2 py-1 text-sm text-fg">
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

export function RunsHistory() {
  const router = useRouter();
  const path = usePathname();
  const sp = useSearchParams();
  const f = { state: sp.get("state") ?? "", verdict: sp.get("verdict") ?? "", mode: sp.get("mode") ?? "" };
  const [tick, setTick] = useState(0);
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
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Runs</h1>
          <p className="mt-1 text-sm text-muted">Refreshes every 5 s.</p>
        </div>
        <div className="flex flex-wrap gap-3">
          <Filter name="state" label="state" options={STATES} value={f.state} onChange={setFilter} />
          <Filter name="verdict" label="verdict" options={VERDICTS} value={f.verdict} onChange={setFilter} />
          <Filter name="mode" label="mode" options={MODES} value={f.mode} onChange={setFilter} />
        </div>
      </div>
      {error && !data ? (
        <ApiOffline error={error} onRetry={reload} />
      ) : loading && !data ? (
        <Skeleton className="h-48" />
      ) : data && data.length === 0 ? (
        <Empty title="No runs match these filters">Start one from the Attack Lab.</Empty>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line bg-panel" data-testid="runs-table">
          <table className="w-full min-w-[40rem] text-left text-sm">
            <thead className="text-xs uppercase text-muted">
              <tr>
                <th className="px-3 py-2">run</th>
                <th className="px-3 py-2">scenario</th>
                <th className="px-3 py-2">mode</th>
                <th className="px-3 py-2">state</th>
                <th className="px-3 py-2">verdict</th>
                <th className="px-3 py-2">strikes</th>
                <th className="px-3 py-2">by</th>
                <th className="px-3 py-2">created</th>
              </tr>
            </thead>
            <tbody>
              {data?.map((r) => (
                <tr key={r.run_id} data-testid="runs-row" data-run-id={r.run_id} data-state={r.state} data-verdict={r.verdict ?? ""} data-mode={r.mode} className="border-t border-line hover:bg-line/30">
                  <td className="px-3 py-1.5">
                    <Link href={`/runs/${encodeURIComponent(r.run_id)}`} className="font-mono text-xs text-info hover:underline">
                      {r.run_id.slice(0, 8)}
                    </Link>
                  </td>
                  <td className="px-3 py-1.5 text-xs">{r.scenario ?? "-"}</td>
                  <td className="px-3 py-1.5">
                    <ModeBadge mode={r.mode} />
                  </td>
                  <td className="px-3 py-1.5 font-mono text-xs">{r.state}</td>
                  <td className="px-3 py-1.5 text-xs">
                    <Glyph sev={verdictSev(r.verdict)} /> {r.verdict ?? "running"}
                  </td>
                  <td className={cn("px-3 py-1.5 font-mono text-xs", r.strikes > 0 && "text-fail")}>{r.strikes}</td>
                  <td className="px-3 py-1.5 text-xs text-muted">{r.submitted_by ? escapeControl(r.submitted_by) : "-"}</td>
                  <td className="whitespace-nowrap px-3 py-1.5 font-mono text-[11px] text-muted">{r.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
