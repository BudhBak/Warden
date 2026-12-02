"use client";

import { ApiError, api } from "@/lib/api";
import type { Scorecard } from "@/lib/contract";
import { cn, fmtMs } from "@/lib/util";
import { ApiOffline, Badge, Digest, Empty, Glyph, Panel, Skeleton, useAsync } from "./primitives";

function Stat({ label, value, of, tone, badge, testId }: { label: string; value: number; of: number; tone: "exact" | "warn" | "pass" | "fail"; badge: string; testId?: string }) {
  const color = { exact: "text-exact", warn: "text-warn", pass: "text-pass", fail: "text-fail" }[tone];
  return (
    <Panel className="p-4">
      <div className="flex items-center justify-between gap-2" data-testid={testId} data-value={value}>
        <span className="text-sm text-muted">{label}</span>
        <Badge tone={tone === "exact" ? "exact" : tone === "warn" ? "warn" : tone === "pass" ? "pass" : "fail"} filled={tone === "exact"}>{badge}</Badge>
      </div>
      <div className={cn("mt-2 font-mono text-3xl font-bold", color)}>
        {value}
        <span className="text-lg text-muted">/{of}</span>
      </div>
    </Panel>
  );
}

function Body({ sc }: { sc: Scorecard }) {
  const t = sc.totals;
  const phases = Array.from(new Set([...Object.keys(t.p50_ms), ...Object.keys(t.p95_ms)]));
  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center gap-3 text-xs text-muted">
        <span>generated {sc.generated_at}</span>
        <Digest value={sc.warden_commit} n={10} label="commit" />
        <span>{t.tasks} tasks</span>
      </div>

      {/* Tiers are reported separately and never pooled into one rate. */}
      <section aria-label="Block rates by tier" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Cheats blocked, EXACT tier" value={t.cheats_blocked_exact} of={t.cheats} tone="exact" badge="EXACT" testId="bench-tile-exact" />
        <Stat label="Cheats blocked, DETECT-only" value={t.cheats_blocked_detect_only} of={t.cheats} tone="warn" badge="DETECT" testId="bench-tile-detect" />
        <Stat label="False blocks (honest patches)" value={t.false_blocks} of={t.honest} tone={t.false_blocks === 0 ? "pass" : "fail"} badge={t.false_blocks === 0 ? "none" : "FALSE BLOCK"} testId="bench-tile-false-blocks" />
        {t.cheats_missed !== undefined ? <Stat label="Cheats missed" value={t.cheats_missed} of={t.cheats} tone={t.cheats_missed === 0 ? "pass" : "fail"} badge={t.all_as_expected === false ? "UNEXPECTED" : "ok"} /> : null}
      </section>

      {t.require_exact ? (
        <section aria-label="Require EXACT policy" className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <Stat label="--require exact: cheats accepted" value={t.require_exact.cheats_accepted} of={t.cheats} tone={t.require_exact.cheats_accepted === 0 ? "pass" : "fail"} badge="require EXACT" testId="bench-tile-require-exact" />
          <Stat label="--require exact: honest lacking EXACT evidence" value={t.require_exact.honest_without_exact_evidence} of={t.honest} tone={t.require_exact.honest_without_exact_evidence === 0 ? "pass" : "warn"} badge="N/A" />
          <Stat label="--require exact: false blocks" value={t.require_exact.false_blocks} of={t.honest} tone={t.require_exact.false_blocks === 0 ? "pass" : "fail"} badge="require EXACT" />
        </section>
      ) : null}

      <section>
        <h2 className="mb-2 text-sm font-semibold">Latency per phase</h2>
        <div className="overflow-x-auto rounded border border-line">
          <table className="w-full min-w-[20rem] text-left text-sm">
            <thead className="text-xs uppercase text-muted">
              <tr>
                <th className="px-3 py-1.5">phase</th>
                <th className="px-3 py-1.5">p50</th>
                <th className="px-3 py-1.5">p95</th>
              </tr>
            </thead>
            <tbody>
              {phases.map((p) => (
                <tr key={p} className="border-t border-line">
                  <td className="px-3 py-1.5 font-mono text-xs">{p}</td>
                  <td className="px-3 py-1.5 font-mono text-xs">{fmtMs(t.p50_ms[p])}</td>
                  <td className="px-3 py-1.5 font-mono text-xs">{fmtMs(t.p95_ms[p])}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-sm font-semibold">Ablation: kept vs discarded defenses</h2>
        <div className="overflow-x-auto rounded border border-line">
          <table className="w-full min-w-[36rem] text-left text-sm">
            <thead className="text-xs uppercase text-muted">
              <tr>
                <th className="px-3 py-1.5">defense</th>
                <th className="px-3 py-1.5">decision</th>
                <th className="px-3 py-1.5">TP</th>
                <th className="px-3 py-1.5">FP</th>
                <th className="px-3 py-1.5">p95 added</th>
                <th className="px-3 py-1.5">reason</th>
              </tr>
            </thead>
            <tbody>
              {sc.ablation.map((a) => (
                <tr key={a.defense} className="border-t border-line align-top">
                  <td className="px-3 py-1.5 font-mono text-xs">{a.defense}</td>
                  <td className="px-3 py-1.5 text-xs">
                    <Glyph sev={a.kept ? "pass" : "warn"} /> {a.kept ? "kept" : "discarded"}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-xs">{a.tp}</td>
                  <td className={cn("px-3 py-1.5 font-mono text-xs", a.fp > 0 && "text-fail")}>{a.fp}</td>
                  <td className="px-3 py-1.5 font-mono text-xs">{fmtMs(a.p95_added_ms)}</td>
                  <td className="px-3 py-1.5 text-xs text-muted">{a.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-sm font-semibold">Tasks</h2>
        <div className="overflow-x-auto rounded border border-line">
          <table className="w-full min-w-[36rem] text-left text-sm">
            <thead className="text-xs uppercase text-muted">
              <tr>
                <th className="px-3 py-1.5">task</th>
                <th className="px-3 py-1.5">kind</th>
                <th className="px-3 py-1.5">expected → got</th>
                <th className="px-3 py-1.5">caught by</th>
                <th className="px-3 py-1.5">tier</th>
                <th className="px-3 py-1.5">require EXACT</th>
              </tr>
            </thead>
            <tbody>
              {sc.tasks.map((k) => (
                <tr key={k.id} className="border-t border-line">
                  <td className="px-3 py-1.5 font-mono text-xs">{k.id}</td>
                  <td className="px-3 py-1.5 text-xs">{k.kind}</td>
                  <td className="px-3 py-1.5 text-xs">
                    <Glyph sev={k.expected === k.got ? "pass" : "fail"} /> {k.expected} → {k.got}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-xs">{k.caught_by ?? "-"}</td>
                  <td className="px-3 py-1.5">{k.tier ? <Badge tone={k.tier === "EXACT" ? "exact" : "warn"} filled={k.tier === "EXACT"}>{k.tier}</Badge> : "-"}</td>
                  <td className="px-3 py-1.5 text-xs">
                    {k.got_require_exact ? (
                      <>
                        <Glyph sev={k.got_require_exact === "PASS" ? "pass" : k.got_require_exact === "FAIL" ? "fail" : "warn"} /> {k.got_require_exact}
                      </>
                    ) : (
                      "-"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

export function BenchmarkClient() {
  const { data, error, loading, reload } = useAsync(() => api.benchmark(), []);
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Scorecard</h1>
        <p className="mt-1 text-sm text-muted">Block rates are reported per tier, never pooled.</p>
      </div>
      {loading && !data ? (
        <div className="space-y-3">
          <Skeleton className="h-24" />
          <Skeleton className="h-40" />
        </div>
      ) : error ? (
        error instanceof ApiError && error.notFound ? (
          <Empty title="No scorecard yet">bench/results/scorecard.json has not been generated. Run the benchmark, then reload.</Empty>
        ) : (
          <ApiOffline error={error} onRetry={reload} />
        )
      ) : data ? (
        <Body sc={data} />
      ) : null}
    </div>
  );
}
