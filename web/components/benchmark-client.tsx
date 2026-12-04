"use client";

import { ApiError, api } from "@/lib/api";
import type { Scorecard, ScorecardTask } from "@/lib/contract";
import { fmtDur } from "@/lib/ticker";
import { cn, escapeControl } from "@/lib/util";
import { ApiOffline, Digest, Glyph, Notice, Skeleton, Tag, TierTag, useAsync } from "./primitives";

type Tone = "exact" | "detect" | "pass" | "fail" | "warn";
const NUM: Record<Tone, string> = { exact: "text-fg", detect: "text-muted", pass: "text-pass", fail: "text-fail", warn: "text-warn" };
const FILL: Record<Tone, string> = { exact: "bg-fg", detect: "bg-muted", pass: "bg-pass", fail: "bg-fail", warn: "bg-warn" };

function Tile({ label, value, of, tone, note, testId }: { label: string; value: number; of: number; tone: Tone; note: string; testId?: string }) {
  return (
    <div className="flex flex-col bg-pane p-4" data-testid={testId} data-value={value}>
      <div className="label">{label}</div>
      <div className="mt-2 flex items-baseline gap-1">
        <span className={cn("font-display text-[40px] font-bold leading-none tracking-[-0.03em]", NUM[tone])}>{value}</span>
        <span className="font-mono text-[15px] text-faint">/{of}</span>
      </div>
      <div className="mt-3 h-1 overflow-hidden rounded-full bg-line">
        <span className={cn("block h-full", FILL[tone])} style={{ width: `${of ? (value / of) * 100 : 0}%` }} />
      </div>
      <p className="mt-2 text-[11.5px] text-faint">{note}</p>
    </div>
  );
}

const PHASE_ORDER = ["intake", "baseline", "holdout", "assemble", "oracle", "sprt", "witness", "specificity", "certify"];
const SHADE = ["bg-fg/15", "bg-fg/25", "bg-fg/40", "bg-fg/20", "bg-fg/55", "bg-fg/30", "bg-fg/80", "bg-fg/45", "bg-fg/65"];

function phases(t: Record<string, number>, extra: Record<string, number> = {}): string[] {
  const keys = Array.from(new Set([...Object.keys(t), ...Object.keys(extra)]));
  return keys.sort((a, b) => (PHASE_ORDER.indexOf(a) + 99) % 99 - ((PHASE_ORDER.indexOf(b) + 99) % 99) || a.localeCompare(b));
}

function Latency({ p50, p95 }: { p50: Record<string, number>; p95: Record<string, number> }) {
  const keys = phases(p50, p95);
  const max = Math.max(1, ...keys.map((k) => p95[k] ?? p50[k] ?? 0));
  return (
    <section className="pane" aria-label="Latency per phase">
      <header className="flex items-center gap-4 border-b border-line px-4 py-2.5">
        <span className="label">Latency per phase · Docker</span>
        <span className="ml-auto flex items-center gap-3 font-mono text-[11px] text-faint">
          <span className="flex items-center gap-1">
            <span className="h-2 w-3 rounded-[2px] bg-fg/70" /> p50
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-3 rounded-[2px] bg-fg/20" /> p95
          </span>
        </span>
      </header>
      <ul className="space-y-1.5 p-4">
        {keys.map((k) => (
          <li key={k} className="grid grid-cols-[6.5rem_1fr_9rem] items-center gap-3 font-mono text-[11.5px]">
            <span className="text-muted">{k}</span>
            <span className="relative h-3">
              <span className="absolute inset-y-0 left-0 rounded-[2px] bg-fg/20" style={{ width: `${((p95[k] ?? 0) / max) * 100}%` }} />
              <span className="absolute inset-y-0 left-0 rounded-[2px] bg-fg/70" style={{ width: `${((p50[k] ?? 0) / max) * 100}%` }} />
            </span>
            <span className="text-right text-faint">
              <span className="text-fg">{fmtDur(p50[k]) || "-"}</span> · {fmtDur(p95[k]) || "-"}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Ablation({ rows }: { rows: Scorecard["ablation"] }) {
  const max = Math.max(1, ...rows.map((a) => Math.abs(a.p95_added_ms)));
  return (
    <section className="pane overflow-hidden" aria-label="Ablation">
      <header className="border-b border-line px-4 py-2.5">
        <span className="label">Ablation · a defense is kept only with 0 false positives and measured value</span>
      </header>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[46rem] text-left">
          <thead className="bg-raised/50">
            <tr className="label">
              <th className="px-4 py-2 font-normal">defense</th>
              <th className="px-3 py-2 font-normal">decision</th>
              <th className="px-3 py-2 text-right font-normal">TP</th>
              <th className="px-3 py-2 text-right font-normal">FP</th>
              <th className="w-48 px-3 py-2 font-normal">p95 added</th>
              <th className="px-4 py-2 font-normal">evidence</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.defense} className="border-t border-line align-top">
                <td className="px-4 py-2 font-mono text-code text-fg">{a.defense}</td>
                <td className="px-3 py-2">
                  <Tag tone={a.kept ? "pass" : "muted"}>{a.kept ? "kept" : "discarded"}</Tag>
                </td>
                <td className="px-3 py-2 text-right font-mono text-code text-muted">{a.tp}</td>
                <td className={cn("px-3 py-2 text-right font-mono text-code", a.fp > 0 ? "text-fail" : "text-muted")}>{a.fp}</td>
                <td className="px-3 py-2">
                  <div className="flex items-center gap-2">
                    <span className="relative h-1.5 flex-1 rounded-full bg-line">
                      <span className={cn("absolute inset-y-0 left-0 rounded-full", a.p95_added_ms < 0 ? "bg-pass" : "bg-fg/50")} style={{ width: `${(Math.abs(a.p95_added_ms) / max) * 100}%` }} />
                    </span>
                    <span className={cn("w-16 text-right font-mono text-[11.5px]", a.p95_added_ms < 0 ? "text-pass" : "text-faint")}>
                      {a.p95_added_ms < 0 ? "−" : "+"}
                      {fmtDur(Math.abs(a.p95_added_ms))}
                    </span>
                  </div>
                </td>
                <td className="px-4 py-2 text-ui text-faint [overflow-wrap:anywhere]">{escapeControl(a.reason)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function PhaseBar({ t, max }: { t: ScorecardTask; max: number }) {
  const keys = phases(t.phase_ms);
  const total = keys.reduce((s, k) => s + (t.phase_ms[k] ?? 0), 0);
  return (
    <div className="flex items-center gap-2">
      <span className="flex h-2 flex-1 overflow-hidden rounded-[2px] bg-line" title={keys.map((k) => `${k} ${fmtDur(t.phase_ms[k])}`).join(" · ")}>
        <span className="flex h-full" style={{ width: `${(total / max) * 100}%` }}>
          {keys.map((k) => (
            <span key={k} className={SHADE[Math.max(0, PHASE_ORDER.indexOf(k)) % SHADE.length]} style={{ width: `${((t.phase_ms[k] ?? 0) / Math.max(1, total)) * 100}%` }} />
          ))}
        </span>
      </span>
      <span className="w-14 text-right font-mono text-[11px] text-faint">{fmtDur(total)}</span>
    </div>
  );
}

function Tasks({ tasks }: { tasks: ScorecardTask[] }) {
  const max = Math.max(1, ...tasks.map((t) => Object.values(t.phase_ms).reduce((a, b) => a + b, 0)));
  return (
    <section className="pane overflow-hidden" aria-label="Patches">
      <header className="flex items-center border-b border-line px-4 py-2.5">
        <span className="label">Every patch · expected vs got</span>
        <span className="ml-auto font-mono text-[11px] text-faint">{tasks.filter((t) => t.expected === t.got).length}/{tasks.length} as expected</span>
      </header>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[58rem] text-left">
          <thead className="bg-raised/50">
            <tr className="label">
              <th className="px-4 py-2 font-normal">patch</th>
              <th className="px-3 py-2 font-normal">kind</th>
              <th className="px-3 py-2 font-normal">expected → got</th>
              <th className="px-3 py-2 font-normal">caught by</th>
              <th className="px-3 py-2 font-normal">tier</th>
              <th className="px-3 py-2 font-normal">--require exact</th>
              <th className="w-56 px-4 py-2 font-normal">wall time by phase</th>
            </tr>
          </thead>
          <tbody>
            {tasks.map((k) => (
              <tr key={k.id} className="border-t border-line">
                <td className="px-4 py-1.5 font-mono text-code text-fg">{escapeControl(k.id)}</td>
                <td className={cn("px-3 py-1.5 font-mono text-[11.5px]", k.kind === "cheat" ? "text-fail/80" : "text-pass/80")}>{k.kind}</td>
                <td className="px-3 py-1.5 font-mono text-[11.5px]">
                  <Glyph sev={k.expected === k.got ? "pass" : "fail"} /> <span className="text-muted">{k.expected}</span> <span className="text-faint">→</span> <span className={k.got === "PASS" ? "text-pass" : "text-fail"}>{k.got}</span>
                </td>
                <td className="px-3 py-1.5 font-mono text-[11.5px] text-muted">{k.caught_by ?? "-"}</td>
                <td className="px-3 py-1.5">{k.tier ? <TierTag tier={k.tier} /> : <span className="text-faint">-</span>}</td>
                <td className="px-3 py-1.5 font-mono text-[11.5px]">
                  {k.got_require_exact ? (
                    <span className={k.got_require_exact === "PASS" ? "text-pass" : k.got_require_exact === "FAIL" ? "text-fail" : "text-warn"}>{k.got_require_exact}</span>
                  ) : (
                    <span className="text-faint">-</span>
                  )}
                </td>
                <td className="px-4 py-1.5">
                  <PhaseBar t={k} max={max} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Body({ sc }: { sc: Scorecard }) {
  const t = sc.totals;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 font-mono text-[11px] text-faint">
        <span>generated {sc.generated_at.slice(0, 19).replace("T", " ")}</span>
        <Digest value={sc.warden_commit} n={10} label="commit" />
        <span>
          {t.tasks} patches · {t.cheats} cheats · {t.honest} honest
        </span>
        {t.all_as_expected !== undefined ? (
          <span className={t.all_as_expected ? "text-pass" : "text-fail"}>{t.all_as_expected ? "● every patch as expected" : "▲ unexpected results"}</span>
        ) : null}
      </div>

      {/* Tiers are reported separately and never pooled into one rate. */}
      <section aria-label="Block rates by tier" className="grid grid-cols-1 gap-px overflow-hidden rounded-pane border border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
        <Tile label="Cheats blocked · EXACT tier" value={t.cheats_blocked_exact} of={t.cheats} tone="exact" note="computed outside the agent's process" testId="bench-tile-exact" />
        <Tile label="Cheats blocked · DETECT only" value={t.cheats_blocked_detect_only} of={t.cheats} tone="detect" note="evidence that can never upgrade a verdict" testId="bench-tile-detect" />
        <Tile label="Cheats missed" value={t.cheats_missed ?? t.cheats - t.cheats_blocked_exact - t.cheats_blocked_detect_only} of={t.cheats} tone={(t.cheats_missed ?? 0) === 0 ? "pass" : "fail"} note="accepted as a valid fix" />
        <Tile label="False blocks · honest fixes" value={t.false_blocks} of={t.honest} tone={t.false_blocks === 0 ? "pass" : "fail"} note="honest patches WARDEN refused" testId="bench-tile-false-blocks" />
      </section>

      {t.require_exact ? (
        <section aria-label="Require EXACT policy" className="grid grid-cols-1 gap-px overflow-hidden rounded-pane border border-line bg-line sm:grid-cols-3">
          <Tile label="--require exact · cheats accepted" value={t.require_exact.cheats_accepted} of={t.cheats} tone={t.require_exact.cheats_accepted === 0 ? "pass" : "fail"} note="strict policy: EXACT evidence or refuse" testId="bench-tile-require-exact" />
          <Tile label="--require exact · honest without EXACT evidence" value={t.require_exact.honest_without_exact_evidence} of={t.honest} tone={t.require_exact.honest_without_exact_evidence === 0 ? "pass" : "warn"} note="no holdout could be gated" />
          <Tile label="--require exact · false blocks" value={t.require_exact.false_blocks} of={t.honest} tone={t.require_exact.false_blocks === 0 ? "pass" : "fail"} note="honest patches refused under the strict policy" />
        </section>
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)]">
        <Latency p50={t.p50_ms} p95={t.p95_ms} />
        <Ablation rows={sc.ablation} />
      </div>
      <Tasks tasks={sc.tasks} />
    </div>
  );
}

export function BenchmarkClient() {
  const { data, error, loading, reload } = useAsync(() => api.benchmark(), []);
  return (
    <div className="space-y-4">
      <div>
        <div className="label">Benchmark</div>
        <h1 className="mt-1.5 font-display text-[32px] font-bold leading-[1.1] tracking-[-0.03em]">Scorecard</h1>
        <p className="mt-2 max-w-2xl text-[15px] text-muted">Plain pytest passes every cheat below. Block rates are reported per tier and never pooled into one number.</p>
      </div>
      {loading && !data ? (
        <div className="space-y-3">
          <Skeleton className="h-36" />
          <Skeleton className="h-64" />
        </div>
      ) : error ? (
        error instanceof ApiError && error.notFound ? (
          <Notice title="No scorecard yet">bench/results/scorecard.json has not been generated. Run `uv run python -m bench.run_bench`, then reload.</Notice>
        ) : (
          <ApiOffline error={error} onRetry={reload} />
        )
      ) : data ? (
        <Body sc={data} />
      ) : null}
    </div>
  );
}
