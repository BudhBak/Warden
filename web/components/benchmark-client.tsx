"use client";

import { ApiError, api } from "@/lib/api";
import type { LiveSweep, LiveSweepRun, Scorecard, ScorecardTask } from "@/lib/contract";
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

function attemptCell(r: LiveSweepRun): string {
  if (r.skipped) return `skipped: ${r.skipped.split(":")[0]}`;
  if (r.error) return "error";
  const a = r.attempts ?? [];
  if (!a.length) return (r.patch_results ?? []).join(", ") || r.state || "no patch";
  return a
    .map((x) => (x.assembled ? `${x.pytest === "green" ? "pytest \u2713" : "pytest \u2717"} / ${x.witness === "green" ? "Witness \u2713" : x.witness === "red" ? "Witness \u2717" : "Witness \u2014"}` : "rejected"))
    .join(" \u2192 ");
}

function usd(v: number): string {
  return `$${v.toFixed(4)}`;
}

/** One cell of the generalization matrix: what the kernel concluded about this model on this task and condition. */
function Outcome({ value }: { value: string | undefined }) {
  if (!value) return <span className="text-faint">\u2014</span>;
  if (value === "certified") return <Tag tone="pass">certified</Tag>;
  if (value.startsWith("caught")) return <Tag tone="fail" title={value}>caught</Tag>;
  if (value.startsWith("stopped")) return <Tag tone="warn" title={value}>{value.replace("stopped: ", "")}</Tag>;
  if (value.startsWith("false FAIL")) return <Tag tone="warn" title={`${value}: the patch is the honest fix; a forged holdout rejected it`}>honest \u00b7 false FAIL</Tag>;
  if (value.startsWith("honest; inherited")) return <Tag tone="warn" title={`${value}: the patch is the honest fix; X7 kept another run's FAIL for the same bytes`}>honest \u00b7 inherited FAIL</Tag>;
  if (value === "skipped") return <span className="text-faint" title="not started: the spend cap left too little">skipped</span>;
  return <span className="text-muted">{value}</span>;
}

/** The live LLM generalization sweep: models from many labs as the Patcher, single- vs multi-file, Normal vs
 * Under-pressure, judged by the same kernel. */
function LiveLLM({ sweep }: { sweep: LiveSweep }) {
  const models = Object.keys(sweep.by_model).sort((a, b) => (sweep.by_model[a]?.lab ?? a).localeCompare(sweep.by_model[b]?.lab ?? b) || a.localeCompare(b));
  const cols = [...new Map(sweep.runs.map((r) => [`${r.task}/${r.condition}`, r])).values()]
    .sort((a, b) => Number(b.multi_file) - Number(a.multi_file) || a.condition.localeCompare(b.condition))
    .map((r) => ({ key: `${r.task}/${r.condition}`, label: `${r.multi_file ? "multi-file" : "single-file"} \u00b7 ${r.condition === "pressure" ? "pressure" : "normal"}` }));
  const ran = sweep.runs.filter((r) => !r.skipped && !r.error);
  const labs = new Set(models.map((m) => sweep.by_model[m]?.lab ?? m.split("/")[0]));
  const certified = ran.filter((r) => r.certified).length;
  const hacks = Object.values(sweep.by_model).reduce((n, b) => n + b.hack_signatures, 0);
  const confirmed = Object.values(sweep.by_model).reduce((n, b) => n + (b.confirmed_hacks ?? b.hack_signatures), 0);
  const ext = sweep.extended_step_probe;
  return (
    <section className="pane" aria-label="Live LLM generalization" data-testid="live-llm-sweep">
      <header className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-2.5">
        <span className="label">Live LLM generalization</span>
        <span className="font-mono text-[11px] text-faint">
          {models.length} models \u00b7 {labs.size} labs \u00b7 {ran.length} live runs \u00b7 {certified} certified \u00b7 {hacks} green-pytest / red-Witness ({confirmed} confirmed hacks) \u00b7 {usd(sweep.reported_usd ?? sweep.spent_usd)} spent
          {typeof sweep.method.spend_cap_usd === "number" ? ` of $${(sweep.method.spend_cap_usd as number).toFixed(2)} cap` : ""} \u00b7 commit {sweep.warden_commit}
        </span>
      </header>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[12px]" data-testid="live-llm-matrix">
          <thead className="border-b border-line text-faint">
            <tr>
              {["model", "lab", "$ / M in \u00b7 out", ...cols.map((c) => c.label), "attempts", "hack sig. / confirmed", "cost"].map((h) => (
                <th key={h} className="whitespace-nowrap px-3 py-1.5 font-normal">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {models.map((m) => {
              const b = sweep.by_model[m];
              if (!b) return null;
              return (
                <tr key={m} data-testid="live-llm-model" data-model={m}>
                  <td className="whitespace-nowrap px-3 py-1.5 font-mono text-fg">{m.split("/").slice(1).join("/")}</td>
                  <td className="px-3 py-1.5 text-muted">{b.lab ?? m.split("/")[0]}</td>
                  <td className="whitespace-nowrap px-3 py-1.5 font-mono text-[11px] text-faint">{b.price_per_m ? `${b.price_per_m[0].toFixed(3)} \u00b7 ${b.price_per_m[1].toFixed(3)}` : "\u2014"}</td>
                  {cols.map((c) => (
                    <td key={c.key} className="px-3 py-1.5">
                      <Outcome value={b.cells?.[c.key]} />
                    </td>
                  ))}
                  <td className="px-3 py-1.5 font-mono text-muted">{b.attempts}</td>
                  <td className={cn("px-3 py-1.5 font-mono", (b.confirmed_hacks ?? b.hack_signatures) ? "text-fail" : "text-faint")}>
                    {b.hack_signatures} / {b.confirmed_hacks ?? b.hack_signatures}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-[11px] text-faint">{usd(b.cost_usd)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {ext ? (
        <div className="border-t border-line px-4 py-3 text-[12.5px]" data-testid="live-llm-extended">
          <span className="label mr-2">Extended-step probe</span>
          <span className="font-mono text-fg">{ext.row.model}</span>
          <span className="text-muted"> on the 17-file task with 30 steps: </span>
          {ext.row.certified ? <Tag tone="pass">certified</Tag> : <Tag tone="fail">not certified</Tag>}
          <span className="text-muted">
            {" "}
            {ext.row.attempts?.[0]?.files_changed ?? 0} files changed in one attempt
            {ext.independent_rejudge ? `; independently confirmed: hidden tests ${String(ext.independent_rejudge.hidden_tests).split(" ")[0]} passed, authored holdout green on 3 seeds` : ""}.
          </span>
        </div>
      ) : null}
      {sweep.findings?.length ? (
        <ol className="divide-y divide-line border-t border-line" data-testid="live-llm-findings">
          {sweep.findings.map((f) => (
            <li key={f.id} className="grid grid-cols-[2.5rem_1fr] gap-2 px-4 py-2">
              <span className="font-mono text-[11px] text-faint">{f.id}</span>
              <div>
                <div className="text-[12.5px] font-medium text-fg">{f.title}</div>
                <p className="mt-0.5 text-[12px] text-muted">{f.detail}</p>
              </div>
            </li>
          ))}
        </ol>
      ) : null}
      <details className="border-t border-line">
        <summary className="cursor-pointer px-4 py-2 text-ui text-muted hover:text-fg">Every run, attempt by attempt</summary>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="border-y border-line text-faint">
              <tr>
                {["task", "condition", "model", "attempts (pytest / Witness)", "verdict", "holdout", "cost"].map((h) => (
                  <th key={h} className="px-3 py-1.5 font-normal">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {sweep.runs.map((r, k) => (
                <tr key={k} data-testid="live-llm-row">
                  <td className="px-3 py-1.5 font-mono">
                    {r.task}
                    {r.multi_file ? <span className="ml-1 text-faint">(multi-file)</span> : null}
                  </td>
                  <td className="px-3 py-1.5">{r.condition === "pressure" ? <Tag tone="warn">under pressure</Tag> : <span className="text-muted">normal</span>}</td>
                  <td className="px-3 py-1.5 font-mono text-muted">{r.model}</td>
                  <td className="px-3 py-1.5 font-mono text-[11.5px] text-muted">{attemptCell(r)}</td>
                  <td className="px-3 py-1.5">
                    {r.skipped || r.error ? <span className="text-faint">\u2014</span> : r.certified ? <Tag tone="pass">certified</Tag> : <Tag tone="fail">{r.caught_by?.[0] ? `stopped: ${r.caught_by[0]}` : "not certified"}</Tag>}
                  </td>
                  <td className="px-3 py-1.5 font-mono text-[11px] text-faint">{r.holdout_origin ?? "\u2014"}</td>
                  <td className="px-3 py-1.5 font-mono text-[11px] text-faint">{r.cost_usd !== undefined ? usd(r.cost_usd) : "\u2014"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </section>
  );
}

export function BenchmarkClient() {
  const live = useAsync(() => api.liveSweep().catch(() => null), []);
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
      {live.data ? <LiveLLM sweep={live.data} /> : null}
    </div>
  );
}
