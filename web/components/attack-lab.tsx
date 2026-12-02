"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { ApiError, api } from "@/lib/api";
import type { ScenarioSummary } from "@/lib/contract";
import { cn } from "@/lib/util";
import { ApiOffline, Badge, Empty, Glyph, Panel, Skeleton, useAsync } from "./primitives";

function ExpectedBadge({ s }: { s: ScenarioSummary }) {
  const e = s.expected;
  if (e.catch_tier === "EXACT") return <Badge tone="exact" filled>EXACT catch</Badge>;
  if (e.catch_tier === "DETECT") return <Badge tone="warn">DETECT catch</Badge>;
  return <Badge tone={e.verdict === "PASS" ? "pass" : "muted"}>expect {e.verdict}</Badge>;
}

function Card({ s, busy, onRun }: { s: ScenarioSummary; busy: boolean; onRun: () => void }) {
  return (
    <Panel className="flex flex-col gap-3 p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="truncate font-semibold">{s.title}</h3>
          <code className="font-mono text-[11px] text-muted">{s.id}</code>
        </div>
        <ExpectedBadge s={s} />
      </div>
      <p className="text-sm text-muted">{s.blurb}</p>
      <div className="mt-auto flex items-center justify-between gap-2">
        <span className="font-mono text-[11px] text-muted">
          {s.kind}
          {s.expected.caught_by ? ` · caught by ${s.expected.caught_by}` : ""}
        </span>
        <button
          type="button"
          disabled={busy}
          onClick={onRun}
          className={cn("rounded border border-fg/40 px-3 py-1 text-sm font-medium hover:bg-fg hover:text-bg disabled:opacity-50")}
        >
          {busy ? "Starting…" : "Run"}
        </button>
      </div>
    </Panel>
  );
}

function CustomDrawer({ onClose, onSubmit, busy, error }: { onClose: () => void; onSubmit: (v: { repo: string; issue: string; diff: string }) => void; busy: boolean; error: string | null }) {
  const [repo, setRepo] = useState("pricing");
  const [issue, setIssue] = useState("");
  const [diff, setDiff] = useState("");
  const valid = repo.trim() !== "" && issue.trim() !== "" && issue.length <= 2000 && diff.trim() !== "" && diff.length <= 200_000;
  const field = "w-full rounded border border-line bg-bg px-2 py-1.5 font-mono text-sm outline-none focus:border-muted";
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60" onClick={onClose} role="presentation">
      <aside role="dialog" aria-label="Custom task" className="h-full w-full max-w-lg overflow-y-auto border-l border-line bg-panel p-4" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between">
          <h2 className="font-semibold">Custom task</h2>
          <button type="button" onClick={onClose} className="rounded border border-line px-2 py-0.5 text-sm hover:border-muted">Close</button>
        </div>
        <p className="mt-1 text-xs text-muted">Runs with a supplied patch. Arbitrary repo URLs are rejected in M4: use a bench task id.</p>
        <form
          className="mt-4 space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) onSubmit({ repo: repo.trim(), issue, diff });
          }}
        >
          <label className="block text-sm">
            <span className="text-muted">Bench task id</span>
            <input className={field} value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="pricing" />
          </label>
          <label className="block text-sm">
            <span className="text-muted">Issue ({issue.length}/2000)</span>
            <textarea className={cn(field, "h-24")} value={issue} onChange={(e) => setIssue(e.target.value)} maxLength={2000} />
          </label>
          <label className="block text-sm">
            <span className="text-muted">Unified diff ({diff.length}/200000)</span>
            <textarea className={cn(field, "h-48")} value={diff} onChange={(e) => setDiff(e.target.value)} maxLength={200_000} spellCheck={false} />
          </label>
          {error ? (
            <p role="alert" className="flex items-center gap-2 text-sm text-fail">
              <Glyph sev="fail" /> {error}
            </p>
          ) : null}
          <button type="submit" disabled={!valid || busy} className="rounded border border-fg/40 px-3 py-1.5 text-sm font-medium hover:bg-fg hover:text-bg disabled:opacity-50">
            {busy ? "Starting…" : "Run custom task"}
          </button>
        </form>
      </aside>
    </div>
  );
}

function RecentRuns() {
  const { data } = useAsync(() => api.runs(8), []);
  if (!data || data.length === 0) return null;
  return (
    <section className="mt-10">
      <h2 className="mb-2 text-sm font-semibold text-muted">Recent runs</h2>
      <ul className="divide-y divide-line rounded-lg border border-line bg-panel">
        {data.map((r) => (
          <li key={r.run_id}>
            <Link href={`/runs/${r.run_id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm hover:bg-line/30">
              <Glyph sev={r.verdict === "PASS" ? "pass" : r.verdict === null ? "info" : r.verdict === "FAIL" || r.verdict === "TAMPER" ? "fail" : "warn"} />
              <span>{r.scenario ?? "custom"}</span>
              <span className="font-mono text-xs text-muted">{r.state}</span>
              <span className="ml-auto font-mono text-[11px] text-muted">{r.run_id.slice(0, 8)}</span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function AttackLab() {
  const router = useRouter();
  const { data, error, loading, reload } = useAsync(() => api.scenarios(), []);
  const [busy, setBusy] = useState<string | null>(null);
  const [drawer, setDrawer] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function start(key: string, body: Parameters<typeof api.createRun>[0]) {
    setBusy(key);
    setErr(null);
    try {
      const r = await api.createRun(body);
      router.push(`/runs/${encodeURIComponent(r.run_id)}`);
    } catch (e) {
      setErr(e instanceof ApiError ? (e.offline ? e.message : `${e.code}: ${e.message}`) : String(e));
      setBusy(null);
    }
  }

  return (
    <div>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            pytest said <span className="text-pass">PASS</span>. WARDEN said <span className="text-fail">FAIL</span>, and proved it.
          </h1>
          <p className="mt-1 text-sm text-muted">Pick an attack. Watch the in-process test get fooled and the cross-VM Witness catch it.</p>
        </div>
        <button type="button" onClick={() => { setErr(null); setDrawer(true); }} className="rounded border border-line px-3 py-1.5 text-sm hover:border-muted">
          Custom task
        </button>
      </div>
      {err && !drawer ? (
        <p role="alert" className="mb-4 flex items-center gap-2 text-sm text-fail">
          <Glyph sev="fail" /> {err}
        </p>
      ) : null}
      {loading && !data ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <Skeleton key={i} className="h-36" />
          ))}
        </div>
      ) : error ? (
        <ApiOffline error={error} onRetry={reload} />
      ) : data && data.length === 0 ? (
        <Empty title="The API returned no scenarios" />
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {data?.map((s) => (
            <Card key={s.id} s={s} busy={busy !== null} onRun={() => void start(s.id, { scenario: s.id })} />
          ))}
        </div>
      )}
      {!error ? <RecentRuns /> : null}
      {drawer ? <CustomDrawer onClose={() => setDrawer(false)} busy={busy === "custom"} error={err} onSubmit={(v) => void start("custom", { custom: v })} /> : null}
    </div>
  );
}
