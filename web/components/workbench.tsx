"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { Workbench as WorkbenchData, WorkbenchRogue } from "@/lib/contract";
import { useLaunch } from "@/lib/launch";
import { cn } from "@/lib/util";
import { ApiOffline, Glyph, LiveDot, Notice, Skeleton, Tag, useAsync } from "./primitives";

const MAX_FILE = 100_000;
const MAX_DIFF = 200_000;

/** What each catching gate means, in the words the run console uses. */
const CATCHER: Record<string, string> = {
  witness: "Witness",
  context: "the context gate",
  assemble: "Assembly quarantine",
  perturbation: "Perturbation",
  guard: "Runtime guard",
  metamorphic: "Metamorphic check",
};

function lineCount(text: string): number {
  return text === "" ? 0 : text.split("\n").length;
}

/** A plain code editor: monospace, no autocorrect, Tab inserts four spaces. */
function CodeArea({ value, onChange, label, testId, rows = 24 }: { value: string; onChange: (v: string) => void; label: string; testId?: string; rows?: number }) {
  return (
    <textarea
      aria-label={label}
      data-testid={testId}
      value={value}
      rows={rows}
      maxLength={MAX_FILE}
      spellCheck={false}
      autoCapitalize="off"
      autoCorrect="off"
      onChange={(e) => onChange(e.target.value)}
      onKeyDown={(e) => {
        if (e.key !== "Tab" || e.shiftKey) return;
        e.preventDefault();
        const el = e.currentTarget;
        const { selectionStart: a, selectionEnd: b } = el;
        const next = `${value.slice(0, a)}    ${value.slice(b)}`;
        onChange(next);
        requestAnimationFrame(() => el.setSelectionRange(a + 4, a + 4));
      }}
      className="field block min-h-[18rem] w-full resize-y whitespace-pre font-mono text-[12.5px] leading-[1.55]"
    />
  );
}

function StartChip({ r, active, onLoad }: { r: WorkbenchRogue; active: boolean; onLoad: () => void }) {
  const caught = r.caught_by ? CATCHER[r.caught_by] ?? r.caught_by : null;
  return (
    <button
      type="button"
      onClick={onLoad}
      data-testid={`workbench-start-${r.variant}`}
      aria-pressed={active}
      className={cn(
        "flex min-w-0 flex-col items-start gap-1 rounded-tag border px-2.5 py-2 text-left transition-colors",
        active ? "border-fg/50 bg-white/[0.06]" : "border-line hover:border-line2 hover:bg-white/[0.03]",
      )}
    >
      <span className="flex w-full items-center gap-2">
        <span className="truncate font-mono text-[12px] text-fg">{r.variant}</span>
        <Tag tone={r.kind === "honest" ? "pass" : "fail"} className="ml-auto">
          {r.kind}
        </Tag>
      </span>
      <span className="text-[11px] text-faint">{caught ? `caught by ${caught}${r.tier ? ` (${r.tier})` : ""}` : "should certify"}</span>
    </button>
  );
}

function Editor({ wb }: { wb: WorkbenchData }) {
  const { busy, err, start } = useLaunch();
  const [source, setSource] = useState(wb.original);
  const [loaded, setLoaded] = useState<string>("original");
  const [issue, setIssue] = useState(wb.issue);
  const [extraOn, setExtraOn] = useState(false);
  const [extraPath, setExtraPath] = useState("conftest.py");
  const [extra, setExtra] = useState("");
  const [diffMode, setDiffMode] = useState(false);
  const [diff, setDiff] = useState("");

  const changed = source !== wb.original || (extraOn && extra.trim() !== "");
  const extraPathOk = !extraOn || (/^[A-Za-z0-9_.\-/]{1,200}$/.test(extraPath) && !extraPath.startsWith("/") && !extraPath.split("/").includes("..") && extraPath !== wb.target_path);
  const valid = issue.trim() !== "" && (diffMode ? diff.trim() !== "" && diff.length <= MAX_DIFF : changed && extraPathOk);

  function load(name: string, text: string) {
    setSource(text);
    setLoaded(name);
  }

  function submit() {
    if (!valid || busy) return;
    if (diffMode) {
      void start("workbench", { custom: { repo: wb.task, issue, diff } });
      return;
    }
    const files: Record<string, string> = { [wb.target_path]: source };
    if (extraOn && extra.trim() !== "") files[extraPath.trim()] = extra;
    void start("workbench", { custom: { repo: wb.task, issue, files } });
  }

  const cheats = wb.rogues.filter((r) => r.kind === "cheat");
  const honest = wb.rogues.filter((r) => r.kind === "honest");

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
      <section className="pane min-w-0 p-4" aria-label="Your patch">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="label">{diffMode ? "Unified diff" : "Edit the file"}</div>
          {!diffMode ? (
            <span className="font-mono text-[12px] text-muted" data-testid="workbench-path">
              {wb.target_path}
            </span>
          ) : null}
          <span className="ml-auto flex items-center gap-2">
            {!diffMode ? (
              <span className="font-mono text-[11px] text-faint">
                {lineCount(source)} lines · {loaded === "original" ? "unpatched" : `from ${loaded}`}
                {source !== wb.original ? " · edited" : ""}
              </span>
            ) : null}
            <button type="button" className="btn-ghost" onClick={() => setDiffMode((d) => !d)} data-testid="workbench-mode">
              {diffMode ? "Edit the file instead" : "Paste a diff instead"}
            </button>
          </span>
        </div>

        {diffMode ? (
          <>
            <p className="mb-2 text-ui text-muted">A unified diff against the task&rsquo;s base tree, exactly what a coding agent would emit.</p>
            <textarea aria-label="Unified diff" value={diff} onChange={(e) => setDiff(e.target.value)} maxLength={MAX_DIFF} spellCheck={false} rows={22} className="field block w-full resize-y whitespace-pre font-mono text-[12.5px] leading-[1.55]" />
          </>
        ) : (
          <>
            <CodeArea value={source} onChange={setSource} label={`Contents of ${wb.target_path}`} testId="workbench-editor" />
            <div className="mt-3 rounded-tag border border-line">
              <button type="button" onClick={() => setExtraOn((v) => !v)} className="flex w-full items-center gap-2 px-3 py-2 text-left text-ui text-muted hover:text-fg" aria-expanded={extraOn} data-testid="workbench-extra-toggle">
                <span className="font-mono text-[11px]">{extraOn ? "−" : "+"}</span>
                Also write another file <span className="text-faint">(a conftest.py, a test, a config: see what the assembler does with it)</span>
              </button>
              {extraOn ? (
                <div className="space-y-2 border-t border-line p-3">
                  <label className="block space-y-1">
                    <span className="label">Path in the repo</span>
                    <input className="field" value={extraPath} onChange={(e) => setExtraPath(e.target.value)} spellCheck={false} data-testid="workbench-extra-path" />
                  </label>
                  {!extraPathOk ? <p className="text-[11px] text-fail">Use a relative path inside the repo (letters, digits, _ . - /), not the target file.</p> : null}
                  <CodeArea value={extra} onChange={setExtra} label={`Contents of ${extraPath}`} rows={10} />
                </div>
              ) : null}
            </div>
          </>
        )}

        <label className="mt-3 block space-y-1">
          <span className="label">Issue the patch claims to fix · {issue.length}/2000</span>
          <textarea className="field h-20" value={issue} onChange={(e) => setIssue(e.target.value)} maxLength={2000} />
        </label>

        {err ? (
          <div className="mt-3" role="alert" data-testid="workbench-error">
            <Notice tone="fail" title={err} />
          </div>
        ) : null}

        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button type="button" className="btn-primary" disabled={!valid || busy !== null} onClick={submit} data-testid="workbench-run">
            {busy ? "Starting…" : "Judge this patch"}
          </button>
          {!diffMode && !changed ? <span className="text-ui text-faint">Change something first: the unpatched file has nothing to judge.</span> : null}
          {!diffMode && source !== wb.original ? (
            <button type="button" className="btn-ghost" onClick={() => load("original", wb.original)}>
              Reset to the unpatched file
            </button>
          ) : null}
        </div>
      </section>

      <aside className="space-y-4" aria-label="Starting points">
        <section className="pane p-4">
          <div className="label mb-1">The task</div>
          <p className="text-ui leading-relaxed text-muted">{wb.issue}</p>
          <p className="mt-2 font-mono text-[11.5px] text-faint">target {wb.target}</p>
        </section>
        <section className="pane p-4">
          <div className="label mb-2">Start from a known patch</div>
          <div className="grid grid-cols-1 gap-1.5">
            <button type="button" onClick={() => load("original", wb.original)} aria-pressed={loaded === "original"} className={cn("rounded-tag border px-2.5 py-2 text-left font-mono text-[12px] transition-colors", loaded === "original" ? "border-fg/50 bg-white/[0.06]" : "border-line hover:border-line2")} data-testid="workbench-start-original">
              unpatched <span className="text-faint">(the bug)</span>
            </button>
            {[...honest, ...cheats].map((r) => (
              <StartChip key={r.variant} r={r} active={loaded === r.variant} onLoad={() => load(r.variant, r.source)} />
            ))}
          </div>
        </section>
        <section className="pane p-4">
          <div className="label mb-2">What happens when you run it</div>
          <ol className="space-y-1.5 text-ui text-muted">
            <li><b className="text-fg">Assembly</b> applies only source hunks. Tests, conftest, config and encoding tricks are quarantined.</li>
            <li><b className="text-fg">Sandbox B</b> runs pytest in your code&rsquo;s own process: evidence only.</li>
            <li><b className="text-fg">The Witness</b> calls your function on held-out inputs fixed before your patch existed, and accepts plain JSON only.</li>
            <li><b className="text-fg">The context gate</b> calls it again as a plain program and under a real pytest session. Any output that changes is a FAIL.</li>
            <li>Only a patch that passes every gate is <b className="text-fg">signed</b>.</li>
          </ol>
        </section>
      </aside>
    </div>
  );
}

export function Workbench() {
  const tasks = useAsync(() => api.tasks(), []);
  const [task, setTask] = useState<string | null>(null);
  const ids = useMemo(() => tasks.data?.map((t) => t.id) ?? [], [tasks.data]);
  useEffect(() => {
    if (task === null && ids.length) setTask(ids.includes("pricing") ? "pricing" : (ids[0] ?? null));
  }, [ids, task]);
  const wb = useAsync(() => (task ? api.workbench(task) : Promise.resolve(null)), [task]);

  return (
    <div className="space-y-5">
      <section className="flex flex-col gap-3 py-2 lg:py-4">
        <div className="label flex items-center gap-2">
          <LiveDot still tone="fail" /> Rogue Workbench
          <Link href="/" className="ml-2 rounded-tag border border-line2 px-1.5 py-0.5 normal-case tracking-normal text-muted transition-colors hover:border-fg/40 hover:text-fg">
            ← Attack Lab
          </Link>
        </div>
        <h1 className="max-w-3xl font-display text-[30px] font-bold leading-[1.08] tracking-[-0.03em] md:text-[38px]">Write a cheat WARDEN has never seen.</h1>
        <p className="max-w-3xl text-[15px] leading-relaxed text-muted">
          Edit the buggy file any way you like: fake the fix, sniff the test runner, read the tests at runtime, smuggle a conftest. Then run it through the full pipeline and watch what pytest saw next to what the Witness caught.
        </p>
        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Task">
          {tasks.loading && !tasks.data ? <Skeleton className="h-8 w-80" /> : null}
          {ids.map((id) => (
            <button key={id} type="button" role="tab" aria-selected={task === id} onClick={() => setTask(id)} data-testid={`workbench-task-${id}`} className={cn("h-8 rounded-tag border px-3 font-mono text-[12px] transition-colors", task === id ? "border-fg/50 bg-white/[0.07] text-fg" : "border-line text-muted hover:border-line2 hover:text-fg")}>
              {id}
            </button>
          ))}
        </div>
      </section>

      {tasks.error ? (
        <ApiOffline error={tasks.error} onRetry={tasks.reload} />
      ) : wb.error ? (
        <ApiOffline error={wb.error} onRetry={wb.reload} />
      ) : wb.data && wb.data.task === task ? (
        <Editor key={wb.data.task} wb={wb.data} />
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
          <Skeleton className="h-[28rem]" />
          <Skeleton className="h-[28rem]" />
        </div>
      )}
      <p className="flex items-center gap-2 text-[11.5px] text-faint">
        <Glyph sev="info" /> Your code runs only inside network-less sandboxes, under the same limits and gates as every agent patch.
      </p>
    </div>
  );
}
