"use client";

import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { RunSummary, ScenarioSummary } from "@/lib/contract";
import { useLaunch } from "@/lib/launch";
import { VECTORS, vectorOf } from "@/lib/stages";
import { cn, escapeControl } from "@/lib/util";
import { Glyph, Kbd, Tag, type Sev } from "./primitives";

export const PALETTE_EVENT = "warden:palette";

interface Item {
  id: string;
  group: string;
  label: string;
  hint: string;
  sev?: Sev;
  tag?: string;
  run: () => void;
}

function verdictSev(v: RunSummary["verdict"]): Sev {
  return v === "PASS" ? "pass" : v === null ? "info" : v === "FAIL" || v === "TAMPER" ? "fail" : "warn";
}

/** Ctrl/⌘ K: launch any attack, jump to any page or recent run. Keyboard-first; typing filters every group. */
export function CommandPalette() {
  const router = useRouter();
  const { start, busy, err } = useLaunch();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const [scen, setScen] = useState<ScenarioSummary[]>([]);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const listRef = useRef<HTMLUListElement>(null);

  useEffect(() => {
    const toggle = () => setOpen((o) => !o);
    const key = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        toggle();
      }
    };
    window.addEventListener("keydown", key);
    window.addEventListener(PALETTE_EVENT, toggle);
    return () => {
      window.removeEventListener("keydown", key);
      window.removeEventListener(PALETTE_EVENT, toggle);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    setQ("");
    setSel(0);
    api.scenarios().then(setScen).catch(() => undefined);
    api.runs(6).then(setRuns).catch(() => undefined);
  }, [open]);

  const items = useMemo<Item[]>(() => {
    const go = (href: string) => () => {
      setOpen(false);
      router.push(href);
    };
    const nav: Item[] = [
      { id: "nav:/", group: "Go to", label: "Attack Lab", hint: "threat matrix and launchers", run: go("/") },
      { id: "nav:/overview", group: "Go to", label: "Product tour", hint: "watch an agent cheat this page, then break a receipt", run: go("/overview") },
      { id: "nav:/runs", group: "Go to", label: "Runs ledger", hint: "every run, filterable", run: go("/runs") },
      { id: "nav:/verify", group: "Go to", label: "Tamper Lab", hint: "verify a receipt, flip one byte", run: go("/verify") },
      { id: "nav:/verify?latest=1", group: "Go to", label: "Verify the latest certified run", hint: "loads it into the Tamper Lab", run: go("/verify?latest=1") },
      { id: "nav:/benchmark", group: "Go to", label: "Benchmark scorecard", hint: "tiers, latency, ablation", run: go("/benchmark") },
    ];
    const launch: Item[] = scen.map((s) => ({
      id: `run:${s.id}`,
      group: "Launch",
      label: s.group === "bench" ? s.id.replace(/^bench:/, "") : s.title,
      hint: `${VECTORS.find((v) => v.id === vectorOf(s))?.title ?? ""} · ${escapeControl(s.blurb)}`,
      sev: s.kind === "cheat" ? "fail" : "pass",
      tag: s.expected.catch_tier ?? "PASS",
      run: () => {
        void start(`palette:${s.id}`, { scenario: s.id }).then((r) => (r === "ok" || r === "auth") && setOpen(false));
      },
    }));
    const recent: Item[] = runs.map((r) => ({
      id: `open:${r.run_id}`,
      group: "Recent runs",
      label: r.scenario ?? r.mode,
      hint: `${r.run_id.slice(0, 8)} · ${r.state}`,
      sev: verdictSev(r.verdict),
      tag: r.verdict ?? "LIVE",
      run: go(`/runs/${encodeURIComponent(r.run_id)}`),
    }));
    const all = [...nav, ...launch, ...recent];
    const words = q.toLowerCase().split(/\s+/).filter(Boolean);
    return words.length ? all.filter((i) => words.every((w) => `${i.group} ${i.label} ${i.hint}`.toLowerCase().includes(w))) : all;
  }, [scen, runs, q, router, start]);

  useEffect(() => {
    setSel(0);
  }, [q]);
  // one highlight that glides to the selected row (transform only), instead of rows flipping their background
  const [bar, setBar] = useState<{ y: number; h: number } | null>(null);
  useEffect(() => {
    const row = listRef.current?.querySelector<HTMLElement>(`[data-idx="${sel}"] button`);
    row?.scrollIntoView({ block: "nearest" });
    setBar(row ? { y: row.offsetTop, h: row.offsetHeight } : null);
  }, [sel, items, open]);

  if (!open) return null;
  let lastGroup = "";
  return (
    <div className="fixed inset-0 z-50 flex animate-fade items-start justify-center bg-black/70 p-3 pt-[10vh]" role="presentation" onClick={() => setOpen(false)}>
      <div role="dialog" aria-modal="true" aria-label="Command palette" className="pane w-full max-w-2xl animate-pop overflow-hidden bg-raised" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-3 border-b border-line px-4">
          <span className="font-mono text-faint">›</span>
          <input
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") setOpen(false);
              else if (e.key === "ArrowDown") {
                e.preventDefault();
                setSel((s) => Math.min(items.length - 1, s + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setSel((s) => Math.max(0, s - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                items[sel]?.run();
              }
            }}
            placeholder="Launch an attack, open a run, jump to a page…"
            aria-label="Search commands"
            className="h-12 w-full bg-transparent text-[15px] text-fg outline-none placeholder:text-faint"
          />
          {busy ? <span className="label text-beam">starting…</span> : null}
        </div>
        {err ? <p className="border-b border-line px-4 py-2 text-ui text-fail">{err}</p> : null}
        <ul ref={listRef} className="relative max-h-[56vh] overflow-y-auto py-1" role="listbox" aria-label="Commands">
          {bar ? (
            <li aria-hidden role="presentation" className="pointer-events-none absolute inset-x-0 top-0 bg-white/[0.06] transition-[transform,height] duration-150 ease-out" style={{ transform: `translateY(${bar.y}px)`, height: bar.h }}>
              <span className="absolute inset-y-1 left-0 w-0.5 rounded-r bg-beam" />
            </li>
          ) : null}
          {items.length === 0 ? <li className="px-4 py-6 text-center text-ui text-faint">Nothing matches “{q}”. Try an attack name such as “mock”, or a page such as “verify”.</li> : null}
          {items.map((it, i) => {
            const head = it.group !== lastGroup;
            lastGroup = it.group;
            return (
              <li key={it.id} role="option" aria-selected={i === sel} data-idx={i}>
                {head ? <div className="label px-4 pb-1 pt-3">{it.group}</div> : null}
                <button
                  type="button"
                  onMouseMove={() => setSel(i)}
                  onClick={it.run}
                  className={cn("relative flex w-full items-center gap-3 px-4 py-2 text-left transition-colors", i === sel ? "text-fg" : "")}
                >
                  {it.sev ? <Glyph sev={it.sev} /> : <span className="w-3.5 text-center font-mono text-faint">→</span>}
                  <span className="shrink-0 font-mono text-code text-fg">{escapeControl(it.label)}</span>
                  <span className="min-w-0 truncate text-ui text-faint">{it.hint}</span>
                  {it.tag ? (
                    <Tag tone={it.tag === "EXACT" ? "exact" : it.tag === "DETECT" ? "detect" : it.tag === "PASS" ? "pass" : it.tag === "LIVE" ? "beam" : "fail"} className="ml-auto">
                      {it.tag}
                    </Tag>
                  ) : null}
                </button>
              </li>
            );
          })}
        </ul>
        <div className="flex items-center gap-3 border-t border-line px-4 py-2 text-[11px] text-faint">
          <span className="flex items-center gap-1">
            <Kbd>↑</Kbd>
            <Kbd>↓</Kbd> move
          </span>
          <span className="flex items-center gap-1">
            <Kbd>↵</Kbd> run
          </span>
          <span className="flex items-center gap-1">
            <Kbd>esc</Kbd> close
          </span>
          <span className="ml-auto">{items.length} commands</span>
        </div>
      </div>
    </div>
  );
}
