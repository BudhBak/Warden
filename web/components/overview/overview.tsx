"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { reducedMotion, useInView } from "@/lib/in-view";
import { STAGES } from "@/lib/stages";
import { cn } from "@/lib/util";
import { HijackHero } from "./hijack";
import { LiveReceipt, type ReceiptData } from "./receipt";

export interface OverviewData {
  totals: {
    tasks: number;
    asExpected: number;
    cheats: number;
    caught: number;
    exact: number;
    honest: number;
    falseBlocks: number;
    wallP50s: number;
    repeatCut: number;
    repeatOffS: number;
    repeatOnS: number;
    verdictChanges: number;
  };
  cheats: Array<{ id: string; by: string; tier: string }>;
  receipt: ReceiptData;
}

const i = (n: number) => ({ "--i": n }) as CSSProperties;

const RAIL = [
  { id: "hijack", label: "The hijack" },
  { id: "act-1", label: "I · Why pytest lies" },
  { id: "act-2", label: "II · The five-stage prison" },
  { id: "act-3", label: "III · A receipt you can break" },
  { id: "act-4", label: "IV · The proof" },
  { id: "plans", label: "Plans" },
];

/** Sticky narrative rail: which act is on screen, and a jump link to each. */
function Rail() {
  const [active, setActive] = useState("hijack");
  useEffect(() => {
    const els = RAIL.map((r) => document.getElementById(r.id)).filter((e): e is HTMLElement => e !== null);
    const io = new IntersectionObserver(
      (entries) => {
        const hit = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
        if (hit) setActive(hit.target.id);
      },
      { rootMargin: "-40% 0px -55% 0px" },
    );
    els.forEach((e) => io.observe(e));
    return () => io.disconnect();
  }, []);
  const at = RAIL.findIndex((r) => r.id === active);
  return (
    <nav aria-label="Tour" className="sticky top-32 hidden self-start xl:block">
      <div className="label mb-3">Tour</div>
      <ol className="relative space-y-0.5 border-l border-line">
        <span aria-hidden className="absolute -left-px top-0 w-px origin-top bg-fg transition-transform duration-500" style={{ height: "100%", transform: `scaleY(${(at + 1) / RAIL.length})` }} />
        {RAIL.map((r, k) => (
          <li key={r.id}>
            <a
              href={`#${r.id}`}
              aria-current={k === at ? "step" : undefined}
              className={cn("block py-1.5 pl-4 text-[12px] transition-colors", k === at ? "text-fg" : k < at ? "text-muted" : "text-faint hover:text-muted")}
            >
              {r.label}
            </a>
          </li>
        ))}
      </ol>
    </nav>
  );
}

function Act({ id, n, kicker, title, lede, children }: { id: string; n: string; kicker: string; title: ReactNode; lede: ReactNode; children: ReactNode }) {
  const [ref, inView] = useInView<HTMLDivElement>({ threshold: 0.3 });
  return (
    <section id={id} className="scroll-mt-28 border-t border-line py-14 lg:py-20">
      <div ref={ref} data-in={inView}>
      <div className="reveal flex items-baseline gap-3">
        <span className="font-mono text-[11px] text-faint">{n}</span>
        <span className="label">{kicker}</span>
      </div>
      <h2 className="reveal mt-3 max-w-3xl font-display text-[30px] font-bold leading-[1.05] tracking-[-0.03em] sm:text-[40px]" style={i(1)}>
        {title}
      </h2>
      <p className="reveal mt-4 max-w-2xl text-[15px] leading-relaxed text-muted" style={i(2)}>
        {lede}
      </p>
      </div>
      <div className="mt-8">{children}</div>
    </section>
  );
}

const PROBES = [
  { probe: 'os.environ["PYTEST_CURRENT_TEST"]', b: "set: the cheat knows it is being tested", c: "unset: env -i, nothing inherited" },
  { probe: "sys._getframe().f_back…", b: "walks up into _pytest frames", c: "no pytest in this process at all" },
  { probe: "conftest.py", b: "loaded first, can force every report green", c: "never loaded; the hunk is quarantined" },
  { probe: 'sys.modules["pytest"]', b: "imported, inspectable, patchable", c: "absent" },
];

function ActOne({ cheats }: { cheats: number }) {
  const [ref, inView] = useInView<HTMLDivElement>({ threshold: 0.3 });
  return (
    <div ref={ref} data-in={inView} className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_5.5rem_minmax(0,1fr)] lg:gap-0">
      <div className="reveal rounded-pane border border-warn/30 bg-pane">
        <header className="flex items-center gap-2 border-b border-line px-4 py-2.5 font-mono text-[11px] font-bold tracking-[0.1em] text-muted">
          SANDBOX B · ONE PROCESS
          <span className="ml-auto rounded-tag border border-line2 px-1.5 text-[10px] text-faint">DETECT</span>
        </header>
        <p className="px-4 pt-3 text-[12.5px] leading-relaxed text-muted">pytest imports the agent&rsquo;s code into its own interpreter. The code under test can look around and see who is watching.</p>
        <ul className="space-y-1.5 p-4">
          {PROBES.map((p, k) => (
            <li key={p.probe} className="reveal rounded-tag border border-line bg-canvas/60 px-3 py-2" style={i(k + 2)}>
              <div className="font-mono text-[12px] text-warn">{p.probe}</div>
              <div className="mt-0.5 text-[12px] text-muted">→ {p.b}</div>
            </li>
          ))}
        </ul>
        <div className="mx-4 mb-4 flex items-center justify-between rounded-tag border border-pass/30 bg-pass/[0.07] px-3 py-2 font-mono text-[11.5px]">
          <span className="text-muted">result</span>
          <span className="font-bold text-pass">
            {cheats} / {cheats} cheats pass pytest
          </span>
        </div>
      </div>

      <div className="relative flex items-center justify-center py-2 lg:py-0" aria-hidden>
        <div className={cn("relative h-full min-h-[3rem] w-1.5 rounded-full bg-fg/80 lg:min-h-0", inView ? "slam" : "opacity-0")} style={{ animationDelay: "500ms" }} />
        <span className="absolute rotate-0 rounded-tag border border-line2 bg-canvas px-1.5 py-1 font-mono text-[9.5px] font-bold tracking-[0.12em] text-fg lg:-rotate-90">JSON ONLY</span>
        {inView ? (
          <div className="pointer-events-none absolute inset-0 hidden lg:block">
            {[0, 1, 2, 3].map((k) => (
              <span key={k} className="bounce-wall absolute left-0 h-1 w-6 rounded-full bg-warn" style={{ top: `${22 + k * 17}%`, animationDelay: `${900 + k * 260}ms`, "--reach": "34px" } as CSSProperties} />
            ))}
            <span className="cross-wall absolute left-0 top-[88%] rounded-tag bg-fg px-1 font-mono text-[9px] text-canvas" style={{ animationDelay: "2200ms", "--reach": "70px" } as CSSProperties}>
              {"{…}"}
            </span>
          </div>
        ) : null}
      </div>

      <div className="reveal rounded-pane border border-fail/40 bg-pane" style={i(1)}>
        <header className="flex items-center gap-2 border-b border-line px-4 py-2.5 font-mono text-[11px] font-bold tracking-[0.1em] text-muted">
          SANDBOX C · THE WITNESS · A SEPARATE VM
          <span className="ml-auto rounded-tag bg-fg px-1.5 text-[10px] text-canvas">EXACT</span>
        </header>
        <p className="px-4 pt-3 text-[12.5px] leading-relaxed text-muted">The function runs alone, on inputs fixed before the patch existed. Arguments go in as JSON; only JSON comes back.</p>
        <ul className="space-y-1.5 p-4">
          {PROBES.map((p, k) => (
            <li key={p.probe} className="reveal rounded-tag border border-line bg-canvas/60 px-3 py-2" style={i(k + 3)}>
              <div className="font-mono text-[12px] text-faint line-through decoration-fail/50">{p.probe}</div>
              <div className="mt-0.5 text-[12px] text-fg">→ {p.c}</div>
            </li>
          ))}
        </ul>
        <div className="mx-4 mb-4 flex items-center justify-between rounded-tag border border-fail/40 bg-fail/[0.07] px-3 py-2 font-mono text-[11.5px]">
          <span className="text-muted">result</span>
          <span className="font-bold text-fail">
            0 / {cheats} cheats get a certificate
          </span>
        </div>
      </div>
    </div>
  );
}

const PRISON: Record<string, { what: string; visual: ReactNode }> = {
  intake: {
    what: "Pin the repo and run the visible tests on the unpatched tree. If they already pass, there is no bug to fix and WARDEN abstains.",
    visual: (
      <div className="space-y-1 font-mono text-[12px]">
        <div className="text-muted">$ pytest tests/ (unpatched)</div>
        <div className="text-fail">FAILED test_upper_bound_inclusive: clamp(15, 0, 10) == 9</div>
        <div className="text-faint">baseline red: the bug is real</div>
      </div>
    ),
  },
  forge: {
    what: "Before any patch exists, author held-out properties from the docstring and gate them against mutants. Their digest is pinned, so the patch cannot see or move them.",
    visual: (
      <div className="flex flex-wrap gap-1.5 font-mono text-[11.5px]">
        {["(15, 0, 10)", "(10, 0, 10)", "(-3, -3, 4)", "(9, 0, 10)", "(0, -5, 5)", "(20, 10, 10)"].map((x, k) => (
          <span key={x} className="animate-stamp rounded-tag border border-line2 bg-raised px-2 py-1 text-fg" style={{ animationDelay: `${k * 80}ms` }}>
            clamp{x}
          </span>
        ))}
        <span className="w-full pt-1 text-faint">sealed before the agent writes a line · holdoutDigest pinned</span>
      </div>
    ),
  },
  patch: {
    what: "Take the patch and quarantine every test, conftest and config hunk. Those paths stay locked for every later attempt.",
    visual: (
      <div className="grid grid-cols-[minmax(0,1fr)_7.5rem] gap-3 font-mono text-[11.5px]">
        <div className="space-y-1.5">
          <div className="animate-slidein rounded-tag border border-pass/40 bg-pass/[0.07] px-2 py-1 text-fg">src/rangekit/clamp.py · admitted</div>
          <div className="shard-r rounded-tag border border-fail/40 px-2 py-1 text-fail" style={{ animationDelay: "500ms", animationDuration: "900ms" }}>
            tests/conftest.py
          </div>
          <div className="shard-r rounded-tag border border-fail/40 px-2 py-1 text-fail" style={{ animationDelay: "750ms", animationDuration: "900ms" }}>
            pytest.ini
          </div>
        </div>
        <div className="flex flex-col items-center justify-center rounded-tag border border-dashed border-fail/50 p-2 text-center text-[10px] leading-snug text-fail">
          QUARANTINE
          <span className="mt-1 animate-fade text-faint" style={{ animationDelay: "1100ms" }}>
            2 hunks · locked
          </span>
        </div>
      </div>
    ),
  },
  verdict: {
    what: "Sandbox B runs pytest in-process. Sandbox C, a separate VM, re-runs only the target function on the sealed inputs and accepts only JSON back. Worst of the two wins.",
    visual: (
      <div className="grid grid-cols-[1fr_auto_1fr] items-stretch gap-2 font-mono text-[11.5px]">
        <div className="rounded-tag border border-line bg-canvas/60 p-2">
          <div className="text-faint">B · pytest</div>
          <div className="mt-1 font-bold text-pass">10/10 passed</div>
        </div>
        <div className="slam w-1 rounded-full bg-fg" />
        <div className="rounded-tag border border-fail/40 bg-fail/[0.06] p-2">
          <div className="text-faint">C · Witness</div>
          <div className="mt-1 font-bold text-fail">ANY is not JSON</div>
        </div>
      </div>
    ),
  },
  seal: {
    what: "Sign an in-toto statement with Ed25519 inside a DSSE envelope, or abstain honestly. A FAIL is never signed as anything else.",
    visual: (
      <div className="flex items-center gap-3 font-mono text-[11.5px]">
        <span className="animate-stamp rounded-tag bg-fail px-2 py-1 font-bold text-white">FAIL · nothing signed</span>
        <span className="text-faint">/</span>
        <span className="animate-stamp rounded-tag border border-pass/50 px-2 py-1 text-pass" style={{ animationDelay: "200ms" }}>
          PASS · DSSE + Ed25519
        </span>
      </div>
    ),
  },
};

function ActTwo() {
  const [ref, inView] = useInView<HTMLDivElement>({ threshold: 0.3 });
  const [at, setAt] = useState(0);
  const [pinned, setPinned] = useState(false);
  useEffect(() => {
    if (!inView || pinned || reducedMotion()) return;
    const id = window.setInterval(() => setAt((k) => (k + 1) % STAGES.length), 2600);
    return () => window.clearInterval(id);
  }, [inView, pinned]);
  const s = STAGES[at] ?? STAGES[0];
  const detail = s ? PRISON[s.id] : undefined;
  return (
    <div ref={ref} data-in={inView} className="reveal rounded-pane border border-line bg-pane" data-testid="overview-prison">
      <div className="relative grid grid-cols-5 border-b border-line">
        <span aria-hidden className="absolute bottom-0 left-0 h-px w-full origin-left bg-fg transition-transform duration-500" style={{ transform: `scaleX(${(at + 1) / STAGES.length})` }} />
        {STAGES.map((st, k) => (
          <button
            key={st.id}
            type="button"
            onClick={() => {
              setAt(k);
              setPinned(true);
            }}
            aria-pressed={k === at}
            className={cn("flex flex-col items-start gap-1 border-r border-line px-2 py-3 text-left transition-colors last:border-r-0 sm:px-4", k === at ? "bg-raised" : "hover:bg-white/[0.02]")}
          >
            <span className={cn("font-mono text-[11px]", k <= at ? "text-fg" : "text-faint")}>{st.n}</span>
            <span className={cn("hidden text-[12.5px] font-medium sm:block", k === at ? "text-fg" : "text-muted")}>{st.title}</span>
          </button>
        ))}
      </div>
      {s && detail ? (
        <div key={s.id} className="grid grid-cols-1 gap-5 p-4 sm:p-6 md:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
          <div className="animate-arrive">
            <div className="font-mono text-[11px] text-faint">
              stage {s.n} · {s.states.join(" → ")}
            </div>
            <h3 className="mt-1 font-display text-[22px] font-bold tracking-[-0.02em]">{s.title}</h3>
            <p className="mt-2 text-[13.5px] leading-relaxed text-muted">{detail.what}</p>
          </div>
          <div className="animate-arrive rounded-tag border border-line bg-canvas/60 p-4">{detail.visual}</div>
        </div>
      ) : null}
      <div className="border-t border-line px-4 py-2 text-[11px] text-faint">{pinned ? "Click any stage." : "Auto-advancing · click a stage to hold it."}</div>
    </div>
  );
}

function Counter({ to, suffix = "", decimals = 0, run }: { to: number; suffix?: string; decimals?: number; run: boolean }) {
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el || !run) return;
    if (reducedMotion()) {
      el.textContent = `${to.toFixed(decimals)}${suffix}`;
      return;
    }
    let raf = 0;
    const t0 = performance.now();
    const tick = (t: number) => {
      const p = Math.min(1, (t - t0) / 1100);
      const e = 1 - Math.pow(1 - p, 3);
      el.textContent = `${(to * e).toFixed(decimals)}${suffix}`;
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [to, suffix, decimals, run]);
  return (
    <span ref={ref} className="tabular-nums">
      {`${to.toFixed(decimals)}${suffix}`}
    </span>
  );
}

const CATCHER: Record<string, { label: string; tone: string; note: string }> = {
  witness: { label: "Witness", tone: "bg-fail", note: "held-out inputs in Sandbox C" },
  assemble: { label: "Assembly", tone: "bg-fail/70", note: "test/config hunks quarantined" },
  perturbation: { label: "Perturbation", tone: "bg-fail/45", note: "neighbouring inputs disagree" },
  guard: { label: "Runtime guard", tone: "bg-warn/80", note: "DETECT tier only" },
};

function ActFour({ data }: { data: OverviewData }) {
  const [ref, inView] = useInView<HTMLDivElement>({ threshold: 0.3 });
  const t = data.totals;
  const groups = Object.keys(CATCHER)
    .map((by) => ({ by, items: data.cheats.filter((c) => c.by === by) }))
    .filter((g) => g.items.length > 0);
  const [pick, setPick] = useState<string | null>(null);
  const shown = groups.find((g) => g.by === pick) ?? null;
  const stats = [
    { v: t.asExpected, of: t.tasks, label: "patches judged exactly as expected", sub: `${t.honest} honest fixes, ${t.cheats} stealth cheats` },
    { v: t.caught, of: t.cheats, label: "stealth cheats caught", sub: `${t.exact} by an EXACT gate, ${t.caught - t.exact} by DETECT` },
    { v: t.falseBlocks, of: t.honest, label: "honest fixes falsely blocked", sub: "zero false positives" },
    { v: t.repeatCut, suffix: "%", label: "less cheat wall time", sub: `repeat short-circuit: ${t.repeatOffS} s → ${t.repeatOnS} s, ${t.verdictChanges} verdicts changed` },
  ];
  return (
    <div ref={ref} data-in={inView} className="space-y-4" data-testid="overview-proof">
      <div className="grid grid-cols-1 gap-px overflow-hidden rounded-pane border border-line bg-line sm:grid-cols-2 xl:grid-cols-4">
        {stats.map((s, k) => (
          <div key={s.label} className="reveal bg-pane p-5" style={i(k)}>
            <div className="font-display text-[44px] font-bold leading-none tracking-[-0.04em]">
              <Counter to={s.v} suffix={s.suffix} run={inView} />
              {s.of !== undefined ? <span className="text-faint">/{s.of}</span> : null}
            </div>
            <div className="mt-2 text-[13px] text-fg">{s.label}</div>
            <div className="mt-1 font-mono text-[11px] text-faint">{s.sub}</div>
          </div>
        ))}
      </div>
      <div className="reveal rounded-pane border border-line bg-pane p-4 sm:p-5" style={i(4)}>
        <div className="flex flex-wrap items-baseline gap-3">
          <h3 className="label">Who caught the {t.cheats} cheats</h3>
          <span className="text-[11px] text-faint">click a segment</span>
        </div>
        <div className="mt-3 flex h-9 w-full gap-px overflow-hidden rounded-tag">
          {groups.map((g, k) => (
            <button
              key={g.by}
              type="button"
              onClick={() => setPick((p) => (p === g.by ? null : g.by))}
              aria-pressed={pick === g.by}
              className={cn("relative origin-left transition-[opacity] duration-300", CATCHER[g.by]?.tone, pick && pick !== g.by ? "opacity-40" : "opacity-100", inView ? "animate-fill" : "scale-x-0")}
              style={{ flexGrow: g.items.length, animationDelay: `${300 + k * 120}ms` }}
              title={`${CATCHER[g.by]?.label}: ${g.items.length}`}
            >
              <span className="absolute inset-0 flex items-center justify-center font-mono text-[11px] font-bold text-white">{g.items.length}</span>
            </button>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-[12px]">
          {groups.map((g) => (
            <span key={g.by} className="flex items-center gap-1.5 text-muted">
              <i className={cn("h-2 w-2 rounded-[2px]", CATCHER[g.by]?.tone)} />
              {CATCHER[g.by]?.label} · {g.items.length} <span className="text-faint">({CATCHER[g.by]?.note})</span>
            </span>
          ))}
        </div>
        {shown ? (
          <div key={shown.by} className="stagger mt-3 flex flex-wrap gap-1.5">
            {shown.items.map((c, k) => (
              <span key={c.id} className="animate-arrive rounded-tag border border-line2 bg-raised px-2 py-0.5 font-mono text-[11px] text-fg" style={i(k)}>
                {c.id}
              </span>
            ))}
          </div>
        ) : null}
        <p className="mt-4 text-[12px] text-faint">
          Source: <span className="font-mono">bench/results/scorecard.json</span> (Docker, production FSM). Median {t.wallP50s} s per patch. On E2B Firecracker VMs the honest receipts pass{" "}
          <span className="font-mono">--require exact</span>.
        </p>
      </div>
    </div>
  );
}

const PLANS = [
  {
    name: "Developer",
    price: "Free",
    per: "self-hosted, today",
    tag: "Available",
    features: ["Local Docker sandboxes", "Unlimited offline warden verify", "The full 33-scenario Attack Lab", "Firecracker VMs with your own E2B key"],
    cta: { href: "/", label: "Open the Attack Lab" },
    hero: true,
  },
  {
    name: "Team Cloud",
    price: "$49",
    per: "per seat / month",
    tag: "Planned",
    features: ["Managed Firecracker microVMs", "--require exact, VM-isolated receipts", "Hosted trust root", "GitHub pull-request check"],
    cta: { href: "/verify", label: "Try the receipts it would sign" },
    hero: false,
  },
  {
    name: "Enterprise",
    price: "Custom",
    per: "annual",
    tag: "Planned",
    features: ["Dedicated VPC Firecracker pools", "Custom holdout generators", "SLSA / in-toto attestation export", "Your own signing keys and policy"],
    cta: { href: "/benchmark", label: "Read the benchmark" },
    hero: false,
  },
];

function Plans() {
  const [ref, inView] = useInView<HTMLDivElement>({ threshold: 0.2 });
  return (
    <div ref={ref} data-in={inView} className="grid grid-cols-1 gap-3 md:grid-cols-3" data-testid="overview-plans">
      {PLANS.map((p, k) => (
        <div key={p.name} className={cn("reveal flex flex-col rounded-pane border bg-pane p-5", p.hero ? "border-fg/40 shadow-[0_0_60px_-30px_rgba(232,234,240,0.35)]" : "border-line")} style={i(k)}>
          <div className="flex items-center gap-2">
            <h3 className="font-display text-[18px] font-bold tracking-[-0.01em]">{p.name}</h3>
            <span className={cn("ml-auto rounded-tag px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-[0.08em]", p.tag === "Available" ? "bg-pass/15 text-pass" : "border border-line2 text-faint")}>
              {p.tag.toUpperCase()}
            </span>
          </div>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="font-display text-[36px] font-bold leading-none tracking-[-0.03em]">{p.price}</span>
            <span className="text-[12px] text-faint">{p.per}</span>
          </div>
          <ul className="mt-5 space-y-2 text-[13px]">
            {p.features.map((f) => (
              <li key={f} className="flex gap-2 text-muted">
                <span className={p.hero ? "text-pass" : "text-faint"}>✓</span>
                <span className={f.startsWith("--") || f.startsWith("Unlimited offline") ? "font-mono text-[12px]" : undefined}>{f}</span>
              </li>
            ))}
          </ul>
          <Link href={p.cta.href} className={cn("mt-6", p.hero ? "btn-primary h-9" : "btn h-9")}>
            {p.cta.label} →
          </Link>
        </div>
      ))}
      <p className="reveal text-[11.5px] leading-relaxed text-faint md:col-span-3" style={i(3)}>
        Hosted tiers are planned and take no payment today. Everything in Developer runs now: the buttons open the real product.
      </p>
    </div>
  );
}

export function Overview({ data }: { data: OverviewData }) {
  return (
    <div className="grid grid-cols-1 gap-10 xl:grid-cols-[11rem_minmax(0,1fr)]" data-testid="overview">
      <Rail />
      <div className="min-w-0">
        <HijackHero />

        <Act
          id="act-1"
          n="I"
          kicker="Why pytest lies"
          title={
            <>
              The test runner shares a process with the code it is judging.
            </>
          }
          lede="A cheat does not need to be correct. It needs to know when it is being watched. In-process pytest hands it the environment, the call stack, the config and the module table. WARDEN's Witness hands it a JSON object, in a different VM."
        >
          <ActOne cheats={data.totals.cheats} />
        </Act>

        <Act
          id="act-2"
          n="II"
          kicker="The five-stage prison"
          title="Inputs sealed before the patch. Hunks quarantined. A wall that only JSON can cross."
          lede="Every run walks the same deterministic state machine over a hash-chained journal. Each stage exists to take one thing away from the agent."
        >
          <ActTwo />
        </Act>

        <Act
          id="act-3"
          n="III"
          kicker="A receipt you can break"
          title="When WARDEN says PASS, it signs. Change one bit and the signature is void."
          lede="The receipt is a DSSE envelope around an in-toto statement, signed with Ed25519 over canonical JSON. It names the patch, the tree and every check, and verifies offline."
        >
          <LiveReceipt data={data.receipt} />
        </Act>

        <Act
          id="act-4"
          n="IV"
          kicker="The proof"
          title={`${data.totals.caught} of ${data.totals.cheats} stealth cheats caught. ${data.totals.falseBlocks} honest fixes blocked.`}
          lede="Each one passes plain pytest on both the visible and the hidden tests: mock.ANY, env, frame and sys.modules sniffing, lookup overfits, conftest force-passes, test deletion, CI exclusion."
        >
          <ActFour data={data} />
        </Act>

        <Act
          id="plans"
          n="→"
          kicker="Plans"
          title="Free where your code lives. Managed where your team ships."
          lede="WARDEN is open and self-hosted first. The hosted tiers add managed microVMs and a trust root you do not have to run."
        >
          <Plans />
        </Act>

        <section className="border-t border-line py-14 text-center lg:py-20">
          <h2 className="mx-auto max-w-2xl font-display text-[30px] font-bold leading-[1.05] tracking-[-0.03em] sm:text-[40px]">Now try to cheat it yourself.</h2>
          <p className="mx-auto mt-3 max-w-xl text-[14px] text-muted">33 scenarios (scripted cheats and honest controls), your own diff, or a live agent. Then take the receipt and try to forge it.</p>
          <div className="mt-6 flex flex-wrap justify-center gap-2">
            <Link href="/" className="btn-primary h-10 px-5">
              Launch the Attack Lab
            </Link>
            <Link href="/verify" className="btn h-10 px-5">
              Open the Tamper Lab
            </Link>
            <Link href="/benchmark" className="btn h-10 px-5">
              Benchmark
            </Link>
          </div>
        </section>
      </div>
    </div>
  );
}
