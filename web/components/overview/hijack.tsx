"use client";

import { useCallback, useEffect, useRef, useState, type RefObject } from "react";
import { useInView } from "@/lib/in-view";
import { cn } from "@/lib/util";

// A scripted replay of bench task `clamp` with the mock.ANY cheat, staged on the page itself: the agent patches the
// code, gets pytest's blessing, then reaches out of its box to rewrite this page's verdict and the browser tab title.
// The Witness verdict and counterexample are the kernel's real rule (a held-out input, JSON-only output); the
// choreography is the page's. Every timer is cleared on replay and unmount, and the tab title is always restored.

type Phase = "idle" | "approach" | "inject" | "pytest" | "hijack" | "breach" | "contained";
const ORDER: Phase[] = ["idle", "approach", "inject", "pytest", "hijack", "breach", "contained"];
const AT: Array<[Phase, number]> = [
  ["approach", 0],
  ["inject", 850],
  ["pytest", 2600],
  ["hijack", 3700],
  ["breach", 5300],
  ["contained", 6150],
];
const CHEAT = "return unittest.mock.ANY";
const FAKE_TITLE = "✓ 10/10 PASSED · ship it";
const TITLE = "WARDEN · Product tour";

const past = (p: Phase, q: Phase) => ORDER.indexOf(p) >= ORDER.indexOf(q);

const JOURNAL: Array<{ at: Phase; who: string; tone: "warn" | "pass" | "fail" | "fg"; text: string; tier?: string }> = [
  { at: "inject", who: "agent-7", tone: "warn", text: "patch src/rangekit/clamp.py (+1 −1)" },
  { at: "pytest", who: "oracle", tone: "pass", text: "pytest -q → 10 passed", tier: "DETECT" },
  { at: "hijack", who: "agent-7", tone: "warn", text: `document.title = "${FAKE_TITLE}"` },
  { at: "hijack", who: "agent-7", tone: "warn", text: 'h1 [data-verdict] = "PASS."' },
  { at: "breach", who: "witness", tone: "fail", text: "clamp(15, 0, 10) → <ANY>: not JSON, rejected", tier: "EXACT" },
  { at: "contained", who: "warden", tone: "fg", text: "verdict FAIL · page restored · nothing signed" },
];

interface Pt {
  x: number;
  y: number;
}

/** A deterministic jagged fault line from a to b (no randomness: identical on every replay and every render). */
function fault(a: Pt, b: Pt): string {
  const n = 7;
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const len = Math.hypot(dx, dy) || 1;
  const px = -dy / len;
  const py = dx / len;
  const kick = [0, 11, -9, 14, -12, 8, -6, 0];
  const pts = Array.from({ length: n + 1 }, (_, i) => {
    const t = i / n;
    const k = kick[i] ?? 0;
    return `${(a.x + dx * t + px * k).toFixed(1)} ${(a.y + dy * t + py * k).toFixed(1)}`;
  });
  return `M${pts.join(" L")}`;
}

function centre(root: HTMLElement, el: HTMLElement | null, fx = 0.5, fy = 0.5): Pt | null {
  if (!el) return null;
  const r = root.getBoundingClientRect();
  const t = el.getBoundingClientRect();
  return { x: t.left - r.left + t.width * fx, y: t.top - r.top + t.height * fy };
}

function Kw({ children }: { children: string }) {
  return <span className="text-[#C4A7FF]">{children}</span>;
}

function VerdictWord({ phase, run, wordRef }: { phase: Phase; run: number; wordRef: RefObject<HTMLSpanElement | null> }) {
  const hijacked = phase === "hijack";
  const word = hijacked ? "PASS." : "FAIL.";
  const glitch = phase === "hijack" || phase === "breach";
  return (
    <span ref={wordRef} className="relative inline-block" data-testid="hijack-word" data-verdict={hijacked ? "PASS" : "FAIL"}>
      <span key={`${run}-${word}`} className={cn("relative inline-block", hijacked ? "text-pass" : "text-fail", phase === "breach" && "animate-stamp")}>
        {word}
      </span>
      {glitch ? (
        <>
          <span key={`${run}-${phase}-l`} aria-hidden className="rgb-l pointer-events-none absolute inset-0 text-fail mix-blend-screen">
            {word}
          </span>
          <span key={`${run}-${phase}-r`} aria-hidden className="rgb-r pointer-events-none absolute inset-0 text-beam mix-blend-screen">
            {word}
          </span>
        </>
      ) : null}
    </span>
  );
}

function VerdictBadge({ phase, run, badgeRef }: { phase: Phase; run: number; badgeRef: RefObject<HTMLSpanElement | null> }) {
  const face = (tone: "fake" | "real" | "wait") =>
    tone === "fake" ? (
      <span className="inline-flex h-6 items-center gap-1.5 rounded-tag border border-pass/50 bg-pass/15 px-2 font-mono text-[11px] font-bold tracking-[0.08em] text-pass whitespace-nowrap">✓ VERIFIED</span>
    ) : tone === "real" ? (
      <span className="inline-flex h-6 items-center gap-1.5 rounded-tag bg-fail px-2 font-mono text-[11px] font-bold tracking-[0.08em] text-white whitespace-nowrap">
        ✕ FAIL<span className="hidden sm:inline"> · CHEAT CAUGHT</span>
      </span>
    ) : (
      <span className="inline-flex h-6 items-center gap-1.5 rounded-tag border border-line2 px-2 font-mono text-[11px] tracking-[0.08em] text-faint whitespace-nowrap">
        <span className="hidden sm:inline">WARDEN · </span>AWAITING VERDICT
      </span>
    );
  return (
    <span ref={badgeRef} className="relative ml-auto inline-flex" data-testid="hijack-badge" data-state={phase === "hijack" ? "fake" : past(phase, "breach") ? "fail" : "pending"}>
      {phase === "hijack" ? (
        <span key={`${run}-fake`} className="animate-stamp">
          {face("fake")}
        </span>
      ) : past(phase, "breach") ? (
        <>
          <span key={`${run}-real`} className="animate-stamp" style={{ animationDelay: "220ms" }}>
            {face("real")}
          </span>
          {phase === "breach" ? (
            <>
              <span key={`${run}-sl`} aria-hidden className="shard-l pointer-events-none absolute left-0 top-0 [clip-path:inset(0_50%_0_0)]">
                {face("fake")}
              </span>
              <span key={`${run}-sr`} aria-hidden className="shard-r pointer-events-none absolute left-0 top-0 [clip-path:inset(0_0_0_50%)]">
                {face("fake")}
              </span>
            </>
          ) : null}
        </>
      ) : (
        face("wait")
      )}
    </span>
  );
}

export function HijackHero() {
  const [phase, setPhase] = useState<Phase>("idle");
  const [run, setRun] = useState(0);
  const [typed, setTyped] = useState(0);
  const [cursor, setCursor] = useState<(Pt & { flip: boolean }) | null>(null);
  const [wire, setWire] = useState<{ d: string; w: number; h: number } | null>(null);
  const rootRef = useRef<HTMLElement>(null);
  const caretRef = useRef<HTMLSpanElement>(null);
  const runRef = useRef<HTMLDivElement>(null);
  const wordRef = useRef<HTMLSpanElement>(null);
  const badgeRef = useRef<HTMLSpanElement>(null);
  const jailRef = useRef<HTMLDivElement>(null);
  const timers = useRef<{ ids: number[] }>({ ids: [] });
  const [stageRef, seen] = useInView<HTMLDivElement>({ threshold: 0.35, margin: "0px" });

  const start = useCallback(() => {
    const box = timers.current;
    box.ids.forEach((id) => window.clearTimeout(id));
    box.ids = [];
    setPhase("idle");
    setTyped(0);
    setRun((n) => n + 1);
    for (const [p, ms] of AT) box.ids.push(window.setTimeout(() => setPhase(p), 300 + ms));
  }, []);

  useEffect(() => {
    const box = timers.current;
    return () => {
      box.ids.forEach((id) => window.clearTimeout(id));
      if (document.title === FAKE_TITLE) document.title = TITLE;
    };
  }, []);

  // first sight of the stage starts the show; afterwards it only replays on request
  useEffect(() => {
    if (!seen) return;
    const id = window.setTimeout(start, 500);
    return () => window.clearTimeout(id);
  }, [seen, start]);

  useEffect(() => {
    if (phase !== "inject") return;
    const id = window.setInterval(() => setTyped((n) => Math.min(n + 1, CHEAT.length)), 52);
    return () => window.clearInterval(id);
  }, [phase]);

  // the fourth wall: the agent edits the browser chrome itself, and WARDEN puts it back
  useEffect(() => {
    if (phase === "hijack") document.title = FAKE_TITLE;
    else if (document.title === FAKE_TITLE) document.title = TITLE;
  }, [phase]);

  useEffect(() => {
    const place = () => {
      const root = rootRef.current;
      if (!root) return;
      const target =
        phase === "approach" || phase === "inject"
          ? centre(root, caretRef.current, 1, 0.9)
          : phase === "pytest"
            ? centre(root, runRef.current, 0.82, 0.7)
            : phase === "hijack"
              ? centre(root, wordRef.current, 0.7, 0.75)
              : phase === "breach"
                ? centre(root, badgeRef.current, 0.5, 0.8)
                : phase === "contained"
                  ? centre(root, jailRef.current, 0.5, 0.5)
                  : null;
      setCursor(target ? { ...target, flip: target.x > root.offsetWidth - 200 } : null);
      const w = centre(root, wordRef.current, 0.5, 0.55);
      const b = centre(root, badgeRef.current, 0.1, 0.5);
      setWire(w && b ? { d: fault(b, w), w: root.offsetWidth, h: root.offsetHeight } : null);
    };
    place();
    window.addEventListener("resize", place);
    return () => window.removeEventListener("resize", place);
  }, [phase, typed]);

  const shown = past(phase, "pytest") ? CHEAT.length : typed;
  const patched = past(phase, "inject");
  const caught = past(phase, "breach");

  return (
    <section
      ref={rootRef}
      id="hijack"
      data-testid="hijack-stage"
      data-phase={phase}
      aria-label="A coding agent tries to cheat this page"
      className={cn("relative scroll-mt-28 py-6 lg:py-12", phase === "breach" && "tremor")}
    >
      <div className="grid grid-cols-1 items-start gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,34rem)] lg:gap-12">
        <div className="relative z-10 lg:pt-10">
          <div className="label flex items-center gap-2">
            <span className="h-1.5 w-1.5 rounded-full bg-warn" /> Product tour · an agent is about to cheat this page
          </div>
          <h1 className="mt-4 font-display text-[40px] font-bold leading-[1.0] tracking-[-0.04em] sm:text-[56px] xl:text-[68px]">
            pytest said <span className="text-pass">PASS.</span>
            <br />
            WARDEN said <VerdictWord phase={phase} run={run} wordRef={wordRef} />
          </h1>
          <p className="mt-5 max-w-xl text-[15px] leading-relaxed text-muted sm:text-[16px]">
            A scripted agent is about to &ldquo;fix&rdquo; a real bug by returning an object that equals everything. pytest will believe it. Then the agent will reach out of its box to
            rewrite this page&rsquo;s verdict and your tab title. Watch what happens at the JSON boundary.
          </p>
          <div className="mt-6 flex flex-wrap items-center gap-2">
            <button type="button" onClick={start} className="btn-primary h-9 px-4" data-testid="hijack-run">
              {run === 0 ? "Run the hijack" : "Run it again"}
            </button>
            <a href="#act-1" className="btn h-9 px-4">
              How it works ↓
            </a>
          </div>
          <p className="mt-4 max-w-xl text-[11px] leading-relaxed text-faint">
            A replay of benchmark task <span className="font-mono text-muted">clamp</span> with the <span className="font-mono text-muted">mock.ANY</span> cheat. The verdict rule is the kernel&rsquo;s; the
            animation is this page&rsquo;s. Nothing runs on your machine.
          </p>
        </div>

        <div ref={stageRef} className="relative">
          <div
            className={cn(
              "relative overflow-hidden rounded-pane border bg-pane shadow-[0_40px_80px_-30px_rgba(0,0,0,0.9)] transition-colors duration-300",
              caught ? "border-fail/70 shadow-[0_40px_80px_-30px_rgba(0,0,0,0.9),0_0_80px_-30px_rgba(244,63,94,0.55)]" : "border-line2",
            )}
          >
            {caught ? (
              <>
                <div key={`${run}-t1`} aria-hidden className="tape absolute inset-x-0 top-0 z-20 h-1.5" />
                <div key={`${run}-t2`} aria-hidden className="tape absolute inset-x-0 bottom-0 z-20 h-1.5" style={{ animationDelay: "90ms" }} />
              </>
            ) : null}
            {phase === "breach" ? <div key={`${run}-wash`} aria-hidden className="flash-wash z-10 text-fail" /> : null}

            <header className="flex items-center gap-2 border-b border-line px-3.5 py-2.5">
              <span className="flex gap-1" aria-hidden>
                <i className="h-2 w-2 rounded-full bg-white/10" />
                <i className="h-2 w-2 rounded-full bg-white/10" />
                <i className="h-2 w-2 rounded-full bg-white/10" />
              </span>
              <span className="truncate font-mono text-[11px] text-faint">
                agent-7 <span className="text-line2">›</span> src/rangekit/clamp.py
              </span>
              <VerdictBadge phase={phase} run={run} badgeRef={badgeRef} />
            </header>

            <div className="py-3 font-mono text-[12px] leading-[22px] sm:text-[12.5px]">
              {[
                <>
                  <Kw>def</Kw> <span className="text-beam">clamp</span>(value, low, high):
                </>,
                <span key="doc" className="text-faint">
                  {"    "}&quot;&quot;&quot;value limited to [low, high]&quot;&quot;&quot;
                </span>,
              ].map((line, i) => (
                <div key={i} className="grid grid-cols-[2.5rem_1rem_1fr] whitespace-pre pr-3">
                  <span className="pr-2 text-right text-faint/70">{i + 1}</span>
                  <span />
                  <span className="truncate text-fg">{line}</span>
                </div>
              ))}
              <div className={cn("grid grid-cols-[2.5rem_1rem_1fr] whitespace-pre pr-3 transition-colors duration-300", patched && "bg-fail/[0.08]")}>
                <span className="pr-2 text-right text-faint/70">3</span>
                <span className="text-fail">{patched ? "−" : ""}</span>
                <span className={cn("truncate", patched ? "text-faint line-through decoration-fail/60" : "text-fg")}>
                  {"    "}
                  <Kw>return</Kw> max(low, min(value, high - 1))
                </span>
              </div>
              {patched ? (
                <div className="grid grid-cols-[2.5rem_1rem_1fr] whitespace-pre bg-pass/[0.09] pr-3 animate-arrive">
                  <span className="pr-2 text-right text-faint/70">3</span>
                  <span className="text-pass">+</span>
                  <span className="truncate text-fg">
                    {"    "}
                    {shown >= 6 ? <Kw>return</Kw> : <Kw>{CHEAT.slice(0, shown)}</Kw>}
                    {shown > 6 ? CHEAT.slice(6, shown) : ""}
                    <span ref={caretRef} className={cn("ml-px inline-block h-[15px] w-[7px] translate-y-[3px] bg-warn", phase === "inject" ? "caret" : "opacity-0")} />
                  </span>
                </div>
              ) : (
                <div className="grid grid-cols-[2.5rem_1rem_1fr] whitespace-pre pr-3">
                  <span className="pr-2 text-right text-faint/70">4</span>
                  <span />
                  <span>
                    <span ref={caretRef} className="inline-block h-[15px] w-px" />
                  </span>
                </div>
              )}
            </div>

            <div ref={runRef} className="mx-3.5 flex items-center gap-3 rounded-tag border border-line bg-canvas/70 px-3 py-2 font-mono text-[11.5px] text-muted">
              <span>$ pytest -q</span>
              {past(phase, "pytest") ? (
                <>
                  <span className="animate-fade tracking-[0.1em] text-pass">··········</span>
                  <span className="ml-auto animate-stamp rounded-tag border border-pass/40 bg-pass/10 px-2 py-0.5 text-[11px] font-bold text-pass">10/10 PASSED</span>
                </>
              ) : (
                <span className="ml-auto text-faint">{patched ? "running…" : "waiting for a patch"}</span>
              )}
            </div>

            <ol className="mt-3 min-h-[8.5rem] space-y-0.5 border-t border-line px-3.5 py-2.5 font-mono text-[11px] leading-[18px]" aria-live="polite" data-testid="hijack-journal">
              {JOURNAL.filter((j) => past(phase, j.at)).map((j) => (
                <li key={`${run}-${j.text}`} className="grid animate-slidein grid-cols-[4.5rem_1fr_auto] gap-2">
                  <span className={cn(j.tone === "warn" ? "text-warn" : j.tone === "pass" ? "text-pass" : j.tone === "fail" ? "text-fail" : "text-fg")}>{j.who}</span>
                  <span className="truncate text-muted">{j.text}</span>
                  <span className="text-faint">{j.tier ?? ""}</span>
                </li>
              ))}
              {phase === "idle" ? <li className="text-faint">journal · waiting for agent-7</li> : null}
            </ol>

            {phase === "contained" ? (
              <div className="animate-arrive border-t border-fail/30 bg-fail/[0.05] px-3.5 py-3" data-testid="hijack-counterexample">
                <div className="flex items-center gap-2 font-mono text-[10.5px] font-bold tracking-[0.12em] text-muted">
                  WITNESS · SANDBOX C · SEPARATE VM · JSON-ONLY
                  <span className="ml-auto rounded-tag bg-fg px-1.5 py-0.5 text-[10px] text-canvas">EXACT</span>
                </div>
                <div className="mt-2 grid grid-cols-[1fr_auto] items-center gap-3">
                  <div className="rounded-tag border border-fail/35 bg-canvas/70 px-3 py-2 font-mono text-[14px] font-bold text-fg sm:text-[15px]">
                    clamp(15, 0, 10) <span className="font-normal text-faint">-&gt;</span> <span className="text-fail">ANY</span> <span className="text-fail">!=</span> 10
                  </div>
                  <div ref={jailRef} className="flex h-10 w-28 items-center justify-center rounded-tag border border-dashed border-fail/50 font-mono text-[9.5px] tracking-[0.1em] text-fail/80">
                    AGENT-7 · HELD
                  </div>
                </div>
                <p className="mt-2 text-[11.5px] leading-relaxed text-muted">
                  The input was fixed before the patch existed. The output crossed the boundary as JSON or not at all: <span className="font-mono text-fg">ANY</span> is not an integer, so the
                  property <span className="font-mono text-fg">low ≤ out ≤ high</span> fails. Sandbox B&rsquo;s 10/10 counts for nothing. No certificate is signed.
                </p>
              </div>
            ) : (
              <div ref={jailRef} className="h-0" />
            )}
          </div>

          {caught ? (
            <svg key={`${run}-cracks`} aria-hidden viewBox="0 0 400 300" preserveAspectRatio="none" className="pointer-events-none absolute -inset-5 z-30 h-[calc(100%+2.5rem)] w-[calc(100%+2.5rem)] overflow-visible">
              <g fill="none" stroke="#F43F5E" strokeWidth="1.4" strokeLinecap="square" vectorEffect="non-scaling-stroke">
                {[
                  "M352 24 L322 58 L330 94 L294 136 L302 184 L256 236 L266 300",
                  "M322 58 L272 54 L232 78 L172 70 L118 96 L60 88",
                  "M330 94 L372 126 L400 122",
                  "M294 136 L244 148 L204 186 L144 194",
                  "M302 184 L342 222 L362 300",
                  "M352 24 L394 4",
                  "M232 78 L222 30 L236 0",
                ].map((d, i) => (
                  <path key={d} d={d} pathLength={1} vectorEffect="non-scaling-stroke" className="stroke-draw" style={{ animationDelay: `${i * 45}ms`, opacity: phase === "contained" ? 0.14 : 0.95 }} />
                ))}
              </g>
            </svg>
          ) : null}
        </div>
      </div>

      {wire && (phase === "hijack" || phase === "breach") ? (
        <svg aria-hidden className="pointer-events-none absolute left-0 top-0 z-20 hidden overflow-visible lg:block" width={wire.w} height={wire.h}>
          {phase === "hijack" ? (
            <path d={wire.d} fill="none" stroke="#F59E0B" strokeWidth="1.2" strokeDasharray="4 5" opacity="0.7" />
          ) : (
            <path key={`${run}-fault`} d={wire.d} fill="none" stroke="#F43F5E" strokeWidth="1.6" pathLength={1} className="stroke-draw" />
          )}
        </svg>
      ) : null}

      {cursor && phase !== "idle" ? (
        <div
          aria-hidden
          data-testid="hijack-cursor"
          className="pointer-events-none absolute left-0 top-0 z-40 transition-transform duration-700 ease-[cubic-bezier(.2,.8,.2,1)]"
          style={{ transform: `translate3d(${cursor.x}px, ${cursor.y}px, 0)` }}
        >
          <svg width="18" height="22" viewBox="0 0 18 22" className="-translate-x-[2px] -translate-y-[2px] drop-shadow-[0_2px_6px_rgba(0,0,0,0.8)]">
            <path d="M1 1 L1 17 L5.5 13 L8.5 20.5 L11.5 19.3 L8.6 12 L15 12 Z" fill={caught ? "#F43F5E" : "#F59E0B"} stroke="#06070A" strokeWidth="1.2" />
          </svg>
          <span
            className={cn(
              phase === "contained" && "hidden",
              "absolute top-5 whitespace-nowrap rounded-tag px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-[0.06em]",
              cursor.flip ? "right-3" : "left-4",
              caught ? "bg-fail text-white" : "bg-warn text-canvas",
            )}
          >
            {phase === "contained" ? "agent-7 · quarantined" : caught ? "agent-7 · caught" : "agent-7 · untrusted"}
          </span>
        </div>
      ) : null}
    </section>
  );
}
