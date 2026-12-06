"use client";

import { useEffect, useState } from "react";
import { WAKE_EVENT, api, type WakeState } from "@/lib/api";

/** Explains a cold start instead of showing a frozen page. On a free-tier host the API sleeps when idle; this pings
 * /api/health as soon as any page loads (which starts the wake-up), then reports progress until the kernel's sandbox
 * templates resolve. Invisible when the backend is already warm. */
export function WakeBanner() {
  const [state, setState] = useState<"checking" | WakeState | "warming">("checking");
  const [since, setSince] = useState<number>(() => Date.now());
  const [now, setNow] = useState<number>(() => Date.now());

  useEffect(() => {
    let alive = true;
    const t0 = Date.now();
    // show the banner only if the first answer takes longer than a warm backend would
    const slow = setTimeout(() => alive && setState((s) => (s === "checking" ? "waking" : s)), 2500);
    const poll = async () => {
      while (alive) {
        try {
          const h = await api.health();
          if (!alive) return;
          if (h.sandboxes_ready) {
            setState("awake");
            return;
          }
          setState("warming");
        } catch {
          if (alive) setState("waking");
        }
        await new Promise((r) => setTimeout(r, 3000));
      }
    };
    void poll();
    setSince(t0);
    const on = (e: Event) => {
      const s = (e as CustomEvent<{ state: WakeState }>).detail?.state;
      if (s === "waking") {
        setState("waking");
        void poll();
      }
    };
    window.addEventListener(WAKE_EVENT, on);
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      alive = false;
      clearTimeout(slow);
      clearInterval(tick);
      window.removeEventListener(WAKE_EVENT, on);
    };
  }, []);

  if (state === "checking" || state === "awake") return null;
  const secs = Math.max(0, Math.round((now - since) / 1000));
  const pct = Math.min(95, Math.round((secs / 60) * 100));
  return (
    <div role="status" data-testid="wake-banner" className="border-t border-line bg-raised/70">
      <div className="mx-auto flex w-full max-w-shell items-center gap-3 px-4 py-2 text-[12px] md:px-6">
        <span aria-hidden className="h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-warn" />
        {state === "waking" ? (
          <span className="min-w-0 text-muted">
            <b className="text-fg">Waking the backend · {secs}s.</b> This demo runs on a free server that sleeps after 15 idle minutes; the first
            request takes about a minute. Every run after that executes live in fresh Firecracker microVMs.
          </span>
        ) : (
          <span className="min-w-0 text-muted">
            <b className="text-fg">Backend awake · resolving the E2B sandbox templates.</b> Runs can start in a few seconds.
          </span>
        )}
        <span aria-hidden className="ml-auto hidden h-1 w-28 shrink-0 overflow-hidden rounded-full bg-line sm:block">
          <span className="block h-full bg-warn transition-[width] duration-1000" style={{ width: `${state === "warming" ? 97 : pct}%` }} />
        </span>
      </div>
    </div>
  );
}
