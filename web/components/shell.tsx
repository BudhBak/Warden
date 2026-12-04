"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { cn } from "@/lib/util";
import { PALETTE_EVENT } from "./command-palette";
import { Kbd } from "./primitives";
import { TokenControl } from "./token-control";

const NAV = [
  { href: "/overview", label: "Product Tour", short: "Tour", id: "nav-overview", match: (p: string) => p.startsWith("/overview") },
  { href: "/", label: "Attack Lab", short: "Lab", id: "nav-attack-lab", match: (p: string) => p === "/" },
  { href: "/workbench", label: "Workbench", short: "Rogue", id: "nav-workbench", match: (p: string) => p.startsWith("/workbench") },
  { href: "/runs", label: "Runs", short: "Runs", id: "nav-runs", match: (p: string) => p.startsWith("/runs") },
  { href: "/verify", label: "Verify", short: "Verify", id: "nav-verify", match: (p: string) => p.startsWith("/verify") },
  { href: "/benchmark", label: "Benchmark", short: "Bench", id: "nav-benchmark", match: (p: string) => p.startsWith("/benchmark") },
];

/** The WARDEN mark: a ward (outer bracket) around a seal (inner square), drawn on the 4 px grid. */
export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 20 20" className={cn("h-5 w-5", className)} aria-hidden>
      <path d="M3 6V3h3M14 3h3v3M17 14v3h-3M6 17H3v-3" fill="none" stroke="currentColor" strokeWidth="1.5" />
      <rect x="7" y="7" width="6" height="6" fill="currentColor" />
    </svg>
  );
}

export function Header() {
  const path = usePathname() ?? "/";
  const [mac, setMac] = useState(false);
  useEffect(() => setMac(/Mac|iPhone|iPad/.test(navigator.platform)), []);
  return (
    <div className="mx-auto flex h-12 w-full max-w-shell items-center gap-1 px-4 md:gap-3 md:px-6">
      <Link href="/" className="mr-1 flex shrink-0 items-center gap-2 text-fg md:mr-3" aria-label="WARDEN home">
        <Mark />
        <span className="hidden font-display text-[15px] font-bold tracking-[0.18em] sm:inline">WARDEN</span>
      </Link>
      <nav className="flex min-w-0 items-center overflow-x-auto" aria-label="Main">
        {NAV.map((n) => {
          const active = n.match(path);
          return (
            <Link
              key={n.href}
              href={n.href}
              data-testid={n.id}
              aria-current={active ? "page" : undefined}
              className={cn(
                "relative flex h-12 shrink-0 items-center px-2 text-ui sm:px-2.5 transition-colors md:px-3",
                active ? "text-fg after:absolute after:inset-x-2 after:bottom-0 sm:after:inset-x-2.5 after:h-px after:bg-fg md:after:inset-x-3" : "text-muted hover:text-fg",
              )}
            >
              <span className="sm:hidden">{n.short}</span>
              <span className="hidden sm:inline">{n.label}</span>
            </Link>
          );
        })}
      </nav>
      <div className="ml-auto flex shrink-0 items-center gap-2">
        <button
          type="button"
          onClick={() => window.dispatchEvent(new Event(PALETTE_EVENT))}
          className="hidden h-8 items-center gap-2 rounded-tag border border-line bg-raised/60 pl-2.5 pr-1.5 text-ui text-faint transition-colors hover:border-line2 hover:text-muted md:inline-flex"
          aria-label="Open command palette"
        >
          Launch or jump to…
          <span className="flex gap-0.5">
            <Kbd>{mac ? "⌘" : "Ctrl"}</Kbd>
            <Kbd>K</Kbd>
          </span>
        </button>
        <TokenControl />
      </div>
    </div>
  );
}
