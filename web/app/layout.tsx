import type { Metadata } from "next";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import Link from "next/link";
import { StatusBar } from "@/components/status-bar";
import { TokenControl } from "@/components/token-control";
import "./globals.css";

export const metadata: Metadata = {
  title: "WARDEN",
  description: "pytest said PASS. WARDEN said FAIL, and proved it.",
};

const NAV = [
  { href: "/", label: "Attack Lab", id: "nav-attack-lab" },
  { href: "/runs", label: "Runs", id: "nav-runs" },
  { href: "/verify", label: "Verify", id: "nav-verify" },
  { href: "/benchmark", label: "Benchmark", id: "nav-benchmark" },
];

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`dark ${GeistSans.variable} ${GeistMono.variable}`}>
      <body className="min-h-screen bg-bg font-sans text-fg antialiased">
        <header className="border-b border-line">
          <nav className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-1 px-4 py-3">
            <Link href="/" className="font-mono text-sm font-bold tracking-widest">
              WARDEN
            </Link>
            {NAV.map((n) => (
              <Link key={n.href} href={n.href} data-testid={n.id} className="text-sm text-muted hover:text-fg">
                {n.label}
              </Link>
            ))}
            <TokenControl />
          </nav>
        </header>
        <StatusBar />
        <main className="mx-auto max-w-6xl px-4 py-6">{children}</main>
      </body>
    </html>
  );
}
