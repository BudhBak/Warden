"use client";

import { useEffect, useState } from "react";
import { API_BASE, api } from "@/lib/api";
import { verifyInBrowser, type BrowserReport } from "@/lib/browser-verify";
import type { TrustRoot } from "@/lib/contract";
import { cn, escapeControl } from "@/lib/util";
import { Digest, Glyph, Skeleton, Tag, type Sev } from "./primitives";

/** The signature seal: intact (verified), shattered (a byte changed), or unknown. */
export function Seal({ state, className }: { state: "valid" | "broken" | "pending"; className?: string }) {
  const stroke = state === "valid" ? "#10B981" : state === "broken" ? "#F43F5E" : "#5B6275";
  return (
    <svg viewBox="0 0 96 96" className={cn("h-16 w-16 shrink-0 sm:h-24 sm:w-24", state === "broken" && "animate-shatter", className)} role="img" aria-label={state === "valid" ? "signature seal intact" : state === "broken" ? "signature seal broken" : "signature not yet checked"}>
      <g fill="none" stroke={stroke} strokeWidth="1.5">
        <rect x="8" y="8" width="80" height="80" rx="2" opacity="0.35" />
        <rect x="16" y="16" width="64" height="64" rx="1" />
        {Array.from({ length: 16 }, (_, i) => {
          const a = (i / 16) * Math.PI * 2;
          return <line key={i} x1={48 + Math.cos(a) * 26} y1={48 + Math.sin(a) * 26} x2={48 + Math.cos(a) * 30} y2={48 + Math.sin(a) * 30} opacity="0.6" />;
        })}
        <circle cx="48" cy="48" r="22" />
      </g>
      <text x="48" y="45" textAnchor="middle" fontFamily="var(--font-mono)" fontSize="8" fontWeight="700" fill={stroke} letterSpacing="1">
        ED25519
      </text>
      <text x="48" y="56" textAnchor="middle" fontFamily="var(--font-mono)" fontSize="7" fill={stroke} opacity="0.8">
        {state === "valid" ? "SEALED" : state === "broken" ? "BROKEN" : "· · ·"}
      </text>
      {state === "broken" ? (
        <g stroke="#F43F5E" strokeWidth="1.6" fill="none" strokeLinecap="square">
          <path d="M48 6 L44 30 L53 40 L46 52 L56 64 L50 90" />
          <path d="M53 40 L72 33 L90 36" />
          <path d="M46 52 L26 58 L8 55" />
          <path d="M56 64 L70 78" />
        </g>
      ) : null}
    </svg>
  );
}

/** "Checked in your browser": WebCrypto Ed25519 + SHA-256, no server involved except fetching the trust root. */
export function BrowserVerifyPanel({
  envelope,
  patchDiff,
  trustRoot,
  testId = "browser-verify",
  onReport,
}: {
  envelope: unknown;
  patchDiff?: string | null;
  /** A trust root the user supplied; when absent, the API's `/api/trust-root` is fetched. */
  trustRoot?: TrustRoot | null;
  testId?: string;
  onReport?: (r: BrowserReport | null) => void;
}) {
  const [fetched, setFetched] = useState<TrustRoot | null>(null);
  const [fetchErr, setFetchErr] = useState<string | null>(null);
  const [report, setReport] = useState<BrowserReport | null>(null);
  const root = trustRoot ?? fetched;

  useEffect(() => {
    if (trustRoot) return;
    let live = true;
    api
      .trustRoot()
      .then((r) => live && setFetched(r))
      .catch((e: unknown) => live && setFetchErr(e instanceof Error ? e.message : String(e)));
    return () => {
      live = false;
    };
  }, [trustRoot]);

  useEffect(() => {
    if (!root || envelope == null) {
      setReport(null);
      onReport?.(null);
      return;
    }
    let live = true;
    void verifyInBrowser(envelope, root, patchDiff).then((r) => {
      if (!live) return;
      setReport(r);
      onReport?.(r);
    });
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [envelope, root, patchDiff]);

  const state: "valid" | "broken" | "pending" = report?.supported && report.ok !== null ? (report.ok ? "valid" : "broken") : "pending";
  return (
    <section className={cn("overflow-hidden rounded-pane border bg-pane", state === "valid" ? "border-pass/40" : state === "broken" ? "border-fail/50" : "border-line")} aria-label="Checked in your browser">
      <div className="flex items-start gap-4 p-4">
        <Seal state={state} key={state} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2" data-testid={report ? testId : undefined} data-result={report ? (!report.supported ? "unsupported" : report.ok ? "pass" : "fail") : undefined}>
            <span className="label">Checked in your browser</span>
            {report?.supported && report.ok !== null ? (
              <Tag tone={report.ok ? "pass" : "fail"} solid>
                {report.ok ? "signature valid" : "rejected"}
              </Tag>
            ) : null}
            {report && !report.supported ? <Tag tone="warn">browser lacks Ed25519</Tag> : null}
          </div>
          <p className={cn("mt-1 font-display text-[17px] font-semibold tracking-[-0.01em]", state === "broken" ? "text-fail" : state === "valid" ? "text-fg" : "text-muted")}>
            {state === "valid" ? "This receipt is byte-for-byte what the trust root signed." : state === "broken" ? "One changed byte breaks the seal." : envelope == null ? "Waiting for a certificate." : "Verifying with WebCrypto…"}
          </p>
          <p className="mt-1 text-ui text-muted">
            Ed25519 over the DSSE PAE bytes, computed here, independent of the server&apos;s verdict.
            {trustRoot ? " Trust root: the one you supplied." : ` Trust root fetched from ${API_BASE}; supply your own to avoid trusting it.`}
          </p>
          {root ? <Digest value={root.keyid} n={16} label="keyid" className="mt-2" /> : null}
        </div>
      </div>
      {fetchErr && !root ? (
        <p role="alert" className="flex items-center gap-2 border-t border-line px-4 py-2 text-ui text-warn">
          <Glyph sev="warn" /> could not fetch the trust root: {escapeControl(fetchErr)}
        </p>
      ) : null}
      {envelope != null && !report && !fetchErr ? (
        <div className="border-t border-line p-4">
          <Skeleton className="h-20" />
        </div>
      ) : report ? (
        <ol className="divide-y divide-line border-t border-line">
          {report.checks.map((c) => {
            const sev: Sev = !report.supported ? "warn" : c.ok === true ? "pass" : c.ok === false ? "fail" : "skip";
            return (
              <li key={c.name} className={cn("grid grid-cols-[1rem_6.5rem_1fr] items-baseline gap-3 px-4 py-1.5 sm:grid-cols-[1rem_8rem_1fr]", c.ok === false && "bg-fail/[0.07]")}>
                <Glyph sev={sev} />
                <code className={cn("font-mono text-code", c.ok === false ? "text-fail" : "text-fg")}>{c.name}</code>
                <span className="min-w-0 break-words text-ui text-muted">{escapeControl(c.detail)}</span>
              </li>
            );
          })}
        </ol>
      ) : null}
      {report?.certificateId ? (
        <div className="border-t border-line px-4 py-2">
          <Digest value={report.certificateId} n={16} label="certificate_id = sha256(PAE)" />
        </div>
      ) : null}
    </section>
  );
}
