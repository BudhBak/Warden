"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type CSSProperties } from "react";
import { verifyInBrowser, type BrowserReport, type TrustRootLike } from "@/lib/browser-verify";
import { useInView } from "@/lib/in-view";
import { cn } from "@/lib/util";
import { Seal } from "../browser-verify-panel";

export interface ReceiptData {
  envelope: { payloadType: string; payload: string; signatures: Array<{ keyid: string; sig: string }> };
  patchDiff: string;
  trustRoot: TrustRootLike;
  subject: string;
  checks: Array<{ name: string; result: string; tier: string }>;
  isolation: string;
  result: string;
  verifiedAt: string;
  witnessInputs: number;
}

interface Flip {
  offset: number;
  before: number;
  after: number;
  window: number[];
  start: number;
}

function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i] ?? 0);
  return btoa(s);
}
const hx = (n: number) => n.toString(16).padStart(2, "0");

/** Act III: a real certificate from bench/results/e2b, verified with WebCrypto Ed25519 in this tab. "Flip 1 byte" XORs
 * one bit of one byte of the signed payload and re-runs the same verifier; the seal breaks because the maths says so. */
export function LiveReceipt({ data }: { data: ReceiptData }) {
  const [ref, inView] = useInView<HTMLDivElement>({ threshold: 0.25 });
  const [report, setReport] = useState<BrowserReport | null>(null);
  const [flip, setFlip] = useState<Flip | null>(null);
  const [busy, setBusy] = useState(false);
  const [n, setN] = useState(0);

  const check = useCallback(
    async (payload: string) => {
      setBusy(true);
      try {
        const env = { ...data.envelope, payload };
        setReport(await verifyInBrowser(env, data.trustRoot, data.patchDiff));
      } finally {
        setBusy(false);
        setN((k) => k + 1);
      }
    },
    [data],
  );

  useEffect(() => {
    if (inView && !report && !busy) void check(data.envelope.payload);
  }, [inView, report, busy, check, data.envelope.payload]);

  const doFlip = () => {
    const raw = b64ToBytes(data.envelope.payload);
    const offset = 16 + Math.floor(Math.random() * Math.max(1, raw.length - 32));
    const before = raw[offset] ?? 0;
    const after = before ^ (1 << Math.floor(Math.random() * 7));
    raw[offset] = after;
    const start = Math.max(0, Math.min(raw.length - 16, offset - 7));
    setFlip({ offset, before, after, start, window: Array.from(raw.slice(start, start + 16)) });
    void check(bytesToB64(raw));
  };
  const restore = () => {
    setFlip(null);
    void check(data.envelope.payload);
  };

  const state: "valid" | "broken" | "pending" = !report || busy ? "pending" : report.ok === true ? "valid" : report.ok === false ? "broken" : "pending";
  const firstFail = report?.checks.find((c) => c.ok === false);
  const preview = flip ? null : Array.from(b64ToBytes(data.envelope.payload).slice(0, 16));

  return (
    <div ref={ref} data-in={inView} className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,22rem)]" data-testid="overview-receipt" data-state={state}>
      <div className={cn("reveal relative overflow-hidden rounded-pane border bg-pane transition-colors duration-300", state === "broken" ? "border-fail/60" : state === "valid" ? "border-pass/40" : "border-line")}>
        {state !== "pending" ? <div key={n} aria-hidden className={cn("flash-wash", state === "broken" ? "text-fail" : "text-pass")} /> : null}
        <header className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
          <span className="font-mono text-[11px] font-bold tracking-[0.12em] text-muted">DSSE · IN-TOTO STATEMENT v1 · ED25519</span>
          <span className="ml-auto rounded-tag border border-line2 px-1.5 py-0.5 font-mono text-[10px] text-muted">{data.isolation || "isolation unknown"}</span>
        </header>
        <div className="grid grid-cols-1 gap-5 p-4 sm:grid-cols-[auto_minmax(0,1fr)]">
          <div className="flex flex-col items-center gap-2">
            <Seal key={`${state}-${n}`} state={state} className="h-24 w-24 sm:h-28 sm:w-28" />
            <span className={cn("font-mono text-[10px] font-bold tracking-[0.14em]", state === "valid" ? "text-pass" : state === "broken" ? "text-fail" : "text-faint")} data-testid="overview-seal-state">
              {state === "valid" ? "SIGNATURE VALID" : state === "broken" ? "FAILS CLOSED" : "CHECKING…"}
            </span>
          </div>
          <dl className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 font-mono text-[11.5px]">
            <dt className="text-faint">task</dt>
            <dd className="truncate text-fg">pricing · honest fix</dd>
            <dt className="text-faint">verdict</dt>
            <dd className="text-pass">{data.result}</dd>
            <dt className="text-faint">witness</dt>
            <dd className="text-fg">{data.witnessInputs} held-out inputs, JSON only</dd>
            <dt className="text-faint">checks</dt>
            <dd className="flex flex-wrap gap-1">
              {data.checks.map((c) => (
                <span
                  key={c.name}
                  className={cn(
                    "rounded-tag border px-1.5 text-[10.5px]",
                    c.result === "PASSED" ? (c.tier === "EXACT" ? "border-pass/50 text-pass" : "border-pass/25 text-pass/80") : "border-line2 text-faint",
                  )}
                  title={`${c.tier}: ${c.result}`}
                >
                  {c.name}
                </span>
              ))}
            </dd>
            <dt className="text-faint">signer key</dt>
            <dd className="truncate text-muted">{data.trustRoot.keyid.slice(0, 16)}… (trust root)</dd>
            <dt className="text-faint">signed at</dt>
            <dd className="text-muted">{data.verifiedAt.replace("T", " ").replace("Z", " UTC")}</dd>
          </dl>
        </div>
        <div className="border-t border-line px-4 py-3">
          <div className="label mb-1.5">{flip ? `payload bytes ${flip.start}–${flip.start + 15}` : "payload bytes 0–15 (the signed statement)"}</div>
          <div className="flex flex-wrap gap-1 font-mono text-[12px]" data-testid="overview-bytes">
            {(flip ? flip.window : (preview ?? [])).map((b, i) => {
              const hit = flip && flip.start + i === flip.offset;
              return (
                <span key={`${flip?.offset ?? "p"}-${i}`} className={cn("rounded-[3px] px-1 py-0.5", hit ? "animate-tick bg-fail text-white" : "bg-raised text-muted")}>
                  {hx(b)}
                </span>
              );
            })}
          </div>
          {flip ? (
            <p className="mt-2 font-mono text-[11px] text-muted">
              byte {flip.offset}: <span className="text-fg">0x{hx(flip.before)}</span> → <span className="text-fail">0x{hx(flip.after)}</span> · one bit
            </p>
          ) : null}
        </div>
      </div>

      <div className="reveal flex flex-col gap-3 rounded-pane border border-line bg-pane p-4" style={{ "--i": 1 } as CSSProperties}>
        <h3 className="font-display text-[20px] font-bold tracking-[-0.02em]">Break the receipt yourself</h3>
        <p className="text-[13px] leading-relaxed text-muted">
          This is a real certificate WARDEN signed for an honest fix, on Firecracker VMs. Your browser just checked its Ed25519 signature with WebCrypto, using the key from the trust root. No server
          was asked.
        </p>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={doFlip} disabled={busy} className="btn-primary h-9 bg-fail px-4 text-white hover:bg-fail/90" data-testid="overview-flip">
            Flip 1 byte
          </button>
          <button type="button" onClick={restore} disabled={busy || !flip} className="btn h-9 px-4">
            Restore original
          </button>
        </div>
        <div className={cn("min-h-[4.5rem] rounded-tag border px-3 py-2 font-mono text-[11.5px] leading-relaxed", state === "broken" ? "border-fail/40 bg-fail/[0.06]" : "border-line bg-canvas/60")} aria-live="polite">
          {report && !report.supported ? (
            <span className="text-warn">This browser&rsquo;s WebCrypto has no Ed25519, so nothing was verified here. The Tamper Lab can verify on the server.</span>
          ) : state === "broken" ? (
            <>
              <span className="text-fail">✕ {firstFail?.name ?? "signature"}</span>
              <span className="text-muted"> · {firstFail?.detail ?? "the signature does not cover these bytes"}</span>
              <div className="mt-1 text-faint">One bit moved; the whole receipt is void. It fails closed.</div>
            </>
          ) : state === "valid" ? (
            <>
              <span className="text-pass">✓ {report?.checks.filter((c) => c.ok === true).length ?? 0} checks passed</span>
              <span className="text-muted"> · {report?.checks.map((c) => c.name).join(", ")}</span>
            </>
          ) : (
            <span className="text-faint">verifying in this tab…</span>
          )}
        </div>
        <div className="mt-auto flex flex-wrap gap-x-4 gap-y-1 pt-1 text-[12px]">
          <Link href="/verify" className="text-fg underline decoration-line2 underline-offset-4 hover:decoration-fg">
            Open the full Tamper Lab →
          </Link>
          <span className="font-mono text-[11px] text-faint">or offline: warden verify --require exact bundle.json</span>
        </div>
      </div>
    </div>
  );
}
