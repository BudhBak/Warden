"use client";

import { useEffect, useState } from "react";
import { API_BASE, api } from "@/lib/api";
import { verifyInBrowser, type BrowserReport } from "@/lib/browser-verify";
import type { TrustRoot } from "@/lib/contract";
import { cn, escapeControl } from "@/lib/util";
import { Badge, Digest, Glyph, Panel, Skeleton, type Sev } from "./primitives";

/** "Checked in your browser": WebCrypto Ed25519 + SHA-256, no server involved except fetching the trust root. */
export function BrowserVerifyPanel({
  envelope,
  patchDiff,
  trustRoot,
  testId = "browser-verify",
}: {
  envelope: unknown;
  patchDiff?: string | null;
  /** A trust root the user supplied; when absent, the API's `/api/trust-root` is fetched. */
  trustRoot?: TrustRoot | null;
  testId?: string;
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
      return;
    }
    let live = true;
    void verifyInBrowser(envelope, root, patchDiff).then((r) => live && setReport(r));
    return () => {
      live = false;
    };
  }, [envelope, root, patchDiff]);

  return (
    <Panel className="p-4">
      <div
        className="flex flex-wrap items-center gap-3"
        data-testid={report ? testId : undefined}
        data-result={report ? (!report.supported ? "unsupported" : report.ok ? "pass" : "fail") : undefined}
      >
        <h3 className="text-sm font-semibold">Checked in your browser</h3>
        {report?.supported && report.ok !== null ? (
          <Badge tone={report.ok ? "pass" : "fail"} filled>
            <Glyph sev={report.ok ? "pass" : "fail"} className="text-bg" /> {report.ok ? "SIGNATURE VALID" : "REJECTED"}
          </Badge>
        ) : null}
        {report && !report.supported ? <Badge tone="warn">browser lacks Ed25519</Badge> : null}
      </div>
      <p className="mt-1 text-xs text-muted">
        WebCrypto verifies the Ed25519 signature over the DSSE PAE bytes, so this result does not depend on the server&apos;s verdict.
        {trustRoot ? " Trust root: the one you supplied." : ` Trust root: fetched from ${API_BASE}; supply your own to avoid trusting it.`}
      </p>
      {root ? <div className="mt-2 text-xs"><Digest value={root.keyid} n={16} label="keyid" /></div> : null}
      {fetchErr && !root ? (
        <p role="alert" className="mt-2 flex items-center gap-2 text-sm text-warn">
          <Glyph sev="warn" /> could not fetch the trust root: {escapeControl(fetchErr)}
        </p>
      ) : null}
      {envelope == null ? (
        <p className="mt-3 text-sm text-muted">Waiting for a certificate.</p>
      ) : !report && !fetchErr ? (
        <Skeleton className="mt-3 h-24" />
      ) : report ? (
        <ol className="mt-3 divide-y divide-line rounded border border-line">
          {report.checks.map((c) => {
            const sev: Sev = c.ok === true ? "pass" : c.ok === false ? "fail" : "skip";
            return (
              <li key={c.name} className={cn("flex flex-wrap items-baseline gap-x-3 px-3 py-1.5 text-sm", c.ok === false && "bg-fail/10")}>
                <Glyph sev={!report.supported ? "warn" : sev} />
                <code className={cn("font-mono text-xs", c.ok === false ? "text-fail" : "text-fg")}>{c.name}</code>
                <span className="min-w-0 break-words text-xs text-muted">{escapeControl(c.detail)}</span>
              </li>
            );
          })}
        </ol>
      ) : null}
      {report?.certificateId ? <div className="mt-2 text-xs"><Digest value={report.certificateId} n={16} label="certificate_id = sha256(PAE)" /></div> : null}
    </Panel>
  );
}
