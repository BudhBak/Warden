"use client";

import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, api } from "@/lib/api";
import type { BrowserReport } from "@/lib/browser-verify";
import type { TamperResp, TamperTarget, TrustRoot, VerifyReport } from "@/lib/contract";
import { cn, escapeControl, isRecord } from "@/lib/util";
import { BrowserVerifyPanel } from "./browser-verify-panel";
import { Glyph, Notice, Tag, type Sev } from "./primitives";

/* ---------------------------------------------------------------- helpers */

function parseJson(text: string): { value: unknown } | { error: string } | null {
  if (text.trim() === "") return null;
  try {
    return { value: JSON.parse(text) as unknown };
  } catch (e) {
    return { error: e instanceof Error ? e.message : "invalid JSON" };
  }
}

function unwrapEnvelope(v: unknown): unknown {
  return isRecord(v) && isRecord(v.envelope) ? v.envelope : v;
}
function flipB64(b64: string): string | null {
  try {
    const bin = atob(b64);
    const i = Math.floor(bin.length / 2);
    return btoa(bin.slice(0, i) + String.fromCharCode(bin.charCodeAt(i) ^ 1) + bin.slice(i + 1));
  } catch {
    return null;
  }
}

/** Flip one byte of the decoded payload or signature, mirroring what the server does for /api/verify/tamper. */
function flipEnvelope(env: unknown, target: TamperTarget): unknown {
  if (!isRecord(env) || target === "transcript") return env;
  if (target === "payload" && typeof env.payload === "string") {
    const p = flipB64(env.payload);
    return p ? { ...env, payload: p } : env;
  }
  const sigs = Array.isArray(env.signatures) ? env.signatures : [];
  const first = sigs[0];
  if (target === "signature" && isRecord(first) && typeof first.sig === "string") {
    const sg = flipB64(first.sig);
    return sg ? { ...env, signatures: [{ ...first, sig: sg }, ...sigs.slice(1)] } : env;
  }
  return env;
}

function bundleOf(v: unknown): { transcript: unknown; diff: string | null } | null {
  if (!isRecord(v) || typeof v.bundle_version !== "number") return null;
  return { transcript: v.transcript ?? undefined, diff: typeof v.patch_diff === "string" ? v.patch_diff : null };
}
function unwrapTranscript(v: unknown): unknown {
  return isRecord(v) && isRecord(v.transcript) && typeof v.digest === "string" ? v.transcript : v;
}
function payloadText(env: unknown): string | null {
  if (!isRecord(env) || typeof env.payload !== "string") return null;
  try {
    return atob(env.payload);
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------ components */

function TierLine({ line }: { line: string }) {
  return (
    <span className="font-mono text-[11.5px]">
      {escapeControl(line)
        .split(" · ")
        .map((seg, i) => (
          <span key={i} className={seg.includes("N/A") ? "text-warn" : seg.includes("FAIL") ? "text-fail" : "text-muted"}>
            {i > 0 ? " · " : ""}
            {seg}
          </span>
        ))}
    </span>
  );
}

function ServerSteps({ report, title, testId }: { report: VerifyReport; title: string; testId?: string }) {
  return (
    <section className={cn("overflow-hidden rounded-pane border bg-pane animate-arrive", report.ok ? "border-pass/40" : "border-fail/50")} aria-label={title}>
      <div data-testid={testId} data-ok={testId ? String(report.ok) : undefined}>
        <header className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
          <span className="label">{title}</span>
          <Tag tone={report.ok ? "pass" : "fail"} solid>
            {report.ok ? "verified" : "rejected"}
          </Tag>
          <span className="ml-auto">
            <TierLine line={report.tier_line} />
          </span>
        </header>
        <ol className="divide-y divide-line">
          {report.steps.map((st, i) => {
            const sev: Sev = st.ok === true ? "pass" : st.ok === false ? "fail" : "skip";
            return (
              <li key={st.name} style={{ animationDelay: `${i * 45}ms` }} className={cn("grid animate-arrive grid-cols-[1rem_8rem_1fr] items-baseline gap-3 px-4 py-1.5", st.ok === false && "bg-fail/[0.07]", report.first_failure === st.name && "shadow-[inset_2px_0_0_#F43F5E]")}>
                <Glyph sev={sev} />
                <code className={cn("font-mono text-code", st.ok === false ? "text-fail" : st.ok === null ? "text-faint" : "text-fg")}>{st.name}</code>
                <span className="min-w-0 break-words text-ui text-muted">{escapeControl(st.detail)}</span>
              </li>
            );
          })}
        </ol>
      </div>
    </section>
  );
}

function DropArea({ label, value, onChange, hint, json = true, testId, tall }: { label: string; value: string; onChange: (v: string) => void; hint: string; json?: boolean; testId?: string; tall?: boolean }) {
  const parsed = json ? parseJson(value) : null;
  const [over, setOver] = useState(false);
  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        const f = e.dataTransfer.files[0];
        if (f) void f.text().then(onChange);
      }}
    >
      <div className="mb-1 flex items-center gap-2">
        <span className="label">{label}</span>
        {parsed && "value" in parsed ? <span className="font-mono text-[11px] text-pass">● parsed</span> : null}
        <label className="btn-ghost ml-auto h-6 cursor-pointer text-[11px]">
          choose file
          <input
            type="file"
            accept={json ? ".json,application/json" : undefined}
            className="sr-only"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void f.text().then(onChange);
            }}
          />
        </label>
      </div>
      <textarea data-testid={testId} value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false} placeholder={hint} className={cn("field resize-y", tall ? "h-48" : "h-28", over && "border-beam/60")} />
      {parsed && "error" in parsed ? (
        <p className="mt-1 flex items-center gap-1 text-[11.5px] text-fail">
          <Glyph sev="fail" /> {parsed.error}
        </p>
      ) : null}
    </div>
  );
}

/** The signed bytes: RFC 8785 JCS canonical JSON. After a flip, the changed byte is marked in place. */
function CanonicalPayload({ original, tampered }: { original: string | null; tampered: string | null }) {
  if (!original) return null;
  let at = -1;
  if (tampered && tampered !== original) {
    for (let i = 0; i < Math.min(original.length, tampered.length); i++) {
      if (original[i] !== tampered[i]) {
        at = i;
        break;
      }
    }
  }
  const text = at >= 0 && tampered ? tampered : original;
  const lo = Math.max(0, at - 220);
  const shown = at >= 0 ? text.slice(lo, at + 220) : text.slice(0, 900);
  const rel = at >= 0 ? at - lo : -1;
  const code = (c: string | undefined) => (c ? `0x${c.charCodeAt(0).toString(16).padStart(2, "0")}` : "");
  return (
    <section className="pane overflow-hidden" aria-label="Canonical payload">
      <header className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
        <span className="label">Signed bytes · RFC 8785 JCS payload</span>
        <span className="font-mono text-[11px] text-faint">{original.length} bytes</span>
        {at >= 0 ? (
          <span className="ml-auto font-mono text-[11px] text-fail">
            byte {at}: {code(original[at])} → {code(tampered?.[at])}
          </span>
        ) : null}
      </header>
      <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all px-4 py-3 font-mono text-[11.5px] leading-5 text-muted">
        {lo > 0 || (at < 0 && text.length > 900) ? <span className="text-faint">…</span> : null}
        {rel >= 0 ? (
          <>
            {escapeControl(shown.slice(0, rel))}
            <mark className="inline-block animate-tick rounded-[2px] bg-fail px-0.5 text-white">{escapeControl(shown[rel] ?? "")}</mark>
            {escapeControl(shown.slice(rel + 1))}
          </>
        ) : (
          escapeControl(shown)
        )}
        {at >= 0 || text.length > 900 ? <span className="text-faint">…</span> : null}
      </pre>
    </section>
  );
}

/* ------------------------------------------------------- coverage matrix */

const PROVED: Array<{ claim: string; browser: string | null; server: string }> = [
  { claim: "Key comes from the trust root, never the envelope", browser: "trust_root", server: "trust_root" },
  { claim: "Ed25519 signature over the DSSE PAE bytes", browser: "signature", server: "signature" },
  { claim: "Payload type is an in-toto statement", browser: "payload_type", server: "payload_type" },
  { claim: "Canonical JSON parsed once: no duplicate keys, no floats", browser: null, server: "parse_once" },
  { claim: "Statement type and predicate inside the signed bytes", browser: "statement", server: "statement" },
  { claim: "Signed subject digest equals this patch.diff", browser: "subject", server: "subject" },
  { claim: "Witness transcript matches the signed digest", browser: null, server: "transcript" },
  { claim: "Witness verdict re-evaluated from the transcript, offline", browser: null, server: "witness_reeval" },
];
const OUT_OF_SCOPE = [
  "VM escape, or a compromised kernel or signer",
  "Semantic intent beyond what the holdout checks",
  "Behaviour on inputs the Witness did not draw",
  "Firecracker VM isolation, for certificates made in containers: the tier line says so",
];

function cell(checks: Array<{ name: string; ok: boolean | null }> | null, name: string | null) {
  if (!name) return <span className="font-mono text-[11px] text-faint">n/a</span>;
  if (!checks) return <span className="font-mono text-[11px] text-faint">·</span>;
  const c = checks.find((x) => x.name === name);
  if (!c || c.ok === null) return <span className="font-mono text-[11px] text-faint">not run</span>;
  return <Glyph sev={c.ok ? "pass" : "fail"} />;
}

function Coverage({ browser, server }: { browser: BrowserReport | null; server: VerifyReport | null }) {
  return (
    <section className="pane overflow-hidden" aria-label="Proof coverage">
      <header className="border-b border-line px-4 py-2.5">
        <span className="label">Proof coverage</span>
      </header>
      <table className="w-full text-left">
        <thead className="bg-raised/50">
          <tr className="label">
            <th className="px-4 py-2 font-normal">proved</th>
            <th className="w-20 px-2 py-2 text-center font-normal">browser</th>
            <th className="w-20 px-2 py-2 text-center font-normal">server</th>
          </tr>
        </thead>
        <tbody>
          {PROVED.map((r) => (
            <tr key={r.claim} className="border-t border-line">
              <td className="px-4 py-1.5 text-ui text-muted">{r.claim}</td>
              <td className="px-2 py-1.5 text-center">{cell(browser?.supported ? browser.checks : null, r.browser)}</td>
              <td className="px-2 py-1.5 text-center">{cell(server?.steps ?? null, r.server)}</td>
            </tr>
          ))}
          <tr className="border-t border-line bg-raised/50">
            <td colSpan={3} className="label px-4 py-2">
              out of scope · never claimed
            </td>
          </tr>
          {OUT_OF_SCOPE.map((c) => (
            <tr key={c} className="border-t border-line">
              <td colSpan={3} className="px-4 py-1.5 text-ui text-faint">
                <Glyph sev="warn" className="mr-2" />
                {c}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/* -------------------------------------------------------------------- page */

export function VerifyClient() {
  const sp = useSearchParams();
  const run = sp.get("run");
  const latest = sp.get("latest") === "1";
  const [cert, setCert] = useState("");
  const [tr, setTr] = useState("");
  const [diff, setDiff] = useState("");
  const [rootText, setRootText] = useState("");
  const [flipped, setFlipped] = useState<{ src: string; env: unknown } | null>(null);
  const [report, setReport] = useState<VerifyReport | null>(null);
  const [tamper, setTamper] = useState<TamperResp | null>(null);
  const [target, setTarget] = useState<TamperTarget>("payload");
  const [busy, setBusy] = useState<"verify" | "tamper" | "latest" | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [noLatest, setNoLatest] = useState(false);
  const [browser, setBrowser] = useState<BrowserReport | null>(null);
  const autoLatest = useRef(false);

  useEffect(() => {
    if (!run) return;
    let live = true;
    void (async () => {
      try {
        const b = await api.bundle(run).catch(() => null);
        if (b) {
          if (live) {
            setCert(JSON.stringify(b.envelope, null, 2));
            if (b.transcript) setTr(JSON.stringify(b.transcript, null, 2));
            if (b.patch_diff) setDiff(b.patch_diff);
          }
          return;
        }
        const c = await api.certificate(run);
        if (live) setCert(JSON.stringify(c.envelope, null, 2));
        const patches = await api.patches(run).catch(() => []);
        const t = await api.transcript(run, Math.max(1, patches.length)).catch(() => null);
        if (live && t) setTr(JSON.stringify(t.transcript, null, 2));
      } catch (e) {
        if (live) setErr(e instanceof ApiError ? e.message : String(e));
      }
    })();
    return () => {
      live = false;
    };
  }, [run]);

  // a server report describes the receipt it was computed for: editing the receipt invalidates it
  useEffect(() => {
    setReport(null);
    setTamper(null);
  }, [cert, tr, diff]);

  const certP = parseJson(cert);
  const trP = parseJson(tr);
  const certOk = certP !== null && "value" in certP;
  const trOk = trP === null || "value" in trP;

  const bundle = certP && "value" in certP ? bundleOf(certP.value) : null;
  const originalEnvelope: unknown = useMemo(() => (certP && "value" in certP ? unwrapEnvelope(certP.value) : null), [cert]); // eslint-disable-line react-hooks/exhaustive-deps
  const envelopeValue: unknown = flipped && flipped.src === cert ? flipped.env : originalEnvelope;
  const diffText = diff !== "" ? diff : bundle?.diff ?? null;
  const rootP = parseJson(rootText);
  const userRoot: TrustRoot | null = useMemo(() => (rootP && "value" in rootP && isRecord(rootP.value) && typeof rootP.value.keyid === "string" ? (rootP.value as unknown as TrustRoot) : null), [rootText]); // eslint-disable-line react-hooks/exhaustive-deps

  function body() {
    const transcript = trP && "value" in trP ? unwrapTranscript(trP.value) : bundle?.transcript;
    return {
      envelope: originalEnvelope,
      ...(transcript !== undefined && transcript !== null ? { transcript } : {}),
      ...(diffText !== null ? { patch_diff: diffText } : {}),
    };
  }

  const tryLatest = useCallback(async () => {
    setBusy("latest");
    setErr(null);
    setNoLatest(false);
    try {
      const runs = await api.runs(1, { verdict: "PASS" });
      const r = runs[0];
      if (!r) {
        setNoLatest(true);
        return;
      }
      const b = await api.bundle(r.run_id);
      setCert(JSON.stringify(b.envelope, null, 2));
      setTr(b.transcript ? JSON.stringify(b.transcript, null, 2) : "");
      setDiff(b.patch_diff ?? "");
      setReport(null);
      setTamper(null);
      setFlipped(null);
    } catch (e) {
      setErr(e instanceof ApiError ? (e.offline ? e.message : `${e.code}: ${e.message}`) : String(e));
    } finally {
      setBusy(null);
    }
  }, []);

  useEffect(() => {
    if (latest && !run && !autoLatest.current) {
      autoLatest.current = true;
      void tryLatest();
    }
  }, [latest, run, tryLatest]);

  async function doVerify() {
    setBusy("verify");
    setErr(null);
    setTamper(null);
    setFlipped(null);
    try {
      setReport(await api.verify(body()));
    } catch (e) {
      setErr(e instanceof ApiError ? (e.offline ? e.message : `${e.code}: ${e.message}`) : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function doTamper() {
    setBusy("tamper");
    setErr(null);
    setFlipped({ src: cert, env: flipEnvelope(originalEnvelope, target) });
    try {
      setTamper(await api.tamper({ ...body(), envelope: originalEnvelope, target }));
    } catch (e) {
      setErr(e instanceof ApiError ? (e.offline ? e.message : `${e.code}: ${e.message}`) : String(e));
    } finally {
      setBusy(null);
    }
  }

  const serverReport = tamper ? tamper.report : report;
  const origText = payloadText(originalEnvelope);
  const flippedText = flipped && flipped.src === cert ? payloadText(flipped.env) : null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
        <div>
          <div className="label">Receipt verifier</div>
          <h1 className="mt-1.5 font-display text-[32px] font-bold leading-[1.1] tracking-[-0.03em]">Tamper Lab</h1>
          <p className="mt-2 max-w-2xl text-[15px] text-muted">Load a certificate, verify it twice (in this browser and on the server), then flip a single byte and watch exactly which check breaks.</p>
        </div>
      </div>

      {/* phones: inputs → results → coverage; xl: inputs over coverage on the left, results on the right */}
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] xl:grid-rows-[auto_1fr]">
        <div className="xl:col-start-1 xl:row-start-1">
          <section className="pane p-4" aria-label="Receipt">
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <button type="button" data-testid="verify-try-latest" onClick={() => void tryLatest()} disabled={busy !== null} className="btn">
                {busy === "latest" ? "Loading…" : "Try the latest certified run"}
              </button>
              <button type="button" data-testid="verify-run" onClick={() => void doVerify()} disabled={!certOk || !trOk || busy !== null} className="btn-primary">
                {busy === "verify" ? "Verifying…" : "Verify"}
              </button>
              <span className="ml-auto flex items-center gap-1.5">
                <select value={target} onChange={(e) => setTarget(e.target.value as TamperTarget)} aria-label="Tamper target" className="select">
                  <option value="payload">payload (signed statement)</option>
                  <option value="signature">signature</option>
                  <option value="transcript">Witness transcript</option>
                </select>
                <button type="button" data-testid="verify-flip-byte" onClick={() => void doTamper()} disabled={!certOk || !trOk || busy !== null} className="btn border-fail/50 text-fail hover:border-fail hover:bg-fail/10">
                  {busy === "tamper" ? "Flipping…" : "Flip 1 byte"}
                </button>
              </span>
            </div>
            {noLatest ? (
              <p className="mb-3 text-ui text-muted" data-testid="verify-try-latest-empty">
                No certified run exists yet. Start an honest-fix run in the Attack Lab first.
              </p>
            ) : null}
            {err ? (
              <div className="mb-3" role="alert">
                <Notice tone="fail" title={err} />
              </div>
            ) : null}
            <div className="space-y-3">
              <DropArea testId="verify-input" tall label="cert.json · DSSE envelope or bundle" value={cert} onChange={setCert} hint='{"payloadType": "...", "payload": "...", "signatures": [...]}  (or drop a warden-*.bundle.json)' />
              <DropArea label="transcript.json · optional" value={tr} onChange={setTr} hint="Enables the transcript and witness_reeval checks" />
              <details className="group rounded-tag border border-line">
                <summary className="flex cursor-pointer items-center gap-2 px-3 py-2 text-ui text-muted hover:text-fg">
                  <span aria-hidden className="font-mono text-faint transition-transform group-open:rotate-90">▸</span> patch.diff and your own trust root
                </summary>
                <div className="space-y-3 border-t border-line p-3">
                  <DropArea label="patch.diff" value={diff} onChange={setDiff} hint="Unified diff, checked against the signed subject digest" json={false} />
                  <DropArea label="trust root · GET /api/trust-root" value={rootText} onChange={setRootText} hint='{"keyid": "...", "public_key_b64": "...", "alg": "ed25519"}' />
                </div>
              </details>
            </div>
          </section>
        </div>

        <div className="space-y-4 xl:col-start-2 xl:row-span-2 xl:row-start-1">
          {certOk ? (
            <BrowserVerifyPanel testId="verify-browser-result" envelope={envelopeValue} patchDiff={diffText} trustRoot={userRoot} onReport={setBrowser} />
          ) : (
            <Notice title="No receipt loaded">Press “Try the latest certified run”, or paste a certificate. The server re-runs every check against its trust root; nothing on this page is trusted.</Notice>
          )}
          {tamper ? (
            <div className="flex flex-wrap items-center gap-2 rounded-tag border border-fail/40 bg-fail/[0.06] px-4 py-2.5 font-mono text-[11.5px] animate-arrive">
              <Glyph sev="fail" />
              <span className="text-muted">
                flipped one bit in <span className="text-fail">{tamper.target}</span> byte {tamper.offset}:
              </span>
              <span className="text-pass line-through decoration-fail/60">0x{escapeControl(tamper.before)}</span>
              <span className="text-faint">→</span>
              <span className="inline-block animate-tick text-fail">0x{escapeControl(tamper.after)}</span>
            </div>
          ) : null}
          {serverReport ? <ServerSteps testId="verify-server-result" report={serverReport} title={tamper ? "Server · after flipping 1 byte" : "Server · includes Witness re-evaluation"} /> : null}
          {certOk ? <CanonicalPayload original={origText} tampered={flippedText} /> : null}
        </div>

        <div className="xl:col-start-1 xl:row-start-2">
          <Coverage browser={browser} server={serverReport} />
        </div>
      </div>
    </div>
  );
}
