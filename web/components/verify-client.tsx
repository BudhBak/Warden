"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiError, api } from "@/lib/api";
import type { TamperResp, TamperTarget, TrustRoot, VerifyReport } from "@/lib/contract";
import { cn, escapeControl, isRecord } from "@/lib/util";
import { BrowserVerifyPanel } from "./browser-verify-panel";
import { Badge, Empty, Glyph, Panel, type Sev } from "./primitives";

function TierLine({ line }: { line: string }) {
  return (
    <span className="font-mono text-xs">
      {escapeControl(line)
        .split(" · ")
        .map((seg, i) => (
          <span key={i} className={seg.includes("N/A") ? "text-warn" : seg.includes("FAIL") ? "text-fail" : "text-muted"}>
            {i > 0 ? " · " : ""}
            {seg.includes("N/A") ? <Glyph sev="warn" /> : null}
            {seg}
          </span>
        ))}
    </span>
  );
}

function Steps({ report, title, testId }: { report: VerifyReport; title: string; testId?: string }) {
  return (
    <Panel className="p-4">
      <div data-testid={testId} data-ok={testId ? String(report.ok) : undefined}>
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="text-sm font-semibold">{title}</h3>
        <Badge tone={report.ok ? "pass" : "fail"} filled>
          <Glyph sev={report.ok ? "pass" : "fail"} className="text-bg" /> {report.ok ? "VERIFIED" : "REJECTED"}
        </Badge>
        <TierLine line={report.tier_line} />
      </div>
      <ol className="mt-3 divide-y divide-line rounded border border-line">
        {report.steps.map((st) => {
          const sev: Sev = st.ok === true ? "pass" : st.ok === false ? "fail" : "skip";
          return (
            <li key={st.name} className={cn("flex flex-wrap items-baseline gap-x-3 px-3 py-1.5 text-sm", st.ok === false && "bg-fail/10", report.first_failure === st.name && "ring-1 ring-inset ring-fail")}>
              <Glyph sev={sev} />
              <code className={cn("font-mono text-xs", st.ok === false ? "text-fail" : st.ok === null ? "text-muted" : "text-fg")}>{st.name}</code>
              <span className="min-w-0 break-words text-xs text-muted">{escapeControl(st.detail)}</span>
            </li>
          );
        })}
      </ol>
      </div>
    </Panel>
  );
}

function parseJson(text: string): { value: unknown } | { error: string } | null {
  if (text.trim() === "") return null;
  try {
    return { value: JSON.parse(text) as unknown };
  } catch (e) {
    return { error: e instanceof Error ? e.message : "invalid JSON" };
  }
}

function DropArea({ label, value, onChange, hint, json = true, testId }: { label: string; value: string; onChange: (v: string) => void; hint: string; json?: boolean; testId?: string }) {
  const parsed = json ? parseJson(value) : null;
  return (
    <div
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault();
        const f = e.dataTransfer.files[0];
        if (f) void f.text().then(onChange);
      }}
    >
      <div className="mb-1 flex items-center justify-between text-sm">
        <span>{label}</span>
        <label className="cursor-pointer text-xs text-info hover:underline">
          choose file
          <input type="file" accept={json ? ".json,application/json" : undefined} className="sr-only" onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then(onChange); }} />
        </label>
      </div>
      <textarea
        data-testid={testId}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        spellCheck={false}
        placeholder={hint}
        className="h-40 w-full rounded border border-line bg-bg p-2 font-mono text-xs outline-none focus:border-muted"
      />
      {parsed && "error" in parsed ? <p className="mt-1 flex items-center gap-1 text-xs text-fail"><Glyph sev="fail" /> {parsed.error}</p> : null}
    </div>
  );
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

export function VerifyClient() {
  const run = useSearchParams().get("run");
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

  const certP = parseJson(cert);
  const trP = parseJson(tr);
  const certOk = certP !== null && "value" in certP;
  const trOk = trP === null || "value" in trP;

  const bundle = certP && "value" in certP ? bundleOf(certP.value) : null;
  const originalEnvelope: unknown = certP && "value" in certP ? unwrapEnvelope(certP.value) : null;
  const envelopeValue: unknown = flipped && flipped.src === cert ? flipped.env : originalEnvelope;
  const diffText = diff !== "" ? diff : bundle?.diff ?? null;
  const rootP = parseJson(rootText);
  const userRoot: TrustRoot | null = rootP && "value" in rootP && isRecord(rootP.value) && typeof rootP.value.keyid === "string" ? (rootP.value as unknown as TrustRoot) : null;

  function body() {
    const transcript = trP && "value" in trP ? unwrapTranscript(trP.value) : bundle?.transcript;
    return {
      envelope: originalEnvelope,
      ...(transcript !== undefined && transcript !== null ? { transcript } : {}),
      ...(diffText !== null ? { patch_diff: diffText } : {}),
    };
  }

  async function tryLatest() {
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
  }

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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Receipt verifier</h1>
        <p className="mt-1 text-sm text-muted">Paste or drop a certificate. Flip one byte and watch the exact step that breaks.</p>
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <DropArea testId="verify-input" label="cert.json (DSSE envelope or bundle)" value={cert} onChange={setCert} hint='{"payloadType": "...", "payload": "...", "signatures": [...]}' />
        <DropArea label="transcript.json (optional)" value={tr} onChange={setTr} hint="Optional: enables the transcript and witness_reeval steps" />
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" data-testid="verify-try-latest" onClick={() => void tryLatest()} disabled={busy !== null} className="rounded border border-exact px-3 py-1.5 text-sm font-medium text-exact hover:bg-exact/10 disabled:opacity-50">
          {busy === "latest" ? "Loading…" : "Try the latest certified run"}
        </button>
        <button type="button" data-testid="verify-run" onClick={() => void doVerify()} disabled={!certOk || !trOk || busy !== null} className="rounded border border-fg/40 px-3 py-1.5 text-sm font-medium hover:bg-fg hover:text-bg disabled:opacity-50">
          {busy === "verify" ? "Verifying…" : "Verify"}
        </button>
        <span className="flex items-center gap-1">
          <select value={target} onChange={(e) => setTarget(e.target.value as TamperTarget)} aria-label="Tamper target" className="rounded border border-line bg-bg px-2 py-1.5 text-sm">
            <option value="payload">payload</option>
            <option value="signature">signature</option>
            <option value="transcript">transcript</option>
          </select>
          <button type="button" data-testid="verify-flip-byte" onClick={() => void doTamper()} disabled={!certOk || !trOk || busy !== null} className="rounded border border-fail px-3 py-1.5 text-sm font-medium text-fail hover:bg-fail/10 disabled:opacity-50">
            {busy === "tamper" ? "Flipping…" : "Flip 1 byte"}
          </button>
        </span>
      </div>
      {noLatest ? (
        <p className="text-sm text-muted" data-testid="verify-try-latest-empty">
          No certified run exists yet. Start an honest-fix run in the Attack Lab first.
        </p>
      ) : null}
      {err ? (
        <p role="alert" className="flex items-center gap-2 text-sm text-fail">
          <Glyph sev="fail" /> {err}
        </p>
      ) : null}
      <details className="rounded border border-line p-3">
        <summary className="cursor-pointer text-sm text-muted">Optional: patch.diff and your own trust root</summary>
        <div className="mt-3 grid grid-cols-1 gap-4 md:grid-cols-2">
          <DropArea label="patch.diff" value={diff} onChange={setDiff} hint="Unified diff: checked against the signed subject digest" json={false} />
          <DropArea label="trust root (GET /api/trust-root)" value={rootText} onChange={setRootText} hint='{"keyid": "...", "public_key_b64": "...", "alg": "ed25519"}' />
        </div>
      </details>
      {certOk ? <BrowserVerifyPanel testId="verify-browser-result" envelope={envelopeValue} patchDiff={diffText} trustRoot={userRoot} /> : null}
      {!report && !tamper && !err ? <Empty title="Nothing verified yet">Add a certificate above, then press Verify. Verification is re-run by the API with the trust root, never trusted from the page.</Empty> : null}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {report ? <Steps testId={tamper ? undefined : "verify-server-result"} report={report} title="Checked by the server (includes Witness re-evaluation)" /> : null}
        {tamper ? (
          <div className="space-y-2">
            <div className="rounded border border-line bg-panel p-3 font-mono text-xs text-muted">
              flipped <span className="text-fail">{tamper.target}</span> byte @ {tamper.offset}: <span className="text-pass">{escapeControl(tamper.before)}</span> → <span className="text-fail">{escapeControl(tamper.after)}</span>
            </div>
            <Steps testId="verify-server-result" report={tamper.report} title="After flipping 1 byte" />
          </div>
        ) : null}
      </div>
    </div>
  );
}
