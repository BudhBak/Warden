"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiError, api } from "@/lib/api";
import type { TamperResp, TamperTarget, VerifyReport } from "@/lib/contract";
import { cn, escapeControl, isRecord } from "@/lib/util";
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

function Steps({ report, title }: { report: VerifyReport; title: string }) {
  return (
    <Panel className="p-4">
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

function DropArea({ label, value, onChange, hint }: { label: string; value: string; onChange: (v: string) => void; hint: string }) {
  const parsed = parseJson(value);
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
          <input type="file" accept=".json,application/json" className="sr-only" onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then(onChange); }} />
        </label>
      </div>
      <textarea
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
function unwrapTranscript(v: unknown): unknown {
  return isRecord(v) && isRecord(v.transcript) && typeof v.digest === "string" ? v.transcript : v;
}

export function VerifyClient() {
  const run = useSearchParams().get("run");
  const [cert, setCert] = useState("");
  const [tr, setTr] = useState("");
  const [report, setReport] = useState<VerifyReport | null>(null);
  const [tamper, setTamper] = useState<TamperResp | null>(null);
  const [target, setTarget] = useState<TamperTarget>("payload");
  const [busy, setBusy] = useState<"verify" | "tamper" | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!run) return;
    let live = true;
    void (async () => {
      try {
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

  function body() {
    const envelope = certP && "value" in certP ? unwrapEnvelope(certP.value) : null;
    const transcript = trP && "value" in trP ? unwrapTranscript(trP.value) : undefined;
    return { envelope, ...(transcript !== undefined ? { transcript } : {}) };
  }

  async function doVerify() {
    setBusy("verify");
    setErr(null);
    setTamper(null);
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
    try {
      setTamper(await api.tamper({ ...body(), target }));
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
        <DropArea label="cert.json (DSSE envelope)" value={cert} onChange={setCert} hint='{"payloadType": "...", "payload": "...", "signatures": [...]}' />
        <DropArea label="transcript.json (optional)" value={tr} onChange={setTr} hint="Optional: enables the transcript and witness_reeval steps" />
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => void doVerify()} disabled={!certOk || !trOk || busy !== null} className="rounded border border-fg/40 px-3 py-1.5 text-sm font-medium hover:bg-fg hover:text-bg disabled:opacity-50">
          {busy === "verify" ? "Verifying…" : "Verify"}
        </button>
        <span className="flex items-center gap-1">
          <select value={target} onChange={(e) => setTarget(e.target.value as TamperTarget)} aria-label="Tamper target" className="rounded border border-line bg-bg px-2 py-1.5 text-sm">
            <option value="payload">payload</option>
            <option value="signature">signature</option>
            <option value="transcript">transcript</option>
          </select>
          <button type="button" onClick={() => void doTamper()} disabled={!certOk || !trOk || busy !== null} className="rounded border border-fail px-3 py-1.5 text-sm font-medium text-fail hover:bg-fail/10 disabled:opacity-50">
            {busy === "tamper" ? "Flipping…" : "Flip 1 byte"}
          </button>
        </span>
      </div>
      {err ? (
        <p role="alert" className="flex items-center gap-2 text-sm text-fail">
          <Glyph sev="fail" /> {err}
        </p>
      ) : null}
      {!report && !tamper && !err ? <Empty title="Nothing verified yet">Add a certificate above, then press Verify. Verification is re-run by the API with the trust root, never trusted from the page.</Empty> : null}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {report ? <Steps report={report} title="Original" /> : null}
        {tamper ? (
          <div className="space-y-2">
            <div className="rounded border border-line bg-panel p-3 font-mono text-xs text-muted">
              flipped <span className="text-fail">{tamper.target}</span> byte @ {tamper.offset}: <span className="text-pass">{escapeControl(tamper.before)}</span> → <span className="text-fail">{escapeControl(tamper.after)}</span>
            </div>
            <Steps report={tamper.report} title="After flipping 1 byte" />
          </div>
        ) : null}
      </div>
    </div>
  );
}
