"use client";

import { useEffect, useState } from "react";
import { CopyButton, Digest, JsonBlock } from "./primitives";
import { isRecord } from "@/lib/util";

/** RFC 8785 canonical JSON (integers and strings only in WARDEN payloads; JS number printing matches ES6 as JCS requires). */
export function jcs(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  if (isRecord(v)) {
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

async function sha256Hex(s: string): Promise<string | null> {
  try {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
    return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
  } catch {
    return null; // insecure context: no SubtleCrypto
  }
}

/** L4: the exact JSON, its JCS bytes and their sha256. */
export function RawDrawer({ title, value, onClose }: { title: string; value: unknown; onClose: () => void }) {
  const canon = jcs(value);
  const [sha, setSha] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    void sha256Hex(canon).then((h) => live && setSha(h));
    return () => {
      live = false;
    };
  }, [canon]);
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70" onClick={onClose} role="presentation">
      <aside
        role="dialog"
        aria-label={title}
        className="h-full w-full max-w-2xl animate-arrive overflow-y-auto border-l border-line bg-raised p-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-2 border-b border-line pb-3">
          <div className="min-w-0">
            <div className="label">Raw evidence</div>
            <h2 className="mt-1 truncate font-mono text-code text-fg">{title}</h2>
          </div>
          <button type="button" onClick={onClose} className="btn-ghost">
            Close
          </button>
        </div>
        <div className="mt-4 space-y-4">
          <div>
            <div className="label mb-1">JSON payload</div>
            <JsonBlock value={value} className="max-h-[40vh]" />
          </div>
          <div>
            <div className="label mb-1 flex items-center gap-2">
              JCS bytes (RFC 8785) <CopyButton text={canon} />
            </div>
            <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-tag border border-line bg-canvas/60 p-3 font-mono text-code text-muted">{canon}</pre>
          </div>
          <div className="text-ui">
            {sha === undefined ? <span className="text-faint">hashing…</span> : sha ? <Digest value={sha} n={64} label="sha256" /> : <span className="text-faint">sha256 unavailable (needs a secure context)</span>}
          </div>
        </div>
      </aside>
    </div>
  );
}
