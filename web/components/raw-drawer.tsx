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
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60" onClick={onClose} role="presentation">
      <aside
        role="dialog"
        aria-label={title}
        className="h-full w-full max-w-2xl overflow-y-auto border-l border-line bg-panel p-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-2">
          <h2 className="truncate font-mono text-sm">{title}</h2>
          <button type="button" onClick={onClose} className="rounded border border-line px-2 py-0.5 text-sm hover:border-muted">
            Close
          </button>
        </div>
        <div className="mt-4 space-y-4">
          <div>
            <div className="mb-1 text-xs text-muted">JSON payload</div>
            <JsonBlock value={value} className="max-h-[40vh]" />
          </div>
          <div>
            <div className="mb-1 flex items-center gap-2 text-xs text-muted">
              JCS bytes (RFC 8785) <CopyButton text={canon} />
            </div>
            <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-bg p-3 font-mono text-[12px]">{canon}</pre>
          </div>
          <div className="text-sm">
            {sha === undefined ? <span className="text-muted">hashing…</span> : sha ? <Digest value={sha} n={64} label="sha256" /> : <span className="text-muted">sha256 unavailable (needs a secure context)</span>}
          </div>
        </div>
      </aside>
    </div>
  );
}
