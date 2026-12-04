import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Preview } from "./contract";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function isPreview(v: unknown): v is Preview {
  return isRecord(v) && typeof v.sha256 === "string" && typeof v.len === "number" && typeof v.preview === "string";
}

export function short(hex: string, n = 8): string {
  return hex.length > n ? hex.slice(0, n) : hex;
}

/** Escape control, bidi and invisible characters so nothing agent-supplied can reshape or hide text on the page
 * (Trojan Source: bidi embeddings/overrides/isolates, LRM/RLM/ALM marks, zero-width and line/paragraph separators). */
export function escapeControl(s: string): string {
  let out = "";
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    const bad =
      (c < 0x20 && c !== 0x09 && c !== 0x0a) ||
      (c >= 0x7f && c <= 0x9f) ||
      c === 0x061c ||
      (c >= 0x200b && c <= 0x200f) ||
      (c >= 0x2028 && c <= 0x202e) ||
      (c >= 0x2060 && c <= 0x2069) ||
      c === 0xfeff;
    out += bad ? String.fromCharCode(92) + "u" + c.toString(16).padStart(4, "0") : ch;
  }
  return out;
}

export function fmtMs(ms: number | undefined | null): string {
  if (ms == null) return "-";
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${Math.round(ms)}ms`;
}

export function fmtElapsed(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  return s >= 60 ? `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s` : `${s}s`;
}

export function pretty(v: unknown): string {
  return JSON.stringify(v, null, 2) ?? "null";
}

export function num(v: unknown, d = 0): number {
  return typeof v === "number" && Number.isFinite(v) ? v : d;
}
export function str(v: unknown, d = ""): string {
  return typeof v === "string" ? v : d;
}

/** "1 patch attempt", "3 patch attempts". */
export function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}
