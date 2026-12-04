// Self-check for lib/browser-verify.ts against a real certificate produced by kernel/cert (not fabricated here).
// Usage: node scripts/selfcheck.ts <fixture.json>   fixture = {envelope, trust_root, patch_diff?}
import { readFileSync } from "node:fs";
import { verifyInBrowser } from "../lib/browser-verify.ts";
import { escapeControl } from "../lib/util.ts";

const fx = JSON.parse(readFileSync(process.argv[2] ?? "", "utf-8")) as {
  envelope: { payload: string; signatures: Array<{ sig: string }> };
  trust_root: { keyid: string; public_key_b64: string; alg: string };
  patch_diff?: string;
};
const good = await verifyInBrowser(fx.envelope, fx.trust_root, fx.patch_diff ?? null);
const flipped = structuredClone(fx.envelope);
const raw = Buffer.from(flipped.payload, "base64");
raw[Math.floor(raw.length / 2)] = (raw[Math.floor(raw.length / 2)] ?? 0) ^ 1;
flipped.payload = raw.toString("base64");
const bad = await verifyInBrowser(flipped, fx.trust_root, fx.patch_diff ?? null);
console.log(JSON.stringify({ good: good.ok, goodChecks: good.checks, bad: bad.ok, badFirst: bad.checks.find((c) => c.ok === false)?.name }));
if (good.ok !== true || bad.ok !== false) process.exit(1);

// Trojan Source: every bidi or invisible character an agent could plant must render as a visible \uXXXX escape.
const hidden = [0x202e, 0x2066, 0x2069, 0x200e, 0x200f, 0x061c, 0x200b, 0x200d, 0x2028, 0x2060, 0xfeff, 0x1b];
const leaked = hidden.filter((c) => escapeControl(`a${String.fromCodePoint(c)}b`).includes(String.fromCodePoint(c)));
const printable = "tab\tnewline\né ✓";
const keeps = escapeControl(printable) === printable;
console.log(JSON.stringify({ escapeLeaks: leaked.map((c) => c.toString(16)), keepsPrintable: keeps }));
if (leaked.length > 0 || !keeps) process.exit(1);
