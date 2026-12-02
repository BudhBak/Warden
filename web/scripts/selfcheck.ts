// Self-check for lib/browser-verify.ts against a real certificate produced by kernel/cert (not fabricated here).
// Usage: node scripts/selfcheck.ts <fixture.json>   fixture = {envelope, trust_root, patch_diff?}
import { readFileSync } from "node:fs";
import { verifyInBrowser } from "../lib/browser-verify.ts";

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
