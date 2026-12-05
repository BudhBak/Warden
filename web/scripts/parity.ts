// Parity harness for tests/test_verify_parity.py: runs lib/browser-verify.ts on the certificates and glob cases the
// Python verifier also judges, and prints the browser's results as JSON.
// Usage: node scripts/parity.ts <cases.json>   cases = {certs: [{envelope, trust_root, patch_diff}], globs: [[pattern, path]]}
import { readFileSync } from "node:fs";
import { scopeMatch, verifyInBrowser } from "../lib/browser-verify.ts";

type Cert = { envelope: unknown; trust_root: { keyid: string; public_key_b64: string; alg: string }; patch_diff: string | null };
const input = JSON.parse(readFileSync(process.argv[2] ?? "", "utf-8")) as { certs: Cert[]; globs: [string, string][] };
const certs = [];
for (const c of input.certs) {
  const r = await verifyInBrowser(c.envelope, c.trust_root, c.patch_diff);
  certs.push({ ok: r.ok, checks: r.checks.map((x) => ({ name: x.name, ok: x.ok, detail: x.detail })) });
}
console.log(JSON.stringify({ certs, globs: input.globs.map(([p, path]) => scopeMatch(path, p)) }));
