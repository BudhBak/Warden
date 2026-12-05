// In-browser certificate verification (WebCrypto). Mirrors kernel/cert/{dsse,verify}.py:
// PAE = "DSSEv1" SP len(type) SP type SP len(body) SP body, ASCII decimal byte lengths; standard padded base64;
// exactly one Ed25519 signature; the key comes from the trust root, never from the envelope.
// Pure module (no React, no relative runtime imports) so it can be self-checked under plain Node.

export const PAYLOAD_TYPE = "application/vnd.in-toto+json";
export const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const PREDICATE_TYPE = "https://warden.dev/verdict/v1";

export interface BrowserCheck {
  name: string;
  ok: boolean | null;
  detail: string;
}
export interface BrowserReport {
  /** false when WebCrypto lacks Ed25519: nothing was verified and nothing is claimed. */
  supported: boolean;
  ok: boolean | null;
  checks: BrowserCheck[];
  certificateId: string | null;
}
export interface TrustRootLike {
  keyid: string;
  public_key_b64: string;
  alg: string;
}

const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function b64std(text: unknown): Uint8Array<ArrayBuffer> | null {
  if (typeof text !== "string" || !B64.test(text)) return null;
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function pae(payloadType: string, body: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const enc = new TextEncoder();
  const t = enc.encode(payloadType);
  const head = enc.encode(`DSSEv1 ${t.length} `);
  const mid = enc.encode(` ${body.length} `);
  const out = new Uint8Array(head.length + t.length + mid.length + body.length);
  out.set(head, 0);
  out.set(t, head.length);
  out.set(mid, head.length + t.length);
  out.set(body, head.length + t.length + mid.length);
  return out;
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export async function verifyInBrowser(
  envelope: unknown,
  trustRoot: TrustRootLike,
  patchDiff: string | null | undefined,
  subtle: SubtleCrypto | undefined = globalThis.crypto?.subtle,
): Promise<BrowserReport> {
  const checks: BrowserCheck[] = [];
  const rep = (supported: boolean, certificateId: string | null = null): BrowserReport => ({
    supported,
    certificateId,
    checks,
    ok: !supported ? null : checks.every((c) => c.ok !== false) && checks.some((c) => c.name === "signature" && c.ok === true),
  });
  const add = (name: string, ok: boolean | null, detail: string) => {
    checks.push({ name, ok, detail });
    return ok === true;
  };

  if (!subtle) {
    add("webcrypto", null, "WebCrypto is unavailable (needs a secure context such as https or localhost)");
    return rep(false);
  }

  // trust root: 32 raw bytes whose sha256 is the keyid
  const pub = trustRoot.alg === "ed25519" ? b64std(trustRoot.public_key_b64) : null;
  if (!pub || pub.length !== 32) {
    add("trust_root", false, "trust root is not a 32-byte Ed25519 key in standard base64");
    return rep(true);
  }
  const kid = hex(await subtle.digest("SHA-256", pub));
  if (kid !== trustRoot.keyid) {
    add("trust_root", false, "trust root keyid does not equal sha256(public key)");
    return rep(true);
  }
  add("trust_root", true, `keyid ${kid.slice(0, 16)}… (key from the trust root, not the envelope)`);

  let key: CryptoKey;
  try {
    key = await subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    checks.length = 0;
    add("webcrypto", null, "browser lacks Ed25519");
    return rep(false);
  }

  if (!isObj(envelope)) {
    add("signature", false, "envelope is not a JSON object");
    return rep(true);
  }
  const sigs = envelope.signatures;
  if (!Array.isArray(sigs) || sigs.length !== 1 || !isObj(sigs[0])) {
    add("signature", false, `exactly 1 signature required, got ${Array.isArray(sigs) ? sigs.length : 0}`);
    return rep(true);
  }
  const body = b64std(envelope.payload);
  const sig = b64std(sigs[0].sig);
  const ptype = envelope.payloadType;
  if (!body || !sig || typeof ptype !== "string") {
    add("signature", false, "payload or signature is not standard padded base64, or payloadType is not a string");
    return rep(true);
  }
  const msg = pae(ptype, body);
  const certificateId = hex(await subtle.digest("SHA-256", msg));
  const good = await subtle.verify({ name: "Ed25519" }, key, sig, msg);
  if (!add("signature", good, good ? "1 Ed25519 signature over PAE" : "Ed25519 signature does not verify over the PAE bytes")) {
    return rep(true, certificateId);
  }

  if (!add("payload_type", ptype === PAYLOAD_TYPE, ptype === PAYLOAD_TYPE ? PAYLOAD_TYPE : `unexpected payloadType ${ptype.slice(0, 60)}`)) {
    return rep(true, certificateId);
  }

  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    add("statement", false, "signed bytes are not UTF-8 JSON");
    return rep(true, certificateId);
  }
  if (!isObj(doc) || doc._type !== STATEMENT_TYPE || doc.predicateType !== PREDICATE_TYPE || !isObj(doc.predicate)) {
    add("statement", false, "_type or predicateType inside the signed bytes is wrong");
    return rep(true, certificateId);
  }
  add("statement", true, "_type + predicateType inside signed bytes");

  await blastRadius(doc, subtle, add);

  if (patchDiff == null) {
    add("subject", null, "skipped: no patch.diff available");
  } else {
    const subjects = Array.isArray(doc.subject) ? doc.subject : [];
    const s = subjects.find((x) => isObj(x) && x.name === "patch.diff");
    const want = isObj(s) && isObj(s.digest) ? s.digest.sha256 : undefined;
    const got = hex(await subtle.digest("SHA-256", new TextEncoder().encode(patchDiff)));
    add("subject", got === want, got === want ? "patch.diff sha256 matches" : `patch.diff sha256 mismatch: ${got.slice(0, 16)}… vs signed ${String(want).slice(0, 16)}…`);
  }
  return rep(true, certificateId);
}

const TREE_TAG = new TextEncoder().encode("warden-tree-v1\n");

function hexBytes(h: string): Uint8Array | null {
  if (!/^[0-9a-f]{64}$/.test(h)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function utf8Compare(a: string, b: string): number {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return (x[i] ?? 0) - (y[i] ?? 0);
  return x.length - y.length;
}

/** kernel.assemble.policy.tree_digest_from_hashes: sha256(tag || for path in utf-8 order: sha256(path) || file hash). */
async function treeDigest(hashes: Record<string, string>, subtle: SubtleCrypto): Promise<string | null> {
  const parts: Uint8Array[] = [TREE_TAG];
  for (const path of Object.keys(hashes).sort(utf8Compare)) {
    const fh = hexBytes(hashes[path] ?? "");
    if (!fh) return null;
    parts.push(new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(path))), fh);
  }
  const all = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of parts) {
    all.set(x, o);
    o += x.length;
  }
  return hex(await subtle.digest("SHA-256", all));
}

function scopeMatch(path: string, pattern: string): boolean {
  let re = "";
  for (let i = 0; i < pattern.length; ) {
    if (pattern.startsWith("**/", i)) {
      re += "(?:[^/]+/)*";
      i += 3;
    } else if (pattern.startsWith("**", i)) {
      re += ".*";
      i += 2;
    } else if (pattern[i] === "*") {
      re += "[^/]*";
      i += 1;
    } else if (pattern[i] === "?") {
      re += "[^/]";
      i += 1;
    } else {
      re += (pattern[i] ?? "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i += 1;
    }
  }
  return new RegExp(`^${re}$`).test(path);
}

/** X9, mirroring kernel.assemble.policy.check_blast_radius: the signed pre/post manifests recompute both trees,
 * the post tree is the signed ``tree`` subject, and every changed path lies inside the allowed scope. */
async function blastRadius(doc: Record<string, unknown>, subtle: SubtleCrypto, add: (n: string, ok: boolean | null, d: string) => boolean) {
  const pred = doc.predicate as Record<string, unknown>;
  const br = pred.blastRadius;
  if (br === undefined) {
    add("blast_radius", null, "skipped: certificate predates blast-radius manifests");
    return;
  }
  if (!isObj(br) || !Array.isArray(br.changed) || !Array.isArray(br.scope) || typeof br.preTree !== "string" || typeof br.postTree !== "string") {
    add("blast_radius", false, "malformed blast-radius record");
    return;
  }
  const subjects = Array.isArray(doc.subject) ? doc.subject : [];
  const tree = subjects.find((x) => isObj(x) && x.name === "tree");
  const signedTree = isObj(tree) && isObj(tree.digest) ? tree.digest.sha256 : undefined;
  if (signedTree !== undefined && signedTree !== br.postTree) {
    add("blast_radius", false, "postTree differs from the signed tree subject");
    return;
  }
  const scope = br.scope.map(String);
  const changed = br.changed.filter(isObj);
  const outside = changed.map((c) => String(c.path)).filter((p) => scope.length > 0 && !scope.some((g) => scopeMatch(p, g)));
  if (outside.length) {
    add("blast_radius", false, `${outside.length} changed path(s) outside the allowed scope: ${outside.slice(0, 3).join(", ")}`);
    return;
  }
  if (!isObj(br.pre)) {
    add("blast_radius", true, `${changed.length} changed file(s), all in scope (manifest too large to embed)`);
    return;
  }
  const pre: Record<string, string> = {};
  for (const [k, v] of Object.entries(br.pre)) pre[k] = String(v);
  if ((await treeDigest(pre, subtle)) !== br.preTree) {
    add("blast_radius", false, "the pre-patch manifest does not hash to preTree");
    return;
  }
  const post = { ...pre };
  for (const c of changed) {
    const path = String(c.path);
    if ((c.pre ?? undefined) !== (pre[path] ?? undefined) && !(c.pre === null && pre[path] === undefined)) {
      add("blast_radius", false, `changed[${path.slice(0, 60)}].pre disagrees with the manifest`);
      return;
    }
    post[path] = String(c.post);
  }
  if ((await treeDigest(post, subtle)) !== br.postTree) {
    add("blast_radius", false, "manifest + changed files do not hash to postTree");
    return;
  }
  add("blast_radius", true, `${Object.keys(pre).length}-file pre-image + ${changed.length} changed file(s) recompute both trees${scope.length ? ` within ${scope.length} scope pattern(s)` : ""}`);
}

