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

// The signed statement's parser, mirroring kernel/cert/verify.py's parse_strict: JSON.parse would take the *last* of
// two duplicate keys, accept floats and big integers, and recurse without bound, so a statement could mean one thing
// here and another to the Python verifier. Rejected: duplicate keys, a fractional or exponent number, an integer over
// 4300 digits (CPython's int/str limit), nesting deeper than 64, and any byte after the value but JSON whitespace.
const MAX_STATEMENT_DEPTH = 64;
const JSON_STRING = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const JSON_NUMBER = /-?(?:0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?/y;

export function parseStrict(text: string): unknown {
  let i = 0;
  const fail = (why: string): never => {
    throw new Error(`${why} at offset ${i}`);
  };
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text.charAt(i))) i++;
  };
  const match = (re: RegExp): string | null => {
    re.lastIndex = i;
    const m = re.exec(text);
    return m ? m[0] : null;
  };
  const value = (depth: number): unknown => {
    ws();
    const c = text[i];
    if (c === "{" || c === "[") {
      if (depth + 1 > MAX_STATEMENT_DEPTH) fail(`nesting deeper than ${MAX_STATEMENT_DEPTH}`);
      i++;
      ws();
      const close = c === "{" ? "}" : "]";
      const arr: unknown[] = [];
      const obj: Record<string, unknown> = {};
      if (text[i] === close) {
        i++;
        return c === "{" ? obj : arr;
      }
      for (;;) {
        if (c === "{") {
          ws();
          const raw = match(JSON_STRING);
          if (raw === null) fail("expected a string key");
          i += raw!.length;
          const key = JSON.parse(raw!) as string;
          if (Object.prototype.hasOwnProperty.call(obj, key)) fail(`duplicate key ${JSON.stringify(key.slice(0, 40))}`);
          ws();
          if (text[i] !== ":") fail("expected ':'");
          i++;
          // defineProperty: a "__proto__" key is data, as in JSON.parse, never the object's prototype
          Object.defineProperty(obj, key, { value: value(depth + 1), enumerable: true, writable: true, configurable: true });
        } else {
          arr.push(value(depth + 1));
        }
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === close) {
          i++;
          return c === "{" ? obj : arr;
        }
        fail(`expected ',' or '${close}'`);
      }
    }
    if (c === '"') {
      const raw = match(JSON_STRING);
      if (raw === null) fail("bad string");
      i += raw!.length;
      return JSON.parse(raw!);
    }
    for (const [word, v] of [["true", true], ["false", false], ["null", null]] as const) {
      if (text.startsWith(word, i)) {
        i += word.length;
        return v;
      }
    }
    const num = match(JSON_NUMBER);
    if (num === null) fail("unexpected character");
    if (/[.eE]/.test(num!)) fail(`float ${num} in a signed object`);
    if (num!.replace("-", "").length > 4300) fail("integer longer than 4300 digits");
    i += num!.length;
    return Number(num);
  };
  const out = value(0);
  ws();
  if (i !== text.length) fail("extra data after the statement");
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
    // ignoreBOM keeps a BOM in the text, where parseStrict rejects it (Python's json.loads does too)
    doc = parseStrict(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body));
  } catch (e) {
    add("statement", false, `signed bytes are not strict JSON: ${String(e instanceof Error ? e.message : e).slice(0, 160)}`);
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

// Linear-time glob match, mirroring kernel.assemble.policy._glob_match: an NFA, never a backtracking regex, so a
// crafted pattern of many repeated globstar segments in a bundle cannot hang the tab. "*" and "?" stay in one
// segment, a globstar matches anything, and a globstar followed by "/" matches zero or more whole segments.
export function scopeMatch(path: string, pattern: string): boolean {
  type Tok = { k: "lit" | "one" | "star" | "any" | "segs"; c?: string };
  const toks: Tok[] = [];
  for (let i = 0; i < pattern.length; ) {
    if (pattern.startsWith("**/", i)) {
      if (toks[toks.length - 1]?.k !== "segs") toks.push({ k: "segs" });
      i += 3;
    } else if (pattern.startsWith("**", i)) {
      toks.push({ k: "any" });
      i += 2;
    } else if (pattern[i] === "*" || pattern[i] === "?") {
      toks.push({ k: pattern[i] === "*" ? "star" : "one" });
      i += 1;
    } else {
      toks.push({ k: "lit", c: pattern[i] });
      i += 1;
    }
  }
  const n = toks.length;
  const key = (i: number, inside: boolean) => i * 2 + (inside ? 1 : 0);
  const closure = (states: Set<number>): Set<number> => {
    const todo = [...states];
    while (todo.length) {
      const s = todo.pop() as number;
      const i = s >> 1;
      const k = toks[i]?.k;
      if ((s & 1) === 0 && i < n && (k === "star" || k === "any" || k === "segs") && !states.has(key(i + 1, false))) {
        states.add(key(i + 1, false));
        todo.push(key(i + 1, false));
      }
    }
    return states;
  };
  let states = closure(new Set([key(0, false)]));
  for (const ch of path) {
    const next = new Set<number>();
    for (const s of states) {
      const i = s >> 1;
      const inside = (s & 1) === 1;
      const t = toks[i];
      if (!t) continue;
      if ((t.k === "lit" && ch === t.c) || (t.k === "one" && ch !== "/")) next.add(key(i + 1, false));
      else if ((t.k === "star" && ch !== "/") || t.k === "any") next.add(key(i, false));
      else if (t.k === "segs" && ch !== "/") next.add(key(i, true));
      else if (t.k === "segs" && inside) next.add(key(i, false));
    }
    if (!next.size) return false;
    states = closure(next);
  }
  return states.has(key(n, false));
}

const MANIFEST_MAX_FILES = 4000; // kernel.assemble.policy.MANIFEST_MAX_FILES

/** X9, mirroring kernel.assemble.policy.check_blast_radius: the signed pre/post manifests recompute both trees,
 * the post tree is the signed ``tree`` subject, and every changed path lies inside the allowed scope. */
async function blastRadius(doc: Record<string, unknown>, subtle: SubtleCrypto, add: (n: string, ok: boolean | null, d: string) => boolean) {
  const pred = doc.predicate as Record<string, unknown>;
  const br = pred.blastRadius;
  if (br === undefined) {
    add("blast_radius", null, "skipped: certificate predates blast-radius manifests");
    return;
  }
  if (!isObj(br) || !Array.isArray(br.changed) || !br.changed.every(isObj) || !Array.isArray(br.scope) || typeof br.preTree !== "string" || typeof br.postTree !== "string") {
    add("blast_radius", false, "malformed blast-radius record");
    return;
  }
  const subjects = Array.isArray(doc.subject) ? doc.subject : [];
  const tree = subjects.find((x) => isObj(x) && x.name === "tree");
  const signedTree = isObj(tree) && isObj(tree.digest) ? tree.digest.sha256 : undefined;
  if (typeof signedTree !== "string") {
    // without it nothing binds postTree to the signed tree
    add("blast_radius", false, "no signed tree subject for the blast-radius record to describe");
    return;
  }
  if (signedTree !== br.postTree) {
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
    // the kernel omits the manifest only above MANIFEST_MAX_FILES: a small tree without one cannot be recomputed
    if (!(typeof br.files === "number" && Number.isInteger(br.files) && br.files > MANIFEST_MAX_FILES)) {
      add("blast_radius", false, `the pre-patch manifest is missing for a ${String(br.files)}-file tree (embedded up to ${MANIFEST_MAX_FILES} files)`);
      return;
    }
    add("blast_radius", true, `${changed.length} changed file(s), all in scope (manifest too large to embed: trees not recomputed)`);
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

