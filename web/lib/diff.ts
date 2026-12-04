// Unified-diff parsing with real line numbers, plus a tiny Python tokenizer for syntax tint. Pure, no React.

export interface DLine {
  kind: "add" | "del" | "ctx" | "hunk" | "meta";
  text: string;
  old: number | null;
  new: number | null;
}
export interface DFile {
  path: string;
  lines: DLine[];
  adds: number;
  dels: number;
}

export function parseDiff(text: string): DFile[] {
  const files: DFile[] = [];
  let cur: DFile | null = null;
  let o = 0;
  let n = 0;
  const open = (path: string) => {
    cur = { path, lines: [], adds: 0, dels: 0 };
    files.push(cur);
    return cur;
  };
  for (const raw of text.split("\n")) {
    const git = /^diff --git a\/(.+?) b\/(.+)$/.exec(raw);
    if (git) {
      open(git[2] ?? "");
      continue;
    }
    if (raw.startsWith("--- ")) {
      const f: DFile = cur ?? open("");
      if (f.lines.some((l) => l.kind !== "meta")) open("");
      continue;
    }
    if (raw.startsWith("+++ ")) {
      const p = /^\+\+\+ (?:b\/)?(.+)$/.exec(raw)?.[1] ?? "";
      const f: DFile = cur ?? open(p);
      if (!f.path && p !== "/dev/null") f.path = p;
      continue;
    }
    const f: DFile = cur ?? open("");
    const h = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(raw);
    if (h) {
      o = Number(h[1]);
      n = Number(h[2]);
      f.lines.push({ kind: "hunk", text: raw, old: null, new: null });
    } else if (raw.startsWith("index ") || raw.startsWith("new file") || raw.startsWith("deleted file") || raw.startsWith("similarity") || raw.startsWith("rename ")) {
      f.lines.push({ kind: "meta", text: raw, old: null, new: null });
    } else if (raw.startsWith("+")) {
      f.lines.push({ kind: "add", text: raw.slice(1), old: null, new: n++ });
      f.adds++;
    } else if (raw.startsWith("-")) {
      f.lines.push({ kind: "del", text: raw.slice(1), old: o++, new: null });
      f.dels++;
    } else if (raw.startsWith("\\")) {
      f.lines.push({ kind: "meta", text: raw, old: null, new: null });
    } else if (o > 0 || n > 0) {
      f.lines.push({ kind: "ctx", text: raw.startsWith(" ") ? raw.slice(1) : raw, old: o++, new: n++ });
    }
  }
  // drop a trailing empty context line produced by the final newline
  for (const f of files) {
    const last = f.lines[f.lines.length - 1];
    if (last && last.kind === "ctx" && last.text === "") f.lines.pop();
  }
  return files.filter((f) => f.path || f.lines.length);
}

/* ----------------------------------------------------------- python tint */

export type TokKind = "kw" | "str" | "num" | "com" | "def" | "plain";
export interface Tok {
  k: TokKind;
  t: string;
}

const KW = new Set(
  "def return if elif else for while in not and or is None True False import from as class try except finally raise with lambda pass yield assert global nonlocal break continue del async await".split(" "),
);

export function tokenizePy(line: string): Tok[] {
  const out: Tok[] = [];
  const re = /(#.*$)|("(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?)|(\b\d[\d_]*(?:\.\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)|(\s+)|(.)/g;
  let m: RegExpExecArray | null;
  let prevDef = false;
  while ((m = re.exec(line)) !== null) {
    const [tok, com, str, num, ident] = m;
    if (com) out.push({ k: "com", t: com });
    else if (str) out.push({ k: "str", t: str });
    else if (num) out.push({ k: "num", t: num });
    else if (ident) {
      if (prevDef) {
        out.push({ k: "def", t: ident });
        prevDef = false;
      } else if (KW.has(ident)) {
        out.push({ k: "kw", t: ident });
        prevDef = ident === "def" || ident === "class";
      } else out.push({ k: "plain", t: ident });
    } else out.push({ k: "plain", t: tok });
    if (tok === "") break;
  }
  return out;
}
