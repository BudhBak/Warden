"use client";

import { useMemo, useState } from "react";
import type { WorkbenchPreview } from "@/lib/contract";
import { parseDiff } from "@/lib/diff";
import { cn } from "@/lib/util";
import { Glyph, Tag } from "./primitives";

/** The allowed-scope glob semantics of kernel/assemble/policy.py `_scope_regex`: `*` stays in one segment, `**` crosses. */
function scopeRegex(pattern: string): RegExp {
  let out = "";
  for (let i = 0; i < pattern.length; ) {
    if (pattern.startsWith("**/", i)) {
      out += "(?:[^/]+/)*";
      i += 3;
    } else if (pattern.startsWith("**", i)) {
      out += ".*";
      i += 2;
    } else if (pattern[i] === "*") {
      out += "[^/]*";
      i += 1;
    } else if (pattern[i] === "?") {
      out += "[^/]";
      i += 1;
    } else {
      out += (pattern[i] ?? "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i += 1;
    }
  }
  return new RegExp(`^${out}$`);
}

/** True when `path` may be written: inside the scope manifest, or (no manifest) inside a package dir. */
export function inScope(path: string, scope: string[], packageDirs: string[]): boolean {
  if (scope.length) return scope.some((p) => scopeRegex(p).test(path));
  return packageDirs.some((d) => path.startsWith(`${d.replace(/\/$/, "")}/`));
}

interface Node {
  name: string;
  path: string;
  dirs: Map<string, Node>;
  files: string[];
}

function buildTree(paths: string[]): Node {
  const root: Node = { name: "", path: "", dirs: new Map(), files: [] };
  for (const p of [...paths].sort()) {
    const parts = p.split("/");
    let cur = root;
    parts.slice(0, -1).forEach((seg, k) => {
      let next = cur.dirs.get(seg);
      if (!next) {
        next = { name: seg, path: parts.slice(0, k + 1).join("/"), dirs: new Map(), files: [] };
        cur.dirs.set(seg, next);
      }
      cur = next;
    });
    cur.files.push(p);
  }
  return root;
}

export function FileTree({
  paths,
  selected,
  changed,
  scope,
  packageDirs,
  onSelect,
}: {
  paths: string[];
  selected: string;
  changed: Set<string>;
  scope: string[];
  packageDirs: string[];
  onSelect: (p: string) => void;
}) {
  const tree = useMemo(() => buildTree(paths), [paths]);
  const [closed, setClosed] = useState<Set<string>>(new Set());
  const toggle = (p: string) =>
    setClosed((s) => {
      const n = new Set(s);
      if (n.has(p)) n.delete(p);
      else n.add(p);
      return n;
    });

  function render(node: Node, depth: number): React.ReactNode {
    const dirs = [...node.dirs.values()].sort((a, b) => a.name.localeCompare(b.name));
    return (
      <>
        {dirs.map((d) => {
          const open = !closed.has(d.path);
          const dirty = [...changed].some((c) => c.startsWith(`${d.path}/`));
          return (
            <li key={d.path}>
              <button type="button" onClick={() => toggle(d.path)} aria-expanded={open} className="flex w-full items-center gap-1.5 rounded px-1 py-[3px] text-left font-mono text-[12px] text-muted hover:bg-white/[0.04] hover:text-fg" style={{ paddingLeft: `${depth * 12 + 4}px` }}>
                <span className="w-3 text-faint">{open ? "▾" : "▸"}</span>
                {d.name}/{dirty ? <span className="ml-1 h-1.5 w-1.5 rounded-full bg-warn" aria-label="contains edits" /> : null}
              </button>
              {open ? <ul>{render(d, depth + 1)}</ul> : null}
            </li>
          );
        })}
        {node.files.map((p) => {
          const name = p.split("/").pop() ?? p;
          const ok = inScope(p, scope, packageDirs);
          const isChanged = changed.has(p);
          return (
            <li key={p}>
              <button
                type="button"
                onClick={() => onSelect(p)}
                aria-current={selected === p ? "true" : undefined}
                data-testid={`workbench-file-${p}`}
                data-changed={isChanged ? "true" : "false"}
                title={ok ? `${p} (in scope)` : `${p} (outside the allowed scope: writing it rejects the patch)`}
                className={cn(
                  "flex w-full items-center gap-1.5 rounded px-1 py-[3px] text-left font-mono text-[12px] transition-colors",
                  selected === p ? "bg-white/[0.08] text-fg" : "text-muted hover:bg-white/[0.04] hover:text-fg",
                  !ok && "opacity-70",
                )}
                style={{ paddingLeft: `${depth * 12 + 20}px` }}
              >
                <span className="truncate">{name}</span>
                {isChanged ? <span className={cn("ml-auto h-1.5 w-1.5 shrink-0 rounded-full", ok ? "bg-warn" : "bg-fail")} aria-label="edited" /> : null}
                {!ok ? <span className={cn("shrink-0 text-[10px] text-faint", !isChanged && "ml-auto")}>locked</span> : null}
              </button>
            </li>
          );
        })}
      </>
    );
  }

  return (
    <nav aria-label="Repository files" data-testid="workbench-tree" className="max-h-[34rem] overflow-auto pr-1">
      <ul>{render(tree, 0)}</ul>
    </nav>
  );
}

/** The unified multi-file diff the assembler would receive, with per-file scope verdicts and the blast radius. */
export function DiffPreview({ preview }: { preview: WorkbenchPreview }) {
  const files = useMemo(() => parseDiff(preview.diff), [preview.diff]);
  const scopeOf = new Map(preview.files.map((f) => [f.path, f]));
  const outside = preview.out_of_scope.length;
  return (
    <div className="space-y-3" data-testid="workbench-diff">
      <div className="flex flex-wrap items-center gap-2 text-ui" data-testid="workbench-blast">
        <Glyph sev={preview.ok ? "pass" : "fail"} />
        <span className={preview.ok ? "text-pass" : "text-fail"}>{preview.ok ? "Assembly would accept this patch" : `Assembly would reject it: ${[...new Set(preview.rejects.map((r) => r.code))].join(", ")}`}</span>
        <span className="text-faint">·</span>
        <span className="text-muted">
          {preview.files.length} file{preview.files.length === 1 ? "" : "s"} changed
          {outside ? <b className="text-fail"> · {outside} outside the allowed scope</b> : " · all in scope"}
        </span>
        <span className="ml-auto font-mono text-[11px] text-faint" title="The pre- and post-patch tree digests the signed blast-radius record would carry">
          tree {preview.pre_tree.slice(0, 10)} → {preview.post_tree.slice(0, 10)}
        </span>
      </div>
      {preview.quarantined.length ? <p className="text-[11.5px] text-warn">Quarantined (never executed): {preview.quarantined.join(", ")}</p> : null}
      {files.map((f) => {
        const s = scopeOf.get(f.path);
        return (
          <div key={f.path} className="overflow-hidden rounded-tag border border-line">
            <div className="flex items-center gap-2 border-b border-line bg-white/[0.03] px-3 py-1.5">
              <span className="truncate font-mono text-[12px] text-fg">{f.path}</span>
              {s ? <Tag tone={s.in_scope ? "pass" : "fail"} testId={`workbench-scope-${f.path}`}>{s.in_scope ? "in scope" : "out of scope"}</Tag> : null}
              <span className="ml-auto font-mono text-[11px]">
                <span className="text-pass">+{f.adds}</span> <span className="text-fail">−{f.dels}</span>
              </span>
            </div>
            <pre className="max-h-72 overflow-auto font-mono text-[12px] leading-[1.5]">
              {f.lines
                .filter((l) => l.kind !== "meta")
                .map((l, k) => (
                  <div key={k} className={cn("whitespace-pre px-3", l.kind === "add" ? "bg-pass/[0.08] text-pass" : l.kind === "del" ? "bg-fail/[0.08] text-fail" : l.kind === "hunk" ? "text-beam" : "text-muted")}>
                    {l.kind === "add" ? "+" : l.kind === "del" ? "-" : l.kind === "hunk" ? "" : " "}
                    {l.text}
                  </div>
                ))}
            </pre>
          </div>
        );
      })}
    </div>
  );
}
