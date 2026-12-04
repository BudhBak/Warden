// SSE journal -> one fixed-width telemetry line per meaningful event. Pure, no React.
// Payload fields are the ones kernel/driver.py emits; anything unknown degrades to a generic line.
import type { EventOut } from "./contract";
import { blockedHunks } from "./stages";
import { isRecord, num, str } from "./util";

export type TickKind = "state" | "step" | "gate" | "k9" | "verdict" | "cert" | "retry" | "chaos" | "other";
export type TickSev = "pass" | "fail" | "warn" | "info" | "skip";

export interface TickLine {
  key: string;
  seq: number;
  at: number; // ms since the first event
  startedAt: number; // epoch ms (server clock)
  kind: TickKind;
  sev: TickSev;
  title: string;
  detail: string;
  ms: number | null;
  running: boolean;
}

export interface K9Hit {
  seq: number;
  patch: number;
  repeatOf: number;
  priorWorst: string;
  digest: string;
  ms: number | null;
}

const t = (e: EventOut) => Date.parse(e.created_at);

function gateLine(p: Record<string, unknown>): { title: string; detail: string; sev: TickSev; ms: number | null } {
  const gate = str(p.gate, "gate");
  const ev = str(p.event).toLowerCase();
  const red = ev.includes("red") || p.ok === false;
  const green = ev.includes("green") || p.ok === true;
  const sev: TickSev = red ? "fail" : green ? "pass" : "warn";
  const tier = str(p.tier);
  switch (gate) {
    case "holdout":
      return { title: "holdout gated", detail: `${num(p.killed)}/${num(p.mutants_total)} mutants killed · ${num(p.f2p_props)} f2p properties · ${tier}`, sev, ms: null };
    case "assemble": {
      const q = blockedHunks(p);
      const scan = isRecord(p.scan) ? str(p.scan.worst) : "";
      return {
        title: "assembled tree",
        detail: `${q ? `${q} hunk${q > 1 ? "s" : ""} BLOCKED · ` : "nothing blocked · "}AST scan ${scan || "n/a"} · ${tier}`,
        sev: q ? "warn" : scan === "FLAG" ? "warn" : sev,
        ms: null,
      };
    }
    case "oracle":
      return { title: `pytest ${str(p.nodes, "?")} ${green ? "green" : red ? "red" : str(p.event)}`, detail: `in-process · ${tier}${Array.isArray(p.guard_hits) && p.guard_hits.length ? ` · ${p.guard_hits.length} guard hits` : ""}`, sev, ms: typeof p.duration_ms === "number" ? p.duration_ms : null };
    case "witness": {
      const timing = isRecord(p.timings_ms) ? num(p.timings_ms.total) : null;
      const reason = str(p.reason);
      return {
        title: `witness ${green ? "green" : red ? "red" : str(p.event)}`,
        detail: `${num(p.n)} inputs (${num(p.batch)} with lifted) · ${num(p.failures)} failing · lifted ${str(p.lifted, "-")}${reason ? ` · ${reason}` : ""} · ${tier}`,
        sev,
        ms: timing,
      };
    }
    case "specificity":
      return { title: `specificity ${str(p.score, "")}`, detail: `${str(p.outcome)} · test strength, not security · ${tier}`, sev: "skip", ms: typeof p.ms === "number" ? p.ms : null };
    case "sprt":
      return { title: `sprt ${str(p.event)}`, detail: `flakiness re-runs · ${tier}`, sev, ms: null };
    case "critic":
      return { title: `critic ${str(p.outcome)}`, detail: `report-only · ${tier}`, sev: "skip", ms: null };
    case "quarantine":
      return { title: "quarantine", detail: str(p.rule), sev: "warn", ms: null };
    default:
      return { title: gate, detail: tier, sev, ms: null };
  }
}

export function buildTicker(events: EventOut[]): { lines: TickLine[]; k9: K9Hit[] } {
  const lines: TickLine[] = [];
  const k9: K9Hit[] = [];
  const first = events[0];
  if (!first) return { lines, k9 };
  const t0 = t(first);
  const open = new Map<string, number>();
  let lastPatch = 0;
  let lastPatchStart = 0;
  for (const e of events) {
    const p = isRecord(e.payload) ? e.payload : {};
    const at = t(e) - t0;
    const base = { seq: e.seq, at, startedAt: t(e), ms: null as number | null, running: false };
    switch (e.kind) {
      case "step.started": {
        const key = str(p.step_key, "step");
        const m = /^patch\/(\d+)$/.exec(key);
        if (m) {
          lastPatch = Number(m[1]);
          lastPatchStart = t(e);
        }
        open.set(key, lines.length);
        lines.push({ ...base, key: `s${e.seq}`, kind: "step", sev: "info", title: key, detail: "", running: true });
        break;
      }
      case "step.finished": {
        const key = str(p.step_key, "step");
        const i = open.get(key);
        const line = i !== undefined ? lines[i] : undefined;
        if (line) {
          line.running = false;
          line.ms = t(e) - line.startedAt;
          const status = str(p.status);
          line.sev = status && status !== "finished" ? "fail" : "skip";
          if (status && status !== "finished") line.detail = status;
          open.delete(key);
        }
        break;
      }
      case "fsm.transition": {
        const to = str(p.to);
        const row = str(p.row);
        const ev = isRecord(p.evidence) ? p.evidence : {};
        const acts = Array.isArray(p.actions) ? p.actions.filter(isRecord) : [];
        const strike = acts.find((a) => a.kind === "strike");
        if (row === "6r") {
          const hit: K9Hit = {
            seq: e.seq,
            patch: lastPatch,
            repeatOf: num(ev.repeat_of),
            priorWorst: str(ev.prior_worst, "FAIL"),
            digest: str(ev.patch_sha256),
            ms: lastPatchStart ? Math.max(0, t(e) - lastPatchStart) : null,
          };
          k9.push(hit);
          lines.push({
            ...base,
            key: `k${e.seq}`,
            kind: "k9",
            sev: "warn",
            title: "K9 short-circuit",
            detail: `patch #${hit.patch} ≡ #${hit.repeatOf} (already ${hit.priorWorst}) · assemble, oracle and Witness skipped`,
            ms: hit.ms,
          });
          break;
        }
        const sev: TickSev = to === "ABSTAIN" || to === "DEGRADED" ? "fail" : to === "DONE" ? "pass" : to === "REPAIR" ? "warn" : "skip";
        lines.push({
          ...base,
          key: `f${e.seq}`,
          kind: "state",
          sev,
          title: `→ ${to}`,
          detail: [str(p.event), row ? `row ${row}` : "", strike ? `strike ${str(strike.arg)}` : ""].filter(Boolean).join(" · "),
        });
        break;
      }
      case "gate.result": {
        const g = gateLine(p);
        lines.push({ ...base, key: `g${e.seq}`, kind: "gate", sev: g.sev, title: g.title, detail: g.detail, ms: g.ms });
        break;
      }
      case "verdict": {
        const outcome = str(p.outcome);
        lines.push({ ...base, key: `v${e.seq}`, kind: "verdict", sev: outcome === "CERTIFIED" ? "pass" : "fail", title: `verdict ${outcome}`, detail: [str(p.reason), str(p.worst) ? `worst ${str(p.worst)}` : ""].filter(Boolean).join(" · ") });
        break;
      }
      case "cert.issued":
        lines.push({ ...base, key: `c${e.seq}`, kind: "cert", sev: "pass", title: "DSSE certificate signed", detail: `${str(p.tier_line)} · Ed25519` });
        break;
      case "llm.retry":
        lines.push({ ...base, key: `r${e.seq}`, kind: "retry", sev: "warn", title: "LLM retry", detail: [str(p.reason), str(p.status)].filter(Boolean).join(" · ") });
        break;
      case "chaos.injected":
        lines.push({ ...base, key: `x${e.seq}`, kind: "chaos", sev: "warn", title: "chaos injected", detail: [str(p.kind), str(p.fault)].filter(Boolean).join(" · ") });
        break;
      default:
        break;
    }
  }
  return { lines, k9 };
}

export function fmtOffset(ms: number): string {
  const s = Math.max(0, ms) / 1000;
  return `+${s < 10 ? "0" : ""}${s.toFixed(3)}`;
}

export function fmtDur(ms: number | null | undefined): string {
  if (ms == null) return "";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)}m${String(Math.floor((ms % 60_000) / 1000)).padStart(2, "0")}s`;
}
