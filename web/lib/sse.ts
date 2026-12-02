"use client";

import { useEffect, useMemo, useReducer } from "react";
import { api } from "./api";
import { SSE_KINDS, type EventOut, type RunCtx, type StateName } from "./contract";
import { isRecord, num, str } from "./util";

export type Judgement = "pass" | "fail" | "unknown";

export interface GateView {
  seq: number;
  gate: string;
  tier: string;
  step: string;
  payload: Record<string, unknown>;
  at: string;
}

export interface TrapState {
  patchN: number;
  oracle: GateView | null;
  witness: GateView | null;
  oracleJ: Judgement;
  witnessJ: Judgement;
}

export interface Transition {
  seq: number;
  state: StateName;
  from: string;
  receivedAt: number;
  serverAt: string;
}

export interface RunStreamState {
  events: EventOut[];
  maxSeq: number;
  fsm: StateName | null;
  transitions: Transition[];
  lastEventAt: number;
  ctx: RunCtx | null;
  gates: GateView[];
  pips: Array<{ seq: number; kind: "llm.retry" | "chaos.injected"; payload: Record<string, unknown> }>;
  traps: TrapState[];
  repairs: number;
  verdict: Record<string, unknown> | null;
  cert: { certificate_id: string; patch_sha256: string; tier_line: string } | null;
  ended: string | null;
  conn: "connecting" | "live" | "reconnecting" | "closed";
}

export const initialStream: RunStreamState = {
  events: [],
  maxSeq: 0,
  fsm: null,
  transitions: [],
  lastEventAt: 0,
  ctx: null,
  gates: [],
  pips: [],
  traps: [],
  repairs: 0,
  verdict: null,
  cert: null,
  ended: null,
  conn: "connecting",
};

type Action =
  | { type: "event"; ev: EventOut; now: number }
  | { type: "end"; state: string }
  | { type: "conn"; conn: RunStreamState["conn"] }
  | { type: "reset" };

/** Oracle/witness FSM events are `oracle.green`, `witness.red`, ... (kernel/fsm.py). */
export function judge(event: unknown): Judgement {
  const e = typeof event === "string" ? event.toLowerCase() : "";
  if (e.includes("green") || e.includes("pass")) return "pass";
  if (e.includes("red") || e.includes("fail") || e.includes("tamper")) return "fail";
  return "unknown";
}

export function reduce(s: RunStreamState, a: Action): RunStreamState {
  switch (a.type) {
    case "reset":
      return initialStream;
    case "conn":
      return s.conn === "closed" ? s : { ...s, conn: a.conn };
    case "end":
      return { ...s, ended: a.state, conn: "closed" };
    case "event": {
      const { ev, now } = a;
      if (ev.seq <= s.maxSeq) return s; // dedupe: seq is strictly increasing per stream
      const p = isRecord(ev.payload) ? ev.payload : {};
      const next: RunStreamState = { ...s, events: [...s.events, ev], maxSeq: ev.seq, lastEventAt: now };
      switch (ev.kind) {
        case "fsm.transition": {
          const to = str(p.to) as StateName;
          next.fsm = to;
          next.transitions = [
            ...s.transitions,
            { seq: ev.seq, state: to, from: str(p.from), receivedAt: now, serverAt: ev.created_at },
          ];
          if (isRecord(p.ctx)) next.ctx = p.ctx as RunCtx;
          if (to === "REPAIR") next.repairs = s.repairs + 1;
          break;
        }
        case "gate.result": {
          const g: GateView = {
            seq: ev.seq,
            gate: str(p.gate),
            tier: str(p.tier),
            step: str(p.step),
            payload: p,
            at: ev.created_at,
          };
          next.gates = [...s.gates, g];
          if (g.gate === "oracle") {
            next.traps = [
              ...s.traps,
              { patchN: s.traps.length + 1, oracle: g, witness: null, oracleJ: judge(p.event), witnessJ: "unknown" },
            ];
          } else if (g.gate === "witness" && s.traps.length > 0) {
            const traps = s.traps.slice();
            const last = traps[traps.length - 1];
            if (last) traps[traps.length - 1] = { ...last, witness: g, witnessJ: judge(p.event) };
            next.traps = traps;
          }
          break;
        }
        case "llm.retry":
        case "chaos.injected":
          next.pips = [...s.pips, { seq: ev.seq, kind: ev.kind, payload: p }];
          break;
        case "verdict":
          next.verdict = p;
          break;
        case "cert.issued":
          next.cert = {
            certificate_id: str(p.certificate_id),
            patch_sha256: str(p.patch_sha256),
            tier_line: str(p.tier_line),
          };
          break;
        default:
          break;
      }
      return next;
    }
  }
}

export function useRunStream(runId: string): RunStreamState {
  const [state, dispatch] = useReducer(reduce, initialStream);

  useEffect(() => {
    dispatch({ type: "reset" });
    // Native EventSource reconnects on its own and resends Last-Event-ID (`<run>:<seq>`);
    // the reducer dedupes by seq so replays are harmless.
    const es = new EventSource(api.streamUrl(runId));
    es.onopen = () => dispatch({ type: "conn", conn: "live" });
    es.onerror = () => dispatch({ type: "conn", conn: es.readyState === EventSource.CLOSED ? "closed" : "reconnecting" });
    const onEvent = (m: MessageEvent<string>) => {
      try {
        const ev = JSON.parse(m.data) as EventOut;
        if (typeof ev.seq === "number") dispatch({ type: "event", ev, now: Date.now() });
      } catch {
        /* ignore a malformed frame */
      }
    };
    for (const k of SSE_KINDS) es.addEventListener(k, onEvent as EventListener);
    es.addEventListener("end", ((m: MessageEvent<string>) => {
      let state = "";
      try {
        const d: unknown = JSON.parse(m.data);
        if (isRecord(d)) state = str(d.state);
      } catch {
        /* ignore */
      }
      dispatch({ type: "end", state });
      es.close();
    }) as EventListener);
    return () => es.close();
  }, [runId]);

  return state;
}

/** Strikes/attempt come from the latest ctx (RunCtx.strikes / RunCtx.attempts). */
export function useDerived(s: RunStreamState) {
  return useMemo(() => {
    const strikes = num(s.ctx?.strikes);
    const attempts = num(s.ctx?.attempts);
    const redTrap = s.traps.find((t) => t.witnessJ === "fail") ?? null;
    const hero = redTrap ?? s.traps[s.traps.length - 1] ?? null;
    const last = s.traps[s.traps.length - 1] ?? null;
    return { strikes, attempts, redTrap, hero, last };
  }, [s]);
}
