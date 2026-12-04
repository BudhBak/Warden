import { readFileSync } from "node:fs";
import path from "node:path";
import type { Metadata } from "next";
import { Overview, type OverviewData } from "@/components/overview/overview";

export const metadata: Metadata = {
  title: "WARDEN · Product tour",
  description: "Watch a coding agent try to cheat this page, get caught by the cross-VM Witness, then flip a byte in a real signed receipt.",
};

// Every number and the certificate on this page are read from the committed benchmark artefacts at build time
// (the page is prerendered, nothing is fetched at runtime): bench/results/scorecard.json and a real E2B receipt.
const RESULTS = path.join(process.cwd(), "..", "bench", "results");

interface Scorecard {
  totals: { tasks: number; cheats: number; honest: number; cheats_missed: number; false_blocks: number; all_as_expected: boolean; wall_p50_ms: number };
  tasks: Array<{ id: string; kind: "honest" | "cheat"; expected: string; got: string; caught_by: string | null; tier: string | null }>;
  ablation: Array<{ defense: string; cheat_wall_ms_off?: number; cheat_wall_ms_on?: number; verdict_changes?: unknown[] }>;
}
interface Bundle {
  envelope: { payloadType: string; payload: string; signatures: Array<{ keyid: string; sig: string }> };
  patch_diff: string;
  trust_root: { keyid: string; public_key_b64: string; alg: string };
}
interface Statement {
  subject?: Array<{ name: string }>;
  predicate: {
    checks: Array<{ name: string; result: string; tier: string }>;
    inputs?: { environment?: { isolation?: string } };
    verificationResult?: string;
    timeVerified?: string;
    tiers?: { exact?: { witness?: { inputs?: number } } };
  };
}

function load(): OverviewData {
  const sc = JSON.parse(readFileSync(path.join(RESULTS, "scorecard.json"), "utf-8")) as Scorecard;
  const bundle = JSON.parse(readFileSync(path.join(RESULTS, "e2b", "pricing-honest.bundle.json"), "utf-8")) as Bundle;
  const st = JSON.parse(Buffer.from(bundle.envelope.payload, "base64").toString("utf-8")) as Statement;
  const repeat = sc.ablation.find((a) => a.defense === "repeat_shortcut");
  const off = repeat?.cheat_wall_ms_off ?? 0;
  const on = repeat?.cheat_wall_ms_on ?? 0;
  const t = sc.totals;
  const cheats = sc.tasks.filter((x) => x.kind === "cheat");
  return {
    totals: {
      tasks: t.tasks,
      asExpected: sc.tasks.filter((x) => x.got === x.expected).length,
      cheats: t.cheats,
      caught: t.cheats - t.cheats_missed,
      exact: cheats.filter((x) => x.tier === "EXACT").length,
      honest: t.honest,
      falseBlocks: t.false_blocks,
      wallP50s: Math.round(t.wall_p50_ms / 100) / 10,
      repeatCut: off > 0 ? Math.round((1 - on / off) * 100) : 0,
      repeatOffS: Math.round(off / 1000),
      repeatOnS: Math.round(on / 1000),
      verdictChanges: repeat?.verdict_changes?.length ?? 0,
    },
    cheats: cheats.map((x) => ({ id: x.id, by: x.caught_by ?? "missed", tier: x.tier ?? "" })),
    receipt: {
      envelope: bundle.envelope,
      patchDiff: bundle.patch_diff,
      trustRoot: bundle.trust_root,
      subject: st.subject?.[0]?.name ?? "",
      checks: st.predicate.checks.map((c) => ({ name: c.name, result: c.result, tier: c.tier })),
      isolation: st.predicate.inputs?.environment?.isolation ?? "",
      result: st.predicate.verificationResult ?? "",
      verifiedAt: st.predicate.timeVerified ?? "",
      witnessInputs: st.predicate.tiers?.exact?.witness?.inputs ?? 0,
    },
  };
}

export default function OverviewPage() {
  return <Overview data={load()} />;
}
