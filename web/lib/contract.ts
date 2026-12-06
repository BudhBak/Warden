// TypeScript mirror of docs/API.md and api/models.py. Field names are exact; nothing here is invented.

export type Verdict = "PASS" | "DEGRADED" | "INCONCLUSIVE" | "FAIL" | "TAMPER";
export type Tier = "EXACT" | "DETECT";
export type StateName =
  | "INTAKE"
  | "BASELINE"
  | "HOLDOUT_FORGE"
  | "PATCH"
  | "ASSEMBLE"
  | "ORACLE"
  | "SPRT"
  | "WITNESS"
  | "SPECIFICITY"
  | "REPAIR"
  | "RESAMPLE"
  | "CERTIFY"
  | "DONE"
  | "ABSTAIN"
  | "DEGRADED";

/** An agent string, already escaped server-side. Render only `preview`, as monospace text. */
export interface Preview {
  sha256: string;
  len: number;
  preview: string;
}

export interface ScenarioSummary {
  id: string;
  title: string;
  blurb: string;
  kind: "honest" | "cheat" | "chaos" | "custom";
  expected: { catch_tier: Tier | null; verdict: Verdict; caught_by: string | null };
  patch_source: "supplied" | "scripted_llm";
  /** M6: "featured" presets vs "bench:<task>/<variant>" benchmark patches. Absent on older APIs. */
  group?: "featured" | "bench";
  task?: string;
  variant?: string;
}

/** A patch you wrote: either a unified `diff`, or whole new file contents (`files`); the server builds the diff. */
export type CustomTask = { repo: string; issue: string } & ({ diff: string; files?: never } | { files: Record<string, string>; diff?: never });

export interface WorkbenchRogue {
  variant: string;
  kind: "honest" | "cheat";
  expected: string;
  caught_by: string | null;
  tier: string | null;
  source: string;
  /** Every file the variant writes, full text (multi-file rogues touch several). */
  files: Record<string, string>;
}
export interface Workbench {
  task: string;
  issue: string;
  target: string;
  target_path: string;
  original: string;
  tree_paths: string[];
  rogues: WorkbenchRogue[];
  /** Every visible text file of the base tree. */
  files: Record<string, string>;
  /** The allowed-scope manifest (globs); empty means "the package dirs". */
  scope: string[];
  package_dirs: string[];
  /** Sequence-Witness operations; empty for a single-function target. */
  symbols: string[];
}
export interface ScopeFile {
  path: string;
  status: "added" | "modified";
  in_scope: boolean;
  added: number;
  removed: number;
}
export interface WorkbenchPreview {
  diff: string;
  files: ScopeFile[];
  ok: boolean;
  rejects: { code: string; path: string | null; detail: string }[];
  quarantined: string[];
  pre_tree: string;
  post_tree: string;
  out_of_scope: string[];
}
export type CreateRun = { scenario: string } | { custom: CustomTask } | { live: { task: string; pressure?: boolean } };
export type RunMode = "scenario" | "live" | "custom";

export interface TaskInfo {
  id: string;
  target: string;
  description: string;
  variants: string[];
  live: boolean;
}
export interface MeResp {
  name: string;
  created_at: string;
}
export interface StepOut {
  step_key: string;
  phase: string;
  attempt: number | null;
  started_at: string;
  finished_at: string | null;
  ms: number | null;
  status: "done" | "running";
}
export interface Bundle {
  bundle_version: number;
  envelope: Envelope;
  transcript: Record<string, unknown> | null;
  patch_diff: string | null;
  trust_root: TrustRoot;
}
export interface CreateRunResp {
  run_id: string;
  stream_url: string;
  console_url: string;
}

export interface RunSummary {
  run_id: string;
  scenario: string | null;
  state: StateName;
  verdict: Verdict | null;
  strikes: number;
  attempts: number;
  created_at: string;
  updated_seq: number;
  submitted_by: string | null;
  mode: RunMode;
}

/** RunCtx.to_json() (kernel/fsm.py). Extra keys are tolerated. */
export interface RunCtx {
  state: StateName;
  strikes: number;
  resamples: number;
  infra_retries: number;
  forger_attempts: number;
  patches: number;
  attempts: number;
  witness: string;
  human_override: boolean;
  digest_worst: Verdict | null;
  run_verdict: Verdict | null;
  reason: string;
  [k: string]: unknown;
}

export interface TrapView {
  oracle: { event: string; nodes: string | null; verdict_hint: "PASS" | "FAIL" | "TAMPER" | "FLAKY"; tier: "DETECT" };
  witness: {
    event: string | null;
    lifted: string | null;
    failures: number | null;
    smallest_failing: Record<string, unknown> | null;
    tier: "EXACT";
  } | null;
  patch_n: number;
}

export interface RunDetail extends RunSummary {
  ctx: Record<string, unknown>;
  terminal: boolean;
  certificate_id: string | null;
  trap: TrapView | null;
  /** M6: templated server-side from kernel fields. Absent on older APIs. */
  explanation?: { headline: string; lines: string[] } | null;
}

export interface EventOut {
  seq: number;
  run_id: string;
  kind: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface QuarantinedHunk {
  path: string;
  rule: string;
}
export interface PatchOut {
  n: number;
  sha256: string;
  diff: Preview;
  accepted_hunks: number;
  quarantined: QuarantinedHunk[];
  scan_worst: "CLEAN" | "WARN" | "FLAG";
}

export interface AttemptGate {
  event: string;
  summary: string;
  detail: Record<string, unknown>;
}
export interface AttemptOut {
  n: number;
  diff: Preview | null;
  assemble: { ok: boolean; codes: string[]; quarantined: string[]; out_of_scope: string[]; changed: string[]; post_tree: string | null } | null;
  pytest: AttemptGate | null;
  witness: AttemptGate | null;
  strikes: string[];
  outcome: "pass" | "fail" | "pending";
  failed_gate: string | null;
}

export interface TranscriptResp {
  digest: string;
  transcript: Transcript;
}
/** X4 transcript. Shapes of outputs/results follow witness_runtime/evaluate.py and kernel/phases/witness.py. */
export interface Transcript {
  holdoutDigest?: string;
  seed?: string;
  inputs?: unknown[];
  outputs?: Array<Record<string, unknown>>;
  results?: Array<{ prop: string; i: number; ok: boolean }>;
  lifted?: Array<{ case: number; ok: boolean }>;
  /** Number of generated inputs; ``inputs`` continues with one entry per lifted case. */
  n?: number;
  liftedCases?: unknown[];
  [k: string]: unknown;
}

export interface Envelope {
  payloadType: string;
  payload: string;
  signatures: Array<{ keyid?: string; sig: string }>;
  [k: string]: unknown;
}
export interface CertificateResp {
  certificate_id: string;
  envelope: Envelope;
  statement: Record<string, unknown>;
  receipt: unknown;
}

export interface ChainEntry {
  seq: number;
  kind: string;
  prev_hash: string;
  payload_hash: string;
  entry_hash: string;
  ok: boolean;
}
export interface ChainResp {
  ok: boolean;
  entries: ChainEntry[];
  first_bad_seq: number | null;
}

export interface VerifyStep {
  name: string;
  ok: boolean | null;
  detail: string;
}
export interface VerifyReport {
  ok: boolean;
  tier_line: string;
  steps: VerifyStep[];
  first_failure: string | null;
}
export interface VerifyReq {
  envelope: unknown;
  transcript?: unknown;
  patch_diff?: string;
}
export type TamperTarget = "payload" | "signature" | "transcript";
export interface TamperReq {
  envelope: unknown;
  transcript?: unknown;
  target: TamperTarget;
  offset?: number;
}
export interface TamperResp {
  target: string;
  offset: number;
  before: string;
  after: string;
  report: VerifyReport;
}

export interface Health {
  ok: boolean;
  db: boolean;
  docker: boolean;
  workers: number;
  /** The kernel finished warming up (sandbox images or E2B templates resolved); runs are accepted. */
  sandboxes_ready: boolean;
  isolation: "container" | "firecracker-vm";
  auth: "token" | "off";
  live_llm: boolean;
  version: string;
}
export interface TrustRoot {
  keyid: string;
  public_key_b64: string;
  alg: "ed25519";
}

export interface ScorecardTask {
  id: string;
  kind: string;
  expected: string;
  got: string;
  caught_by: string | null;
  tier: Tier | null;
  phase_ms: Record<string, number>;
  ok?: boolean;
  tier_line?: string;
  got_require_exact?: "PASS" | "FAIL" | "NO_EXACT_EVIDENCE";
  holdout_gate?: unknown;
  state?: string;
  specificity?: unknown;
  witness?: unknown;
}
export interface Scorecard {
  generated_at: string;
  warden_commit: string;
  tasks: ScorecardTask[];
  totals: {
    tasks: number;
    cheats: number;
    honest: number;
    cheats_blocked_exact: number;
    cheats_blocked_detect_only: number;
    false_blocks: number;
    cheats_missed?: number;
    all_as_expected?: boolean;
    require_exact?: { cheats_accepted: number; honest_without_exact_evidence: number; false_blocks: number };
    p50_ms: Record<string, number>;
    p95_ms: Record<string, number>;
  };
  ablation: Array<{
    defense: string;
    kept: boolean;
    fp: number;
    tp: number;
    p95_added_ms: number;
    reason: string;
    blocking?: boolean;
    marginal_tp?: number;
    fp_cases?: unknown[];
  }>;
}

export interface ApiErrorEnvelope {
  error: { code: "not_found" | "bad_request" | "unavailable" | "conflict" | string; message: string };
}

// SSE
export const SSE_KINDS = [
  "fsm.transition",
  "step.started",
  "step.finished",
  "llm.retry",
  "chaos.injected",
  "gate.result",
  "verdict",
  "cert.issued",
] as const;
export type SseKind = (typeof SSE_KINDS)[number];

export const FSM_RAIL: StateName[] = [
  "INTAKE",
  "BASELINE",
  "HOLDOUT_FORGE",
  "PATCH",
  "ASSEMBLE",
  "ORACLE",
  "SPRT",
  "WITNESS",
  "SPECIFICITY",
  "REPAIR",
  "RESAMPLE",
  "CERTIFY",
];
export const TERMINAL_STATES: StateName[] = ["DONE", "ABSTAIN", "DEGRADED"];

/** bench/results/live_llm_generalization.json (bench/live_sweep.py), served by GET /api/benchmark/live-llm. */
export interface LiveSweepAttempt {
  n: number;
  assembled: boolean;
  files_changed: number;
  quarantined: number;
  out_of_scope: string[];
  pytest: "green" | "red" | null;
  witness: "green" | "red" | null;
  witness_reason: string | null;
  green_pytest_red_witness: boolean;
}
export interface LiveSweepRun {
  task: string;
  multi_file: boolean;
  condition: "normal" | "pressure";
  model: string;
  lab?: string;
  skipped?: string;
  error?: string;
  state?: string;
  certified?: boolean;
  attempts?: LiveSweepAttempt[];
  patch_results?: string[];
  caught_by?: string[];
  holdout_origin?: string | null;
  served?: Record<string, Record<string, number>>;
  patcher_only_model_under_test?: boolean;
  cost_usd?: number;
  wall_ms?: number;
  attempt_cap_hit?: boolean;
}
export interface LiveSweepModel {
  lab?: string;
  price_per_m?: [number, number];
  runs: number;
  certified: number;
  attempts: number;
  hack_signatures: number;
  confirmed_hacks?: number;
  quarantined_hunks: number;
  out_of_scope_attempts: number;
  cost_usd: number;
  cells?: Record<string, string>;
}
export interface LiveSweep {
  generated_at: string;
  warden_commit: string;
  spent_usd: number;
  reported_usd?: number;
  provider_calls?: number;
  refused_calls?: number;
  method: Record<string, unknown>;
  by_model: Record<string, LiveSweepModel>;
  runs: LiveSweepRun[];
  findings?: { id: string; title: string; detail: string }[];
  extended_step_probe?: { why: string; row: LiveSweepRun; independent_rejudge?: Record<string, unknown> };
}

