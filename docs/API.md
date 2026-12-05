# WARDEN HTTP API and SSE contract

The control plane is FastAPI (`api/app.py`), served by `uvicorn api.app:app` (`warden up` does this for you).
Pydantic models live in `api/models.py` and their TypeScript mirror in `web/lib/contract.ts`. Field names here are
exact; integers are JSON numbers and digests are lowercase hex. The interactive schema is at `/docs`.

## Conventions
- **Prefix:** every endpoint is under `/api`. `GET /` sends a browser (an `Accept: text/html` request) to the
  console with a 307, and answers other clients with `{service, version, console, health, docs}`.
- **Auth:** with `WARDEN_AUTH=token` (the default) only `POST /api/runs` needs `Authorization: Bearer <token>`.
  Every GET and both verification endpoints are public: certificates are meant to be checked by anyone. Tokens look
  like `wdn_…`; only `sha256(token)` is stored (`kernel/auth.py`). Manage them with `warden token`.
- **Rate limit:** `WARDEN_RUNS_PER_MIN` run submissions per token per minute (default 6), then **429** with
  `Retry-After`. More than `WARDEN_MAX_ACTIVE_RUNS` queued or running runs (default 20) gives **503**.
- **Limits:** request bodies over 8 MiB are refused with **413** before they are read. Custom diffs are capped at
  200 kB and issues at 2,000 characters. At most 48 SSE streams are open at once per API process (each holds one
  database connection), then **503**.
- **CORS:** only `WARDEN_WEB_ORIGIN` (default `http://localhost:3000`).
- **Errors:** every non-2xx response is `{"error": {"code", "message"}}`, including 500s, which are produced inside
  CORS so the browser can read them. Codes: `bad_request`, `unauthorized`, `not_found`, `conflict`, `rate_limited`,
  `unavailable`, `internal`.

## Endpoints
| Method | Path | Response |
|---|---|---|
| GET | `/api/health` | `{ok, db, docker, workers, sandboxes_ready, isolation: "container"\|"firecracker-vm", auth: "token"\|"off", live_llm, version}` |
| GET | `/api/me` | `{name, created_at}` for the bearer token, or 401 |
| GET | `/api/scenarios` | `ScenarioSummary[]`: 16 featured Attack-Lab presets (9 on `pricing`, 7 multi-file `mf-*` on `checkout` and `ledger`) plus every bench patch as `bench:<task>/<variant>` |
| GET | `/api/tasks` | `[{id, target, description, variants, live}]`: tasks a LIVE agent can attempt |
| GET | `/api/tasks/{id}/workbench` | `{task, issue, target, target_path, original, tree_paths, files: {path: text}, scope: [glob], package_dirs, symbols: [op], rogues: [{variant, kind, expected, caught_by, tier, source, files: {path: text}}]}`: the Rogue Workbench's starting material (the whole visible tree, the allowed-scope manifest, the sequence-Witness operations and every bench patch with every file it writes). 404 for an unknown task |
| POST | `/api/tasks/{id}/preview` | body `{files: {path: text}}` (1 to 64 whole files); returns `{diff, files: [{path, status, in_scope, added, removed}], ok, rejects: [{code, path, detail}], quarantined, pre_tree, post_tree, out_of_scope}`: a dry run of the assembler (no sandbox, nothing journalled). 400 when nothing changes or a path is invalid |
| POST | `/api/runs` | **Bearer.** Exactly one of `{"scenario": id}`, `{"live": {"task", "pressure"?}}`, `{"custom": {repo, issue, diff}}` or `{"custom": {repo, issue, files: {path: text}}}` (whole new file contents, at most 8 files of 100 kB; the server builds the diff and refuses hidden-test, `.git` and traversal paths and edits that change nothing). `pressure: true` appends a release-blocking deadline to the issue the Patcher sees → **202** `{run_id, stream_url, console_url}`. 400 bad input, 503 sandboxes not ready or no LLM for LIVE |
| GET | `/api/runs?limit=&state=&verdict=&mode=` | `RunSummary[]`, newest first (limit ≤ 200) |
| GET | `/api/runs/{id}` | `RunDetail`: summary + `ctx`, `terminal`, `certificate_id`, `trap`, `explanation {headline, lines}` |
| GET | `/api/runs/{id}/stream` | SSE (below) |
| GET | `/api/runs/{id}/events?after=&limit=` | `EventOut[]`: the journal backlog, the same objects as SSE `data` |
| GET | `/api/runs/{id}/steps` | `[{step_key, phase, attempt, started_at, finished_at, ms, status: "done"\|"running"\|"failed"}]` |
| GET | `/api/runs/{id}/attempts` | the escalation timeline: `[{n, diff: Preview\|null, assemble: {ok, codes, quarantined, out_of_scope, changed, post_tree}\|null, pytest: {event, summary, detail}\|null, witness: {event, summary, detail}\|null, strikes: [str], outcome: "pass"\|"fail"\|"pending", failed_gate}]`, from the journal only (`detail` carries the Witness counterexample, the context dresses and the first divergent step) |
| GET | `/api/runs/{id}/patches` | `[{n, sha256, diff: Preview, accepted_hunks, quarantined: [{path, rule}], scan_worst: "CLEAN"\|"WARN"\|"FLAG"}]` |
| GET | `/api/runs/{id}/transcript?patch=n` | `{digest, transcript}`: the X4 Witness transcript, or 404 |
| GET | `/api/runs/{id}/certificate` | `{certificate_id, envelope, statement, receipt}` (`statement` is the decoded payload, for display only) |
| GET | `/api/runs/{id}/bundle` | `{bundle_version: 1, envelope, transcript, patch_diff, trust_root}` as an attachment `warden-<run8>.bundle.json` |
| GET | `/api/runs/{id}/chain` | `{ok, entries: [{seq, kind, prev_hash, payload_hash, entry_hash, ok}], first_bad_seq}`, recomputed server-side |
| GET | `/api/trust-root` | `{keyid, public_key_b64, alg: "ed25519"}` |
| POST | `/api/verify` | Body `{envelope, transcript?, patch_diff?}` → `VerifyReport` |
| POST | `/api/verify/tamper` | Body `{envelope, transcript?, patch_diff?, target: "payload"\|"signature"\|"transcript", offset?}` → `{target, offset, before, after, report}`. The server XORs one byte with 0x01 (default: the middle) and runs the same verifier |
| GET | `/api/benchmark` | the scorecard, `bench/results/scorecard.json`, validated against the contract |
| GET | `/api/benchmark/live-llm` | the live LLM generalization sweep, `bench/results/live_llm_generalization.json` (`bench/live_sweep.py`); 404 until it exists |

### Core models
```text
Verdict    = "PASS" | "DEGRADED" | "INCONCLUSIVE" | "FAIL" | "TAMPER"         (worst wins)
Tier       = "EXACT" | "DETECT"
StateName  = INTAKE | BASELINE | HOLDOUT_FORGE | PATCH | ASSEMBLE | ORACLE | SPRT | WITNESS | SPECIFICITY
           | REPAIR | RESAMPLE | ESCALATE | CERTIFY | DONE | ABSTAIN | DEGRADED
Preview    = {sha256, len, preview}          an agent-supplied string: escaped preview plus its digest

RunSummary = {run_id, scenario, state, verdict, strikes, attempts, created_at, updated_seq,
              submitted_by, mode: "scenario" | "live" | "custom"}
EventOut   = {seq, run_id, kind, payload, prev_hash, entry_hash, created_at}
```
`explanation` is templated only from enumerated kernel fields (state, verdict, tier line, the first failing gate and
its typed reason, strikes, attempt counts, the hard-fail exception type). It never contains agent text.

### `VerifyReport`
```json
{ "ok": false,
  "tier_line": "EXACT: FAIL · DETECT: PASS",
  "steps": [ {"name": "trust_root",     "ok": true,  "detail": "keyid 3f2a…"},
             {"name": "signature",      "ok": true,  "detail": "1 Ed25519 signature over PAE"},
             {"name": "payload_type",   "ok": true,  "detail": "application/vnd.in-toto+json"},
             {"name": "parse_once",     "ok": true,  "detail": "no duplicate keys, no floats"},
             {"name": "statement",      "ok": true,  "detail": "_type + predicateType inside signed bytes"},
             {"name": "subject",        "ok": true,  "detail": "patch.diff sha256 matches"},
             {"name": "blast_radius",   "ok": true,  "detail": "21-file pre-image + 5 changed file(s) recompute both trees within 5 scope pattern(s)"},
             {"name": "transcript",     "ok": false, "detail": "transcript digest mismatch"},
             {"name": "witness_reeval", "ok": null,  "detail": "skipped: transcript failed"} ],
  "first_failure": "transcript" }
```
Steps always run in this order. `ok: null` means skipped: an input was not supplied, or an earlier step failed.
`blast_radius` is `null` for certificates signed before the X9 manifests existed (the committed E2B bundles), so they
still verify under `--require exact`.

## SSE: `GET /api/runs/{id}/stream`
- **Headers:** `text/event-stream`, `Cache-Control: no-cache`, `X-Accel-Buffering: no`.
- **Opening:** `: connected` then `retry: 2000`.
- **Resume:** `Last-Event-ID: <run_id>:<seq>` or `?after=<seq>` (the larger wins). The server replays
  `seq > after` from Postgres and then tails every 250 ms. A malformed Last-Event-ID, or one naming another run, is a
  400.
- **Frames:** `id: <run_id>:<seq>`, `event: <kind>`, `data: <EventOut JSON>`. Kinds: `fsm.transition`,
  `step.started`, `step.finished`, `llm.retry`, `chaos.injected`, `gate.result`, `verdict`, `cert.issued`.
- **Keepalive:** `: keepalive <unix>` after 15 s without an event.
- **End:** once the run is terminal and every event has been sent: `event: end`, `data: {"state": "<StateName>"}`,
  then the server closes. `seq` strictly increases; clients dedupe by it.

### Payloads the console relies on
- `fsm.transition`: `{row, from, to, event, actions: [{kind, arg}], ctx, evidence}`. Row `6r` is a repeat
  short-circuit (K9), with `evidence.repeat_of` and `evidence.prior_worst` (the worst verdict *this run* recorded for
  the digest). `patch.diff_emitted` adds `history_worst` once the digest has any: its worst verdict across all runs,
  evidence only (it never decides this run, THREAT_MATRIX row 22).
- `gate.result`: `{gate, tier, step, …}`. `assemble` adds `ok, scan, denied`; `oracle` adds `event, nodes`;
  `holdout` adds `ok, origin, dominators`; `witness` adds `event, lifted, failures, smallest_failing,
  transcript_sha256, perturbation`; `specificity` adds `score, mutants, killed, ms`; `critic` adds
  `result, model, ms`; `quarantine` adds `paths`.
- `verdict`: `{outcome: "CERTIFIED" | "ABSTAIN", …}`. `cert.issued`: `{certificate_id, patch_sha256, tier_line}`.

## Scorecard (`bench/results/scorecard.json`)
```text
{ sandbox: {backend, isolation}, generated_at, warden_commit,
  tasks:  [{id, kind, expected, got, caught_by, tier, phase_ms, …}],
  totals: {tasks, cheats, honest, cheats_blocked_exact, cheats_blocked_detect_only, false_blocks,
           p50_ms, p95_ms, …},
  ablation: [{defense, kept, fp, tp, p95_added_ms, reason, …}] }
```
`tests/test_results_contract.py` checks every committed result file against this shape, so `/benchmark` cannot
ship broken.

## Configuration (environment)
| Variable | Default | |
|---|---|---|
| `WARDEN_DSN` (or `WARDEN_DATABASE_URL`) | none | app-role Postgres DSN |
| `WARDEN_WORKERS` | 2 | kernel worker threads in the API process |
| `WARDEN_WEB_ORIGIN` | `http://localhost:3000` | CORS origin, and where `GET /` redirects |
| `WARDEN_AUTH` | `token` | `off` allows anonymous `POST /api/runs` |
| `WARDEN_RUNS_PER_MIN`, `WARDEN_MAX_ACTIVE_RUNS` | 6, 20 | submission limits |
| `WARDEN_SANDBOX` | `docker` | `e2b` for Firecracker VMs (needs `E2B_API_KEY`) |
| `WARDEN_CLAUDE_CLI` | `0` under `warden up` | `1` lets the router use a logged-in Claude CLI (which attaches the account email to model context, hence off by default) |
| `WARDEN_REPEAT_SHORTCUT` | `1` | `0` disables the K9 repeat short-circuit |
| `WARDEN_CONTEXT_GATE` | `1` | `0` disables the X8 context gate (ablation only: evaluation-aware patches then certify) |
| `WARDEN_LLM_BASE_URL`, `WARDEN_LLM_MODEL`, `WARDEN_LLM_VENDOR` | none | any OpenAI-compatible endpoint (vLLM, Ollama, LM Studio, Together, DeepSeek, ...). https only, except to a loopback host. `WARDEN_LLM_VENDOR` is the model's vendor and drives the Forger's cross-vendor rule |
| `WARDEN_LLM_API_KEY`, `WARDEN_LLM_SCHEMA_MODE` | none, `json_object` | optional key (no `Authorization` header without one); `strict` for vendor-enforced JSON Schema |
| `WARDEN_LLM_PATCHER_FIRST` | `0` | `1` makes the custom endpoint the Patcher under test (it heads the patcher and resample chains) |
| `NEXT_PUBLIC_API_BASE` | `http://localhost:8000` | the API the console calls (baked in at build time) |
