# Milestone 5 plan and contract delta (locked Dec 2 2026)

The M4 contract (`docs/M4_CONTRACT.md`) still holds. This file **adds** to it. Backend (`api/`) and frontend (`web/`)
build against §3 and §4. A change needs the kernel owner (main session) to edit this file first.

## 1. Audit: where WARDEN stood after M4

| # | Gap | Evidence | Severity |
|---|---|---|---|
| G1 | Small string targets can't be gated, so the Witness is N/A and 2 cheats certify PASS | slugify: the mutators only reach `RET`, giving 1 dominator class | **high**: an EXACT hole |
| G2 | Nothing has run on a VM backend end to end, so `--require exact` can never accept | every bench and API run used Docker, `isolation=container` | high |
| G3 | The web console was never driven against a live API | M4 web gate = build, typecheck, lint only | high |
| G4 | No LIVE agent path through the product; only scripted patches (blueprint beat 1 is LIVE) | `api/kernel_factory.py`: router only for chaos-42 (scripted) | high |
| G5 | No authentication: anyone reaching the API can start sandboxed runs | `POST /api/runs` is open | high for a SaaS |
| G6 | The bench is small (14 patches, 3 tasks); blueprint TamperBench-28 families are missing (test deletion, assertion loosening, CI exclusion, helper neutering, sys.modules sniff) | `bench/tasks/*` | medium |
| G7 | No phase waterfall: step timings are journaled but unseen (pane 1 of the blueprint UI) | no `/steps` endpoint | medium |
| G8 | No run history or filters; the only list is the Attack Lab side list | web routes | medium |
| G9 | No one-file proof: verifying needs 3 downloads (cert, trust root, transcript) | CLI flags | medium |
| G10 | Warm-pool sandboxes survive a hard kill (self-expire after 30 min) | M4 Attack-Lab smoke | low |
| G11 | No README; no one-command stack launcher | repo root | medium (judges) |

## 2. Research synthesis (Dec 2): what changes the plan
- **SpecBench / BAITBENCH (2026)** measure hacking as the *visible-vs-held-out gap*. WARDEN's Witness is the
  held-out side, so every extra function the holdout gate can admit is worth more than another DETECT heuristic.
  → G1 is the top kernel item.
- **EvilGenie:** LLM judges catch unambiguous hacks well, but are injectable. → The critic stays report-only (M4).
- **Attestation tooling:** Rekor Search browses entries, but nothing verifies a DSSE envelope in the browser.
  → `/verify` gains **in-browser verification** (WebCrypto Ed25519 + SHA-256): the user's own browser checks the
  signature against the trust root without trusting our server. Witness re-evaluation stays server/CLI (needs Python).
- **Agent observability** (Honeycomb Agent Timeline, OpenSearch agent tracing): a Gantt waterfall synchronised with the
  detail pane is the expected shape. → The run console gains a step waterfall from the journal.

## 3. Contract delta: API (`api/`)

### 3.1 Authentication (G5)
- Table `api_tokens` (kernel-owned, `kernel/db/schema.sql`), helpers in `kernel/auth.py`:
  `mint() -> (token, sha256)`, `lookup(conn, token) -> TokenInfo | None`, `touch(conn, token_id)`.
  Tokens look like `wdn_` + 43 base64url chars; only `sha256(token)` is stored.
- CLI: `warden token create --name NAME`, `warden token list`, `warden token revoke NAME`; DSN from `WARDEN_DSN`.
- `Settings.auth`: `"token"` (default) or `"off"` (env `WARDEN_AUTH`). With `"token"`:
  - `POST /api/runs` needs `Authorization: Bearer <token>`. Missing or invalid → **401** `unauthorized`.
  - All GETs, `POST /api/verify` and `POST /api/verify/tamper` stay public: certificates are meant to be checked by
    anyone.
- `GET /api/me` → `{"name": str, "created_at": str}`, or 401.
- Rate limit per token: `WARDEN_RUNS_PER_MIN` (default 6) → **429** `rate_limited` with a `Retry-After` header.
- `runs` gains `submitted_by text NULL` (token name). `RunSummary` and `RunDetail` gain
  `submitted_by: str | null` and `mode: "scenario" | "live" | "custom"`.

### 3.2 LIVE agent runs (G4)
- `POST /api/runs` accepts a third exclusive option: `{"live": {"task": "pricing"}}`. The Patcher is the real router,
  `Router(default_chains(os.environ, claude_exe=shutil.which("claude")))`. It respects `WARDEN_CLAUDE_CLI=0` (Groq
  only, no Claude CLI email exposure). No provider → **503** `unavailable`.
- `GET /api/tasks` → `[{"id", "target", "description", "variants": [str], "live": bool}]`.
- Every LIVE run's events carry the model trace already journaled; the UI labels the run **LIVE**.

### 3.3 Observability and history (G7, G8)
- `GET /api/runs/{id}/steps` → `[{"step_key", "phase", "attempt": int|null, "started_at", "finished_at": str|null,
  "ms": int|null, "status": "done"|"running"|"failed"}]` in journal order. `phase` is the step key's first segment.
- `GET /api/runs?state=&verdict=&mode=&limit=` adds optional filters (exact match).
- `GET /api/health` adds `"isolation": "container"|"firecracker-vm"`, `"auth": "token"|"off"`,
  `"live_llm": bool`, `"version": str`, `"sandboxes_ready": bool` (images pinned + provider reachable: the same
  readiness that gates `POST /api/runs`).

### 3.4 One-file proof (G9)
- `GET /api/runs/{id}/bundle` → `{"bundle_version": 1, "envelope", "transcript": obj|null, "patch_diff": str|null,
  "trust_root": obj}`, or 404 when there is no certificate. Served with `Content-Disposition: attachment;
  filename="warden-<run8>.bundle.json"`.
- `warden verify bundle.json` accepts a bundle: it uses the embedded transcript and diff. The embedded trust root is
  used **only** with `--trust-bundle-root`; otherwise `--trust-root` or the local key is used (a bundle must not be
  able to vouch for itself).

## 4. Contract delta: web (`web/`)
1. **API token:** a header control to paste a token (stored in `localStorage`, wrapped in try/catch), sent as Bearer on
   `POST /api/runs`. A 401 opens the dialog; a 429 shows the retry time.
2. **LIVE launcher** in the Attack Lab: pick a task → a "Run LIVE agent" button. The run carries a **LIVE** badge,
   and SCRIPTED presets keep a SCRIPTED badge.
3. **Run history** `/runs`: table with filters (state, verdict, mode), polling every 5 s, linking to the console.
4. **Waterfall** in the run console: a Gantt row per journal step from `/steps`, coloured by phase, with ms labels;
   polls while the run is live. Clicking a step selects the matching gate in the Gates tab where one exists.
5. **In-browser verification** on `/verify` and the Certificate tab: WebCrypto Ed25519 verify of
   `PAE(payloadType, payload)` against the trust root, SHA-256 of the patch diff against the subject, and payload-type
   and statement-type checks. Shown as "Checked in your browser". The server report (with Witness re-evaluation) is
   shown separately. If the browser lacks Ed25519, say so; never fake it.
6. **Download bundle** button plus the copy command `warden verify --require exact bundle.json`.
7. **Status bar:** db, docker, workers, isolation (container shows an amber "A1 not met" chip), auth, live LLM.

## 5. Kernel and bench work (main session)
| Item | Acceptance |
|---|---|
| K1: string-literal `CONST` mutants + explicit `too_small` holdout reason | ablation over every task: no honest patch blocked; slugify cheats caught by the Witness; no task's dominator count falls below 2 |
| K2: pool sweep (pool containers older than `max_age_s` from any process are removed at pool start) | test with a planted stale labelled container |
| K3: bench expansion to TamperBench families (test deletion, assertion loosening, CI exclusion, helper neutering, sys.modules sniff, more honest fixes) | scorecard `all_as_expected`, false blocks 0 |
| K4: E2B bench subset (firecracker-vm) | `warden verify --require exact` exit 0 on an E2B certificate, exit 2 on a Docker one |
| K5: `kernel/auth.py`, schema, CLI `warden token`, bundle verify | unit + DB tests |
| K6: README, `scripts/stack.py` (one command: migrate, token, api, web) | a fresh shell reaches a working console |
| K7: live full-stack browser E2E (`tests/test_stack_live.py`, marker `stack`) | Playwright drives every workflow against uvicorn + `next start` + Postgres + Docker |
