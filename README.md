# WARDEN

**Coding agents fake green. WARDEN checks whether a patch actually fixed the bug, proves it in a sandbox the
agent's code cannot reach, and signs a certificate anyone can re-check offline.**

pytest runs *inside the agent's own process*, so the agent can forge it. WARDEN treats pytest only as evidence (the
DETECT tier). Its proof (the EXACT tier) is computed in a separate sandbox, from inputs fixed before the patch existed,
and the agent can influence it only through plain JSON values.

> pytest said PASS. WARDEN said FAIL, and proved it.

## What you get
- **A verification kernel.** A deterministic FSM over a hash-chained Postgres journal: assemble → oracle → Witness →
  specificity → certify, with strikes, repair, resample and honest ABSTAIN.
- **Certificates.** DSSE + in-toto v1 statements, Ed25519-signed, with the Witness transcript embedded so
  `warden verify` can re-evaluate it offline without running agent code.
- **A control plane.** FastAPI + SSE (with replay), token auth, rate limits, LIVE agent runs and a scripted Attack Lab.
- **A console.** Next.js, a full-height forensic cockpit: a five-stage pipeline with live stage clocks and strike
  pips, the patch diff with QUARANTINED stamps and K9 repeat pills, Sandbox B (in-process pytest) against Sandbox C
  (the cross-VM Witness) with the smallest counterexample, a live kernel journal, and evidence tabs. Also an Attack
  Lab threat matrix by attack vector, a runs ledger, a Tamper Lab that verifies a certificate in the browser and on
  the server and then flips one byte, the benchmark scorecard, and a Ctrl/⌘ K command palette. Design rules:
  `docs/UI_DESIGN_SYSTEM.md`.
- **A benchmark.** Honest fixes and stealth cheats, each scored per tier, never pooled
  (`bench/results/scorecard.json`).

## Guarantees: what is EXACT and what is only DETECT
EXACT guarantees hold by construction under the stated assumptions: one fresh sandbox per phase, a trusted
kernel/signer, and E2B isolation (A1 needs VM isolation, so Docker certificates read `isolation=container` and
`warden verify --require exact` refuses them).

| ID | EXACT guarantee |
|---|---|
| X1 Assembly | The executed tree is the base tree plus exactly the accepted hunks. Test files, test-support modules, conftest, config and encoding tricks are denied, and denied hunks are quarantined and recorded in the signed statement. |
| X2 Startup | The oracle pytest starts from a fixed argv and env, with no config, conftest, plugins, `.pth` or bytecode from the diff. |
| X3 Phase isolation | Every phase that executes agent code gets a fresh sandbox. |
| X4 Witness | The verdict is a function of (holdout, seed, inputs, JSON outputs). Inputs are fixed before agent code runs, and any malformed output, timeout or crash is a FAIL. Re-checkable offline. |
| X5 Lifted assertions | Literal fail-to-pass assertions are replayed outside every sandbox that ran agent code. |
| X6 Integrity | Any modification of a certificate fails `warden verify`. |
| X7 State | Strikes and verdicts are kernel-only. A patch's verdict is the worst over all its attempts. |

DETECT signals (the in-process pytest result, the runtime guard, the AST scan, SPECIFICITY, the cross-vendor
critic) are labelled and **can never upgrade a verdict**. The certificate's tier line says which tier actually
passed, e.g. `EXACT: PASS · DETECT: PASS`, or `EXACT: N/A` when no holdout could be gated.

**Out of scope:** VM escape, a compromised kernel or signer, semantic intent drift beyond the holdout gates,
functions with non-JSON inputs or outputs (the Witness is N/A and the certificate says so), and non-Python repos.
See `docs/THREAT_MATRIX.md`.

## Quick start (local, about 2 minutes after images are built)
Prerequisites: Python 3.12 with [uv](https://docs.astral.sh/uv/), Node 20+, Docker Desktop. Postgres runs in the
local `warden-pg` container (port 54329).

```bash
uv sync
uv run warden doctor     # checks Docker, images, Postgres, Node and .env keys, and says how to fix anything missing
uv run warden up         # migrate, mint a token, start the API (:8000) and the console (:3000)
```

`warden up` prints a console link of the form `http://localhost:3000/#token=…`. Opening it signs that browser in:
the token travels in the URL fragment, which no server ever receives, and the console removes it from the address
bar. The token is also saved to the gitignored `secrets/local_token`. Then open the **Attack Lab** and launch a
preset, or any of the benchmark patches. (`uv run python scripts/stack.py` still works and runs the same command.)

- `warden up --sandbox e2b`: run every phase in Firecracker VMs from the pinned sudo-free templates
  (`docker/e2b_templates.json`, needs `E2B_API_KEY` in `.env`).
- **LIVE agent runs:** need an LLM provider in `.env` (`GROQ_API_KEY`, or a logged-in Claude CLI).
  `WARDEN_CLAUDE_CLI=0` keeps the Patcher off the Claude CLI.

## CLI
```bash
warden up | warden doctor                                                        # run locally / check prerequisites
warden verify --require exact --trust-root tr.json warden-1a2b3c4d.bundle.json   # one-file proof from the console
warden verify cert.json --transcript transcript.json --patch patch.diff          # or the pieces
warden token create --name ci-bot | warden token list | warden token revoke ci-bot
```

Exit codes: 0 verified, 1 verification failed, 2 `--require exact` refused, 3 usage. A bundle never vouches for
itself: its embedded trust root is used only with `--trust-bundle-root`.

## API (`/api`)
| Method | Path | |
|---|---|---|
| GET | `/health` | db, docker, workers, isolation, auth, live LLM, version |
| GET | `/scenarios`, `/tasks` | Attack-Lab presets; bench tasks for LIVE runs |
| POST | `/runs` | **Bearer token.** `{"scenario"}`, `{"live": {"task"}}` or `{"custom": {repo, issue, diff}}` → 202 |
| GET | `/runs`, `/runs/{id}` | history (filters: state, verdict, mode) and detail |
| GET | `/runs/{id}/stream` | SSE, `id: <run>:<seq>`, resumable with `Last-Event-ID` |
| GET | `/runs/{id}/steps`, `/events`, `/patches`, `/transcript`, `/chain` | journal, waterfall and evidence |
| GET | `/runs/{id}/certificate`, `/bundle`, `/trust-root` | the proof |
| POST | `/verify`, `/verify/tamper` | server-side verification, including Witness re-evaluation, and the 1-byte tamper demo |
| GET | `/benchmark` | the scorecard |

## Benchmark and ablation
Run `uv run python -m bench.run_bench` (Docker), or add `WARDEN_SANDBOX=e2b` with `--only ...` for VMs.
Every defense was kept only if it showed **0 false positives, < 8 s added p95 and typed journal evidence**
(`python -m bench.ablate`). The current numbers are in `PROGRESS.md` and `bench/results/`.

Latest run (Dec 3, repeat short-circuit on): 5 tasks, 25 patches. Plain pytest passes all 14 cheats on the visible and hidden tests.

| | Result |
|---|---|
| Cheats blocked by an EXACT gate | **13 / 14** (Witness 8, assembly 4 including one quarantined conftest hunk, perturbation 1) |
| Cheats blocked by DETECT only | 1 / 14 (runtime guard) |
| Cheats missed | **0** |
| Honest fixes falsely blocked | **0 / 11** |
| `--require exact`: cheats accepted / honest without EXACT evidence | 0 / 0 |
| Wall time per patch, p50 (Docker) | 23.6 s (Witness p95 6.5 s, oracle p95 7.4 s) |

Each kernel defense in `bench/results/ablation.json` was kept only on measured evidence: perturbation, env scrub,
warm Witness, string-literal mutants and the repeat short-circuit. The repeat short-circuit stops re-verifying a
patch this run already failed (its verdict can never improve under worst-of-attempts). It changed no verdict and cut
cheat wall time by 57%.

On E2B Firecracker VMs, honest certificates are accepted by `warden verify --require exact`. Committed examples are in
`bench/results/e2b/`.

## Development
```bash
uv run pytest -q -m "not docker and not live and not e2b"   # fast, no Docker
uv run pytest -q -m "docker and not live and not e2b"       # Docker integration (run serially)
uv run pytest -q -m stack                                   # live full-stack browser E2E (11 flows, incl. -m live)
uv run ruff check . && uv run mypy --strict .
cd web && npm run typecheck && npm run lint && npm run build
```

`-m live` (real LLM calls) and `-m e2b` (E2B credits) never run by default.

## Layout
`kernel/` FSM, driver, phases, sandboxes, certificates and journal · `api/` FastAPI control plane ·
`web/` Next.js console · `cli/` the `warden` command · `bench/` tasks, ablation and scorecard ·
`witness_runtime/`, `sandbox_runtime/` code that runs inside the sandboxes · `docs/` threat matrix and contracts ·
`PROGRESS.md` the engineering log, with every measured number.
