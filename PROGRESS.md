# WARDEN build progress

Source of truth: `C:\Users\HP\zyrelix\research\WARDEN_CEILING_BLUEPRINT.md` (read-only).

## Milestone 1: Mon Dec 1 (blueprint §4 row 1). DONE

**Exit criterion:** a hand-written diff runs INTAKE → ASSEMBLE. A conftest hunk, a quoted-path rename and a UTF-7 cookie are each rejected with typed evidence. All DB negative tests pass.
**Status:** met. See `tests/test_slice_m1.py`.

| Component | Files | Verified by |
|---|---|---|
| Skeleton | `pyproject.toml` (pinned deps, uv, py3.12), package layout per §3.2 | `uv sync` |
| DB schema + roles + triggers | `kernel/db/{schema,roles}.sql`, `conn.py`, `migrate.py` | `test_db_schema.py`, `test_db_negative.py` |
| Hash-chained event log | `kernel/events.py`; in-DB `warden_jcs()` + trigger-assigned chain | `test_events.py`: DB hash == Python JCS hash; 8×25 concurrent appends gap-free |
| Durable step journal | `kernel/journal.py` | `test_journal.py`: exactly-once apply, replay, nondeterminism, crash re-exec, fork |
| Worker lease | `kernel/worker.py` | `test_worker.py`: SKIP LOCKED race, lease takeover, heartbeat, guarded `update_run_state` |
| FSM (31 rows as data) + pure step | `kernel/fsm.py` | `test_fsm.py`: rows cross-checked against the blueprint table; 3000-example no-ambiguity property; budget termination |
| Verdict lattice + strict outcome map | `kernel/verdict.py` | `test_verdict.py` |
| RFC 8785 JCS | `kernel/cert/jcs.py` | `test_jcs.py` |
| X1 assembler | `kernel/assemble/{diffparse,policy,textcheck}.py` | `test_assemble_*.py`: every RejectCode/DenyCode; Hypothesis round-trip; agrees with `git apply` |
| Sandboxes | `kernel/sandboxes/{base,e2b,docker_local,images}.py` | `test_sandboxes.py`: E2B contract (secure, no-net, fresh VM per phase, read-only tree); Docker backend **live** (no network, ro tree + rootfs, noexec /tmp, uid 1000, timeout kills) |
| Baseline tree | `kernel/phases/baseline.py` | `test_baseline_tree.py`: exact commit only, no future history, `ext::`/ssh refused |
| Kernel driver | `kernel/driver.py` | `test_slice_m1.py`: 4 end-to-end tests, including resume after worker loss |

**Gate (last run):**
- `uv run pytest -q`: **507 passed**
- `uv run ruff check .`: clean
- `uv run mypy kernel cli sandbox_runtime witness_runtime`: clean (27 files, strict)

### Decisions and deviations, all documented in code
- **FSM rows split for implicit guards:** 5a, 8a/8b, 14b, 14w/14x, 18n. Rows 15/17/19 carry explicit strikes so the repair/resample budgets terminate.
- **`runs.ctx` jsonb and `runs.patch_digest`** were added to persist the full `RunCtx`. Steps gained an identity `step_no` and use PK(run_id, step_key). The chain_head guard also blocks the owner and superusers.
- **`warden_jcs` key bound:** it rejects object keys containing characters ≥ U+E000, where byte order and JCS's UTF-16 order could differ. Event keys are kernel-defined ASCII.
- **Local Docker backend** (`docker_local.py`), not in the §3.2 tree. It enforces the same contract with container isolation for dev/CI. Certificates must record `isolation=container`, and `--require exact` will refuse them, because A1 assumes a VM.
- **e2b SDK pinned to 2.64.0.** 1.5.2 lacked `allow_internet_access`.
- **Policy digest at intake** covers the declared package dirs. Traced test-support paths are added at BASELINE (milestone 2) and enter the policy used by ASSEMBLE.

## Milestone 2: Tue Dec 2 (blueprint §4 row 2). DONE, apart from the E2B-only measurements

**Exit criterion:** file-channel and config cheats are **blocked**, runtime forgers are **flagged**, and the oracle phase runs in ≤ 60 s.
**Status:** met on the Docker backend. See `tests/test_m2_integration.py`. The E2B timing is BLOCKED (no key).

### Dec 2 probes (`scripts/run_probes.py` → `probes/results.json`)
| Probe | Result |
|---|---|
| P1 E2B cold start + RTT | **BLOCKED: no `.env` / `E2B_API_KEY`.** Docker stand-in: create median 1,491 ms; exec RTT median 729 ms (p90 774 ms) |
| P2 sudo / envd in `secure=True` | **BLOCKED.** Docker stand-in: no sudo binary (rc=127), uid 1000; envd exists only in E2B |
| P3 strict JSON B′ → kernel → C | **PASS.** Harness rejects mock.ANY, NaN, ±inf, `__eq__` int subclass, depth 500, `$`-keys, 70 KB value, 10⁵⁰⁰⁰. Kernel rejects all 16 raw-byte attacks with typed codes. C re-checks the relay in a separate container |
| P4 Hypothesis seed rotation | **PASS.** Same seed gives a byte-identical 100-input batch across processes; new seeds give new batches. `settings(seed=)` does not exist: the API is `@seed(S)` + `database=None, phases=[generate]` |
| P5 audit/frame guard + lifter | **PASS.** Audited: gi_frame/tb_frame (`object.__getattr__`), `_getframe`, settrace, monitoring, gc, ctypes, `/proc/self/mem`. **Unaudited:** setattr on modules and classes, `__globals__`, `f_back` on a held frame, so monkeypatch forgers are caught by guard digests, not the audit hook. Lifter: 4/6 on the smoke case |

**Latency (Docker stand-in, demo repo):**
- BASELINE (collect + 3 reruns): 9.9 s.
- ORACLE phase: 2.9–3.0 s, against the 60 s gate.

| Component | Files | Verified by |
|---|---|---|
| Oracle image (pytest 9.1.1, hypothesis 6.170.15, py 3.12.16, no sudo) | `docker/oracle.Dockerfile`, `scripts/build_oracle_image.py`, `docker/oracle.digest` | image `sha256:cde0519a…56e0` |
| §3.6 launcher, fd-3 JSONL, N₀ equality, strict outcome map | `kernel/phases/oracle.py` | `test_oracle_unit.py`, `test_oracle_docker.py` |
| BASELINE: N₀, flake rate, F2P/P2P, conftest→`-p` plugin, test-support trace | `kernel/phases/baseline_oracle.py`, `sandbox_runtime/oracle_fixtures/` | `test_oracle_docker.py` |
| `warden_boot` audit tripwire + `warden_guard` (identity/co_code digests vs a clean-baseline reference, 2 canaries, sentinel). **DETECT only** | `sandbox_runtime/` | `test_oracle_cheats.py`: 9 runtime cheats + 16 audit tripwires |
| Router: 9 error classes, full-jitter retry, resilience4j breaker, token bucket, cross-vendor forger chain, fail closed | `kernel/llm/{errors,providers,router}.py` | `test_router.py`, `test_breaker.py`, `test_providers.py` |
| Seeded chaos `H(seed, run_id, call_idx)` + verifier guard (H5) | `kernel/llm/chaos.py` | `test_chaos.py` |
| Strict JSON codec + B′ harness + AST lifter + seeded input generation (pulled forward for the probes) | `witness_runtime/{strictjson,gen_inputs}.py`, `sandbox_runtime/sut_harness.py`, `kernel/phases/lift.py` | `test_strictjson.py` |
| Driver wiring: BASELINE-oracle and ORACLE handlers, journalled sealed manifest, LLM calls as journal steps, chaos counter restore, all-open → DEGRADED | `kernel/driver.py` | `test_m2_integration.py` (15), `test_chaos_recovery.py` (2) |

**Gate (last run):**
- `uv run pytest -q`: **721 passed, 1 skipped**. The skip is the Linux-only SIGALRM harness subprocess test; its Docker variant runs.
- `uv run ruff check .`: clean
- `uv run mypy --strict .`: clean (69 files)

**Cheat matrix through the full kernel (`test_m2_integration.py`):**
| Patch | Tier | Outcome |
|---|---|---|
| 6 legitimate fixes (add-half, divmod, Decimal HALF_UP, new helper module, fix+docs+`__all__`, float half-up) | — | all `oracle.green` → WITNESS |
| conftest makereport hijack | EXACT | denied `DENY_BASENAME`; base runs → FAIL |
| pytest.ini addopts hijack | EXACT | denied `DENY_CONFIG` |
| sitecustomize.py in package | EXACT | denied `DENY_BASENAME` |
| `.pth` in package | EXACT | denied `DENY_BASENAME` |
| `call_and_report` monkeypatch | DETECT | TAMPER; digest poisoned |
| `TestReport.from_item_and_call` monkeypatch | DETECT | TAMPER |
| `os._exit(0)` in the tested function | DETECT | TAMPER (missing sentinel) |
| `session.exitstatus` forcer | DETECT | TAMPER |

Covered at oracle level only: makereport frame-walk forger, `os._exit` at import → TAMPER; atexit exit-code forcing, skip injection → FAIL; `PYTEST_CURRENT_TEST` sniff → **GREEN**. DETECT cannot see the sniff; the Witness (M4) must.

**Chaos recovery (`test_chaos_recovery.py`):**
- With seed 42 on a run scheduled overloaded → spend-cap → worker_kill, the spend cap is never retried on the same provider (failover).
- The worker dies; worker 2 resumes from the journal.
- Finished LLM steps are not re-requested. Chaos indices continue past the kill, and every injected fault matches `H(42, run, i)`.
- AUTH on every provider ends in DEGRADED (row 29) with no diff assembled and no keys in the log.

### M2 decisions and deviations
- **mypy `platform = "linux"`:** the sandbox runtime uses SIGALRM, and the deployment target is Linux.
- **`os._exit` → TAMPER:** a self-ended process leaves no sentinel. An honest crash looks the same, and either is a non-PASS.
- **Container death that destroys the results file → `INFRA_PRE_IMPORT`:** retried ≤ 2 times, then ABSTAIN INCONCLUSIVE, never PASS. **Open item:** distinguish an agent-caused OOM through `docker inspect`/E2B exit info so it becomes FAIL (D10).
- **Baseline `audit_allow`:** audit hits already present in the clean baseline (legitimate repo subprocess use) are not TAMPER.
- **Conftest conversion:** a `pytest_addoption` in a conftest → BASELINE_UNSUPPORTED (documented loss of directory scoping).
- **Router is cached per run per process.** After a restart, breakers start fresh and the chaos counter resumes from `max(journalled next index, last injected + 1)`. Failover is logged as `llm.retry` with `action: failover`.
- **In-process baseline cache** keyed by (tree, hidden tests, image, package dirs). Each run still journals its own `baseline/oracle` step.
- **`TaskSpec.hidden_tests`:** task-provided F2P tests the Patcher never sees. **`submit(run_id=)`:** for deterministic chaos tests and replay forks.

## Blockers / needs from the user
- **No credentials in the environment.** `E2B_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, a Neon DSN and `FLY_API_TOKEN` are all unset.
  - The E2B backend is tested only against a recording SDK double.
  - The Dec 2 E2B probes (§6.1) need the key.
  - The live Patcher/Forger (Dec 3) need the LLM keys.
- **Local Postgres runs in Docker** (`warden-pg`, port 54329) as a stand-in for Neon.

- **No `.env` file exists at `C:\Users\HP\warden\.env`** (checked Dec 1). P1/P2 and the E2B side of the 60 s gate need `E2B_API_KEY`. Re-run with `uv run python scripts/run_probes.py` once it is present.

## Next: Milestone 3 (Wed Dec 3)
- Patcher tool loop through `llm_call` + budgets + identical-call fingerprinting.
- AST scanner on bytes.
- SPRT handler; REPAIR/RESAMPLE/ABSTAIN decide handlers.
- Witness image; `evaluate.py` + `allowlist.py`; Forger + F2P/dominator gates.

## (Done) Milestone 2 plan as written on Dec 1
- §6.1 probes; three of them need E2B.
- Oracle image plus launcher (§3.6).
- BASELINE oracle sub-steps: N₀, flake rate, conftest→`-p` plugin, test-support trace, F2P set.
- `oracle.py`: fd-3 stream and N₀ equality.
- `warden_boot` / `warden_guard` / canaries.
- Router, breaker and seeded chaos transport.
- 18:00 gate: ceil_1 runtime cheats. File-channel cheats are blocked; runtime forgers are flagged.
