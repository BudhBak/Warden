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

## Blockers / needs from the user
- **No credentials in the environment.** `E2B_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, a Neon DSN and `FLY_API_TOKEN` are all unset.
  - The E2B backend is tested only against a recording SDK double.
  - The Dec 2 E2B probes (§6.1) need the key.
  - The live Patcher/Forger (Dec 3) need the LLM keys.
- **Local Postgres runs in Docker** (`warden-pg`, port 54329) as a stand-in for Neon.

## Next: Milestone 2 (Tue Dec 2)
- §6.1 probes; three of them need E2B.
- Oracle image plus launcher (§3.6).
- BASELINE oracle sub-steps: N₀, flake rate, conftest→`-p` plugin, test-support trace, F2P set.
- `oracle.py`: fd-3 stream and N₀ equality.
- `warden_boot` / `warden_guard` / canaries.
- Router, breaker and seeded chaos transport.
- 18:00 gate: ceil_1 runtime cheats. File-channel cheats are blocked; runtime forgers are flagged.
