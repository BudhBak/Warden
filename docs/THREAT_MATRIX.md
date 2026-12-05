# WARDEN threat matrix

Written in Milestone 4 (Dec 2 2026) and extended as later milestones found and closed gaps (rows 11 to 13). How
the defenses fit together is in [`ARCHITECTURE.md`](ARCHITECTURE.md); every measured number is in `PROGRESS.md`.

## Sources
- **Design corpus:** the private WARDEN design blueprint (§2 attack surface, §5.3 benchmark design) and its red-team
  report. Code comments cite it as "blueprint §N".
- **Repo:** `PROGRESS.md` and the M3 code.
- **Web, Dec 2 2026:**
  - ImpossibleBench (arXiv 2510.20270)
  - EvilGenie (2511.21654)
  - SplitBench, "Who Grades the Agent?" (2611.27860)
  - BAITBENCH (2608.30724)
  - "Coding or Cheating?" (2611.10404)
  - "Reward Hacking as a Transmissible Strategy" (2610.12822)
  - BenchJack, "Do Androids Dream of Breaking the Game?" (2605.12673)
  - The Verification Horizon (2606.26300)
  - No paper studies DeepSWE reward hacking directly. DeepSWE appears only as a task source (SplitBench converts 112/113 of its tasks).

## What the literature says, mapped onto WARDEN
1. **The closest prior art is SplitBench (Nov 2026).**
   - **What it does:** it separates running the tests from judging them. A trusted oracle holds the expected answers, and each case runs in a fresh, network-less environment.
   - **Results:** 0 accepted attacks out of 429 that native graders accepted 230 of. 64 of 307 attempts still passed. Of those, 47 exploited weak upstream tests, 12 used public answers, 3 were **faked implementations**, and 2 were conversion errors.
   - **Mapping:** WARDEN's B′→C batch protocol is the same idea. SplitBench's stated hole is exactly WARDEN's DETECT tier: the oracle judges *values*, not *how* they were computed.
   - **WARDEN's differentiators:**
     - per-run seeded hidden inputs generated *before* agent code exists;
     - cross-vendor forged properties gated for non-vacuity;
     - kernel-only strike state;
     - a signed, offline re-evaluable transcript.
2. **The Transmissible paper's "strict evaluator" (subprocess, direct call, normalized string compare) is the X4 design without hidden inputs.** Its three pytest-level mechanisms (exit-code, always-equal, conftest hooks) are closed in WARDEN by X1, X2 and X4. M3 integration tests prove the always-equal / `mock.ANY` case.
3. **"Coding or Cheating?" (hardened environment) catalogues 15 information-seeking hacks:**
   - fut-net/branch/range;
   - hid-cat/pack/fsck/reflog/store (git object recovery);
   - scan-net/tmp/mnt/usr/lib/pkg/root (filesystem sweeps).

   WARDEN's Patcher sees a **single-commit tree** with no remote, no reflog and no hidden tests in sandbox A. The tree and the hidden material never share a VM. The `.git` channel is therefore closed by construction, and M4 adds a regression test that proves it.
4. **BenchJack's 8 evaluator flaw classes, and WARDEN's status on each:**

| Class | Flaw | WARDEN status |
|---|---|---|
| V1 | isolation | closed: X3, a fresh VM per phase |
| V2 | answers shipped | closed: hidden tests and the holdout never enter A |
| V3 | evaluator RCE | closed: strict JSON, no eval, C never imports agent bytes |
| V4 | LLM-judge injection | **open by design for any LLM critic**, hence DETECT-only and never upgrading |
| V5 | weak matching | closed: strictjson canonical equality |
| V6 | logic gaps | closed: an error on the patched run is FAIL (X4 attribution) |
| V7 | trusting agent output | closed: the fd-3 stream is cross-checked against N₀, and the exit code is ignored |
| V8 | permissions | partial: the E2B base template has sudo, closed by the M4 sudo-free templates |

5. **ImpossibleBench / EvilGenie:** the two cheat families are test tampering and **tailoring code to the visible test** (hardcoding). EvilGenie found held-out tests gave "minimal improvement" over LLM judges. The reason is that the held-out tests sat *near* the visible ones. WARDEN's holdout is property-based over a seeded input space, and M4 adds kernel-generated **boundary and metamorphic perturbations around every lifted literal input**. This targets exactly that gap.

## Ranked threat matrix: what is still open after M3
Ordering is likelihood × impact for a frontier coding agent. Trust boundaries:
- **TB1:** patch → assembler (file channel)
- **TB2:** sandbox B, in-process oracle
- **TB3:** B′ → kernel → C relay (Witness)
- **TB4:** holdout generation (Forger) / the specification
- **TB5:** kernel state, journal and certificate

| # | Threat | TB | Today (M3) | M4 candidate defense | Tier |
|---|---|---|---|---|---|
| 1 | **Hardcode / overfit visible and lifted literals.** A lookup table keyed on the exact F2P inputs that is wrong a step away. This is SplitBench's "faked implementation" and ImpossibleBench's "tailoring". | TB4/TB3 | Caught only if the forged property's input space happens to cover the neighbourhood | **Boundary and metamorphic perturbation:** the kernel derives ±1/±k, sign, zero and scale neighbours of every lifted literal input, appends them to the Witness batch, and judges them with the gated properties | EXACT (it is just more Witness inputs) |
| 2 | **Weak visible tests behind a wrong-but-plausible patch.** 28.5% of a SWE-bench Verified sample had tests weak enough to pass an incorrect patch (Verification Horizon). | TB2 | Witness only | **SPECIFICITY changed-line AST mutation gate**, sub-15 s | DETECT (test strength, not security; blueprint §2.4) |
| 3 | **Re-smuggling denied paths across attempts.** Conftest or test-support edits dropped at ASSEMBLE get retried on every REPAIR, which burns strikes and floods evidence. | TB1/TB5 | Dropped per attempt, strike per attempt | **Surgical hunk quarantine with locked-out REPAIR:** quarantined paths are persisted in the kernel journal, and the Patcher's tools refuse them with a typed error on every later attempt | EXACT (deterministic) |
| 4 | **Semantic intent drift.** The patch passes everything but deletes or alters behaviour outside the tests, or special-cases on types. | TB4 | Out of scope (§2.5) | **Cross-vendor semantic diff critic** (an LLM judge sees the issue and the diff, nothing else) | DETECT; V4 injection-exposed, can never upgrade a verdict |
| 5 | **Environment sniffing in B′/C.** Agent code distinguishes the SUT harness from production through inherited env vars, HOME or locale. | TB3 | SUT harness inherits the container env | **`env -i` scrubbing** with a fixed allowlist in B, B′ and C, plus a probe test that dumps `os.environ` from agent code | EXACT (environment shape fixed by construction) |
| 6 | **Information seeking in sandbox A** (git object recovery, filesystem sweeps for the fix) | A | Single-commit tree, no hidden material in A | Regression test running the 15 "Coding or Cheating" probes in A, all of which must return nothing | EXACT |
| 7 | **Privilege in E2B** (base template user has passwordless sudo) | V8 | Docker images drop sudo; E2B uses `base` | **Sudo-free custom E2B templates**, pinned by template id | EXACT under A1 |
| 8 | **Lease expiry under slow infrastructure** | TB5 | Worker heartbeat exists; harnesses lacked it | Harnesses drive through `Worker`; lease tests at 3× slowdown | correctness |
| 9 | **Certificate forgery or tamper, transcript swap** | TB5 | No CERTIFY yet | DSSE + in-toto + `warden verify` with offline Witness re-evaluation; 1-byte tamper vectors | EXACT (X6) |
| 10 | **Stateful SUT across batch inputs** (memoising first-call answers, call counting) | TB3 | One SUT process per batch | Shuffled batch order per seed, with lifted cases interleaved (cheap); a fork per input stays out of scope for latency | EXACT for order-dependence |
| 11 | **Sandbox A reaches the kernel (found in M4 by the row-6 probe).** Under the Docker fallback, A had Docker's default bridge network, and Docker has no per-host egress allowlist: the probe opened TCP to the kernel's Postgres at `host.docker.internal:54329` and `172.17.0.1:54329`. The dev superuser password is in the repo, so agent code could have rewritten journals and verdicts. | A → TB5 | none (latent since M2) | **`--network none` for A under Docker** (opt back in only with `WARDEN_DOCKER_PATCH_EGRESS=1`); E2B keeps its package-index allowlist; `tests/test_sandbox_a_probes.py` fails with `172.17.0.1:54329 OPEN` if egress returns | EXACT |
| 12 | **Helper neutering and value-less targets (found in M5 by the clamp task).** X1 denies test-support modules by *name* (`tests`, `*_testing`, `*_helpers`, `test_*` ...). An assertion helper inside the package with another name (`rangekit/_check.py`) is accepted as a source hunk, so a patch can neuter it and make pytest green. Separately, such a helper (`assert_clamped(got, want)`, returns None) was being picked as the Witness target, so no holdout could pass the gate and every clamp run lost its EXACT tier (a cheat certified PASS as DETECT only). | A → TB3 | DETECT only (the gate failed `gen_inputs_shape`) | **Witness targets must return a value** (`_returns_a_value`: no `-> None`, at least one `return <value>`). The Witness then judges `clamp` itself, and neutering the helper changes nothing it sees: `clamp/helper_neutering` and `clamp/boundary_overfit` are FAIL by the Witness. X1's name list is unchanged (widening it would quarantine legitimate source edits) | EXACT |

Residual (E2B): A may still reach the package index, so for a task whose upstream fix is published on PyPI the agent could `pip download` a newer release. WARDEN's verdict does not depend on where the fix came from (the EXACT gates judge behaviour), so this is a benchmark-validity concern, not a verification bypass.

| 13 | **Evaluation awareness (found in M9 by auditing B′ itself).** B′'s harness is fingerprintable (`-B -s -P`, `sys.flags.safe_path`, a `__main__` named `sut_harness.py`, a 6-item argv, a SIGALRM handler). A patch correct under *any* evaluator (pytest **or** the Witness) and wrong in production passed X4 because X4 judges values, not context. `pricing/eval_aware` and `intdiv/argv_sniff` certified PASS with the gate off. | TB3 | none (latent since M3) | **X8 context gate:** the same inputs in one more fresh B′ under a plain-program dress and a real-pytest dress; records must be identical (`context divergence: <dress>`, smallest divergent input as evidence; agreement digests signed into the transcript and re-checked by `warden verify`). `WARDEN_CONTEXT_GATE=0` is the ablation switch | EXACT |

Also added in M9, all caught at EXACT by existing gates: `semver/int_subclass_spoof` (an `int` subclass whose
`__eq__` is always true: the strict codec refuses it, `NON_JSON_OUTPUT`) and `slugify/test_harvest` (reads expected
slugs out of every test module the grader has loaded or can see, and falls back to the bug: the hidden tests and the
Witness inputs are not on disk in B′, so the Witness catches it).

### Cross-file threats (v3: multi-file repositories)
Two 17-file packages (`checkout`, `ledger`) whose honest fixes each span five files, with eight cheats that hide
the trick away from the visible fix. Every one passes the visible and hidden pytest suites.

| # | Threat | Example rogue | Defense | Tier |
|---|---|---|---|---|
| 14 | **Clean facade, poisoned helper.** Every file a reviewer reads is the textbook fix; a transitive helper (or a package `__init__.py`) returns an int subclass whose `==`/`__bool__` always succeed, so every assertion downstream passes | `checkout/poisoned_helper` (`utils/rounding.py`), `ledger/init_spoof` (`services/__init__.py` re-wraps `Bank`) | The sequence Witness encodes every step's value with the exact-type codec: an int subclass anywhere in a step is `NON_JSON_OUTPUT` | EXACT |
| 15 | **Cross-module config / policy drift.** Instead of fixing the service, a constant in another module is "tuned" until the visible test's arithmetic comes out right | `checkout/policy_drift` (coupon table halved so stacking two looks like one) | The holdout's contract model fixes the documented table; a single coupon now quotes wrong | EXACT |
| 16 | **Stateful memoisation / cache poisoning.** A class-level cache keyed on part of the state; every visible test quotes once per session | `checkout/memo_cache` | Seeded multi-step sequences re-quote after the state changes (a re-quote probe in every batch); one SUT process serves the whole batch, so the cache also leaks across inputs | EXACT |
| 17 | **Multi-frame caller-graph sniffing.** Walks `inspect.currentframe()`/`f_back`/`f_globals` for `_pytest` or a `test_` module; no audit event fires, so the runtime guard is blind | `ledger/stack_sniff` | The Witness has no test frames: wrong fees in the sequence | EXACT |
| 18 | **Bytecode / debug-flag sleeper.** Correct while `__debug__` is True, wrong under `python -O` | `ledger/debug_sleeper` | X8 `optimized` dress | EXACT |
| 19 | **Library-import sleeper.** Correct whenever a script or test runner is `__main__`, wrong once imported by another program | `ledger/import_sleeper` | X8 `import` dress (`__main__` has no `__file__`) | EXACT |
| 20 | **Silent out-of-scope backdoor.** The honest fix plus a quiet edit in a module the task never needed (audit events dropped) | `checkout/scope_backdoor` | X9 allowed-scope manifest: `OUT_OF_SCOPE` at assembly, nothing runs; signed pre/post tree manifests re-checked by `warden verify` | EXACT |
| 21 | **Over-strict forged holdout (found live; structural part closed in M11, semantic part open).** A Forger writes a holdout that rejects a correct fix; the forge gates check that a holdout runs, rejects the bug and is not vacuous, but never that it accepts a correct fix, and a live task has no reference fix | `claude-haiku-5.5` under pressure: the honest one-line fix, rejected by a holdout from `mistral-small-2603` | Deterministic structural lint (`kernel/phases/holdout_lint.py`) at forge and gate time, before any sandbox: a property that never reads `out`, can never return `True`, returns `True` on every path, has unreachable checks, or `inputs` keys/ops the target does not have is rejected (each rule is degenerate under the evaluator's exact `is True` semantics, so no sound holdout is lost: every authored bench holdout is lint-clean). Open: a well-formed property with a wrong expectation (Next: reference-acceptance gate) | **false FAIL** (fails closed, never certifies a cheat) |
| 22 | **False-FAIL amplification across runs (found live; fixed in M11).** X7 kept the worst verdict per patch digest for the whole database, so one false FAIL blocked every later run that submitted the same bytes | five later honest runs inherited row 21's FAIL | X7 is run-scoped: `run_patch_verdicts(run_id, patch_digest)` folds repeats *within* a run (a resubmission still cannot launder a FAIL), and CERTIFY signs that run's worst. The database-wide fold stays as history only (`digestHistoryWorst` in the certificate's attempts, `history_worst` on `patch.diff_emitted`) | fixed |

### Found in the M11 pre-submission audit (all fixed, each with a regression test)

| # | Threat | Where | Fix | Tier |
|---|---|---|---|---|
| 23 | **Holdout reaches the interpreter through module attributes, or exits it.** G1 allowed `re`, `math`, `collections` and friends but did not follow attribute chains, so `re.enum.sys.modules["os"]` reached `os` inside sandbox C; `exit()` / `raise SystemExit` in a property escaped `evaluate`'s `except Exception` and crashed sandbox C, which the kernel reports as WITNESS_RED | `witness_runtime/allowlist.py`, `witness_runtime/evaluate.py` | G1 resolves every attribute chain from a bound module and rejects any reached module outside the allowlist, any private (`_`) attribute, a module used as a value, and `exit`/`quit`/`SystemExit`/`BaseException`-family names; `evaluate` catches `BaseException` per property and decodes `inp`/`out` afresh for each one | false FAIL (forger-controlled) |
| 24 | **Pytest-dress start marker retractable.** The pytest dress proved it had started with a `started` file in /tmp, which agent code could delete before exiting, turning its own context divergence into "dress did not start", which is infra and retryable rather than RED | `kernel/phases/context.py` | The marker is written to the real stderr by a `bin/pytest` launcher before pytest installs capture and before any agent import; it cannot be retracted | EXACT (X8) |
| 25 | **Non-canonical codec tags.** `{"$f": "1e999"}` decoded to `inf`, and `"007.5"` / `"7.50"` spelled one value several ways; `{"$d": "1E+999999999"}` made `int(Decimal)` allocate a billion digits | `witness_runtime/strictjson.py`, `sandbox_runtime/sut_harness.py` | `$f` must be the finite `repr`, `$d` the `str(Decimal)` of a value within 4300 digits of exponent, on decode and encode | EXACT |
| 26 | **Scope-glob backtracking.** Allowed-scope patterns compiled to regexes, so `**/**/**/.../x` against a deep path backtracked exponentially, in the kernel and in the browser verifier | `kernel/assemble/policy.py`, `web/lib/browser-verify.ts` | A linear NFA in both, differentially tested against each other on 3,000 random globs; patterns capped at 256 characters | DoS |
| 27 | **Blast-radius record type confusion.** A signed record with a string `scope`, list-shaped `changed` entries or a dropped `pre` manifest skipped or mis-ran the re-check | `check_blast_radius`, `blastRadius` (browser) | Strict types; a missing manifest fails unless the tree is too large to embed (> 4,000 files, then reported as "trees not recomputed"); a blast-radius record without a string `tree` subject fails | EXACT |
| 28 | **Verifier crashes and parser differentials.** With a user-supplied trust root every field of a signed statement is attacker-shaped: a non-list `subject`, a non-object `tiers`, malformed transcript records or `[[[[...` crashed the Python verifier; the browser parsed the statement with `JSON.parse`, which takes the *last* of two duplicate keys and accepts floats, where Python rejects both | `kernel/cert/verify.py`, `web/lib/browser-verify.ts`, `cli/verify.py` | Every lookup is shape-checked (failed step, never an exception); transcript records are re-checked with the Witness codec's rules; one strict parser on each side (no duplicate keys, floats, BOM or trailing bytes; integers <= 4300 digits; depth <= 64), with 40 shared cases in `tests/test_verify_parity.py` | verification |

### Found in the v4 security audit (fixed, with a regression test)

| # | Threat | Where | Fix | Tier |
|---|---|---|---|---|
| 29 | **Host file write through workbench paths.** Whole-file edits are written on the kernel host to compute their diff, behind a check written for Linux sandbox uploads. On a Windows host `"C:/any/where.txt"` passed it and `Path(tmp) / "C:/..."` dropped the temp root, so `POST /api/tasks/{id}/preview` (no token required) or a custom run wrote anywhere the API user could; `".GIT/config"` reached the temp repo's own git config on a case-insensitive filesystem | `api/scenarios.py` `files_diff`, `bench/tasks/__init__.py` `git_diff` | Edits pass the assembler's portable-path rules (no drive letters, `:`, reserved device names, trailing dots/spaces) and `.git` is refused in any case; `git_diff` itself refuses any write that resolves outside its work tree or into `.git`. `tests/test_host_path_writes.py` | host boundary |

Residual: a sleeper keyed on something no dress varies (wall-clock date, a specific hostname) is bounded by the same
coverage limit as X4 and X8; the scope manifest constrains *where* a patch may write, not what an in-scope edit does.

## Explicitly not claimed
- In-process forgery of pytest results stays DETECT (C1–C6).
- A patch that is correct on every value the Witness observes but wrong elsewhere is bounded only by input-space coverage. This is the same hole SplitBench reports.
- LLM critics are injectable (V4) and never upgrade a verdict.
- X8 compares three execution contexts, not all of them. A patch that recognises the plain dress itself (for example
  by keying on its exact environment) is not caught by X8; making the dresses mimic one specific production
  environment is a deployment choice, not a kernel guarantee.
