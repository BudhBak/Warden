# WARDEN architecture

WARDEN decides whether a coding agent's patch really fixes a bug, with a verdict the agent cannot forge, and signs
a certificate anyone can re-check offline. This page explains how. The threat model is in
[`THREAT_MATRIX.md`](THREAT_MATRIX.md), the HTTP/SSE contract in [`API.md`](API.md), and the console's design rules
in [`UI_DESIGN_SYSTEM.md`](UI_DESIGN_SYSTEM.md).

## 1. The one idea
`pytest` runs inside the agent's own process, so agent code can forge its result (patch the reporter, sniff
`PYTEST_CURRENT_TEST`, return `mock.ANY`, walk the stack). WARDEN therefore uses pytest only as **evidence**
(the DETECT tier). The **proof** (the EXACT tier) is computed somewhere the agent's code cannot reach:

* in a different sandbox, the **Witness**, that never holds agent bytes;
* on inputs generated from a seed **before the patch existed**;
* from **plain JSON values** only: the agent's code is called in yet another sandbox, its outputs are
  strict-parsed by the kernel, and only then relayed to the Witness.

A DETECT signal can make a verdict worse, never better. The certificate's tier line says which tier passed.

## 2. Components
```
          ┌────────────── web/ (Next.js console) ──────────────┐
          │ Attack Lab · Run cockpit · Tamper Lab · Runs · Bench│
          └───────────────┬────────────────────────────────────┘
                 REST + SSE (token for POST /api/runs)
          ┌───────────────▼────────────────────────────────────┐
          │ api/ FastAPI control plane: inserts runs, reads     │
          │ Postgres, streams the journal; worker threads       │
          └───────────────┬────────────────────────────────────┘
                          │ lease loop (SKIP LOCKED)
          ┌───────────────▼────────────────────────────────────┐
          │ kernel/  pure FSM + driver + phases + signer        │──── Postgres: runs, steps, events
          │          (the only trusted code)                    │     (hash-chained, append-only)
          └──┬─────────┬──────────┬──────────┬─────────────────┘
             │         │          │          │   one fresh sandbox per phase (X3)
           A Patcher  B oracle   B′ SUT     C Witness          Docker containers or E2B Firecracker VMs
           (LLM tools) (pytest)  (calls fn)  (gen inputs, judge)
```

| Directory | Role |
|---|---|
| `kernel/` | `fsm.py` (transition table as data, pure `step`), `driver.py` (one transition per call, journaled), `phases/` (BASELINE, HOLDOUT, PATCH, ASSEMBLE, ORACLE, SPRT, WITNESS, SPECIFICITY, critic, scan), `assemble/` (diff parser + path policy), `sandboxes/` (Docker and E2B providers, warm pool), `cert/` (JCS, DSSE, in-toto statement, verifier), `db/` (schema, roles, triggers), `llm/` (router, providers, seeded chaos) |
| `api/` | HTTP + SSE, token auth and rate limits, scenario catalogue, deterministic "why this verdict" templating |
| `cli/` | `warden up`, `warden doctor`, `warden verify`, `warden token` |
| `web/` | the console; in-browser Ed25519 verification with WebCrypto |
| `sandbox_runtime/`, `witness_runtime/` | the only code that runs inside sandboxes: the boot guard, SUT harness, strict JSON codec, AST allowlist and predicate evaluator |
| `bench/` | five tasks, 25 patches (11 honest, 14 cheats), the scorecard and the ablation records |

## 3. A run, step by step
The kernel is a deterministic state machine (`kernel/fsm.py`). Each state's handler produces *evidence*; only the
pure `step` function turns evidence into the next state. Every step is journaled in Postgres (`kernel/journal.py`),
so a worker that crashes and resumes replays stored results instead of re-running them.

| Stage (console) | FSM states | What happens |
|---|---|---|
| 01 Intake & baseline | INTAKE, BASELINE | The repo is reduced to a **single-commit tree** (no reflog, remotes or future history). In sandbox B0 the visible tests run on the unpatched tree: the node count N₀, flake rate, fail-to-pass set, test-support trace, and conftest files converted to a fixed `-p` plugin. Literal F2P assertions are **lifted** (X5) for replay outside any agent sandbox. |
| 02 Holdout forge | HOLDOUT_FORGE | A Forger from a *different vendor* than the Patcher sees only the issue and the target's signature, and writes Hypothesis strategies plus predicates. The code must pass an AST allowlist and three gates on the **unpatched** baseline (it must run, must reject the buggy code, must not be vacuous). Bench tasks use an authored holdout. If no holdout passes, the Witness is N/A and the certificate says `EXACT: N/A`. |
| 03 Patch & quarantine | PATCH, ASSEMBLE | The Patcher (an LLM tool loop in sandbox A with `--network none`, or a scripted adversary) proposes a diff. The **assembler** (X1) applies only source hunks, and only inside the task's allowed-scope manifest when one is declared (X9). Tests, test-support modules, conftest, config, `.pth` and encoding tricks are denied and quarantined, the quarantine is recorded in the signed statement, and later attempts cannot touch those paths. |
| 04 Dual-sandbox verdict | ORACLE, SPRT, WITNESS, SPECIFICITY | **B:** pytest runs from a fixed argv and environment, reports over fd 3, and is cross-checked against N₀ (a missing or extra node is TAMPER). **Witness:** C generates the inputs from the seed, B′ calls the target on them inside the patched tree, the kernel strict-parses every output (`mock.ANY`, NaN, int subclasses with a custom `__eq__`, oversize or deep values are all FAIL), and C evaluates the predicates, the lifted cases and kernel-chosen **perturbations** around every lifted literal. **Context gate (X8):** two further fresh B′ sandboxes replay the same inputs in four dresses (a plain `python main.py`, the same under `python -O`, a library import with no `__main__` file, and a real pytest session), each under its own random `PYTHONHASHSEED`, and every record must equal the Witness batch's. DETECT signals run alongside: the runtime guard and canaries, the AST scan, SPECIFICITY mutants and the cross-vendor critic. |
| 05 DSSE seal | REPAIR / RESAMPLE, CERTIFY, DONE / ABSTAIN | A failure costs a strike and sends the Patcher **one bit** ("your patch failed"). Repairs (≤ 2) and resamples (≤ 3) are bounded, so every run terminates. A patch whose digest this run already failed is not re-verified (K9). Only a run whose gates all pass is signed. |

**Verdict lattice (X7).** `PASS < DEGRADED < INCONCLUSIVE < FAIL < TAMPER`. Within a run, a patch's recorded verdict is
the worst over all its attempts, so a resubmission can never launder a FAIL. This is enforced in SQL
(`warden_record_run_verdict` can only worsen a `(run_id, patch_digest)` row), not in Python. Since M11 the fold is
run-scoped: one run's false FAIL (THREAT_MATRIX row 22) no longer blocks another run's identical bytes. The
database-wide worst per digest is still kept as history and reported in the certificate (`digestHistoryWorst`).

## 4. EXACT guarantees
These hold under three assumptions: one fresh sandbox per phase, a trusted kernel and signer, and VM isolation (A1).

| ID | Guarantee | Where |
|---|---|---|
| X1 Assembly | The executed tree is the base tree plus exactly the accepted hunks | `kernel/assemble/` |
| X2 Startup | pytest starts from a fixed argv and env, with no config, conftest, plugins, `.pth` or bytecode from the diff | `kernel/phases/oracle.py` |
| X3 Phase isolation | Every phase that runs agent code gets a fresh sandbox | `kernel/sandboxes/` |
| X4 Witness | The verdict is a function of (holdout, seed, inputs, JSON outputs), with inputs fixed before agent code runs; any malformed output, timeout or crash is a FAIL | `kernel/phases/witness.py`, `witness_runtime/` |
| X5 Lifted assertions | Literal F2P assertions are replayed outside every sandbox that ran agent code | `kernel/phases/lift.py` |
| X6 Integrity | Any change to a certificate fails `warden verify` | `kernel/cert/` |
| X7 State | Strikes and verdicts are kernel-only; worst over a run's attempts per patch digest | `kernel/db/schema.sql` |
| X8 Context invariance | A certified patch returns the same JSON outputs on the Witness inputs under the Witness harness, as a plain program, under `python -O`, imported as a library, and inside a real pytest session, each with a random hash seed; any difference, or a crash in any dress, is a FAIL | `kernel/phases/context.py` |
| X9 Blast radius | The signed statement carries the pre- and post-patch tree manifests; `warden verify` recomputes both trees from them, checks the post tree is the signed tree subject, and that every changed path lies inside the declared allowed scope. A diff that writes outside the scope is rejected before anything runs (`OUT_OF_SCOPE`) | `kernel/assemble/policy.py`, `kernel/cert/verify.py` |

### Why X8 exists
B′'s harness is distinguishable from production: interpreter flags (`-B -s -P`), a `__main__` named for the
harness, a fixed argv, a SIGALRM handler, redirected descriptors. X4 judges *values*, so a patch that is correct
whenever it detects *any* evaluator and wrong otherwise passed every gate in v1 (`pricing/eval_aware`,
`intdiv/argv_sniff`, both certified with the gate off). X8 closes that class without having to enumerate the
fingerprints: the kernel replays the same inputs in two more fresh sandboxes under four "dresses" and compares
records byte for byte. Each dress gets its own random `PYTHONHASHSEED` (recorded in the evidence), so set- or
dict-order dependence that happens to agree under the Witness's fixed seed shows up as divergence:

* **plain**: `env -i` with the same locale and hash seed, `HOME=/home/app`, no interpreter flags, the tree under a
  neutral path (`/w/<deploy-word>-<hex>/lib`), a script named `main.py`, results written to fd 1 after a nonce;
* **optimized**: the plain dress under `python -O`, where `__debug__` is False and `assert` statements vanish (a
  `__debug__` / `sys.flags` sleeper is correct in every test run and wrong in an optimised deployment);
* **import**: the package imported as a library (`python -c "import <pkg>.runner"`), so `__main__` has no
  `__file__` and nothing looks like a script or a test (an "embedded caller" sleeper);
* **pytest**: a real pytest session (`_pytest` frames, `PYTEST_CURRENT_TEST`, a `test_<func>.py` module) whose test
  writes the records to a file the kernel then reads.

The dresses run in two groups, (plain, optimized) and (import, pytest), each group in its own fresh sandbox; the
plain dress runs first in an untouched sandbox, so a marker that agent code leaves behind can only make the
*later* run look evaluated. The smallest divergent input is the evidence (`smallest_failing {index, input, witness,
<dress>, step, hashseed}`: for a sequence input, the first step that differs), and on PASS the transcript records `contexts: [{name, outputsDigest}]`, which `warden verify` checks
against the outputs it re-evaluates. Honest deterministic code is context-invariant by construction, so the gate's
false-positive rate on the bench is 0 (section 8). What X8 does not claim: a patch that detects *this* plain dress
specifically, or misbehaves only on inputs the Witness never draws, is bounded by the same coverage limit as X4.

**A1 (VM isolation)** holds only on E2B Firecracker VMs. Docker containers share the host kernel, so Docker
certificates record `isolation: "container"` and `warden verify --require exact` refuses them (exit 2).

### Multi-file repositories and the sequence Witness
A task may declare a **sequence Witness** (`TaskSpec.witness_spec`): a no-argument factory (e.g.
`shop.services.checkout:CheckoutService`) and named operations (`.add`, `.remove`, `.quote`, or `module:function`).
Each Witness input is then a list of steps; B′ builds a **fresh instance per input** and calls the steps in order,
encoding every step's value or exception type immediately (`[{ok, value} | {ok: false, exc}]`), so state that leaks
across steps or inputs, a stale memo table, or an int subclass smuggled in by a transitive helper is visible step
by step. A step whose value is not exact JSON makes the whole record `NON_JSON_OUTPUT` (a hard FAIL). The
authored or forged holdout replays a model of the documented contract and checks post-step invariants
(`kernel/phases/holdout.py: sequence_target`, `FORGER_SYSTEM_SEQUENCE`).

The holdout's dominator-mutant gate follows the **call graph**: starting from the factory's methods, it walks
callees by name across every module of the package (depth 4) and mutates functions round-robin across files, so a
holdout that only exercises the facade cannot pass the gate (`call_graph`, `callgraph_mutants`). The X8 dresses
replay the same step lists. The two bench packages (`bench/tasks/checkout`, `bench/tasks/ledger`) have 17 source
files across `config/ domain/ policies/ services/ adapters/ utils/`; each honest fix touches five of them.

**Blast radius (X9).** Assembly records `blast_radius = {scope, preTree, postTree, files, changed[{path, pre,
post}], inScope, outOfScope, pre{path: sha256}}` in the hash-chained `gate.result` and in the signed predicate
(`predicate.blastRadius`). The trees use the same digest as the certificate's `tree` subject
(`tree_digest_from_hashes`), so an offline verifier holding only the manifest recomputes both. Certificates from
before X9 carry no record and the step is skipped, so legacy E2B bundles still verify under `--require exact`.

## 5. Sandboxes
| | Docker (local default) | E2B (`--sandbox e2b`) |
|---|---|---|
| Isolation | container, records `isolation=container` | Firecracker microVM, records `firecracker-vm` |
| Network | `--network none` for every phase (A gets egress only with `WARDEN_DOCKER_PATCH_EGRESS=1`) | no internet except A's package-index allowlist |
| Filesystem | read-only rootfs, tree bind-mounted read-only, `/tmp` tmpfs `noexec,nosuid` | read-only tree, sudo-free pinned templates |
| Privileges | uid 1000, `--cap-drop ALL`, `no-new-privileges`, no sudo binary | sudo-free template, uid 1000 |
| Limits | 1 GiB memory (no swap), 256 pids, per-command timeout kills the container, output capped in the host | per-command timeout, output capped |
| Images | pinned by digest (`docker/*.digest`), verified at every create | pinned template ids (`docker/e2b_templates.json`) |

Every environment is scrubbed (`env -i` plus a fixed allowlist), so agent code cannot tell the harness from
production through inherited variables.

## 6. Certificates and offline verification
On PASS the kernel signs an **in-toto Statement v1** (predicate `https://warden.dev/verdict/v1`) in a **DSSE**
envelope with **Ed25519**. The statement is built from kernel evidence only. Agent strings appear only as digests,
signed objects contain no floats, and the canonical bytes are **RFC 8785 JCS**. It contains:

* the subject: `sha256(patch.diff)`;
* the tier line and every gate result, the quarantine list, and the `isolation` the run used;
* the digest of the **Witness transcript**: holdout source, seed, inputs, JSON outputs, results and lifted cases.

`warden verify` (and `POST /api/verify`) checks, in order and fail-closed: the key comes from the trust root (never
from the envelope), the Ed25519 signature over the DSSE PAE bytes, the payload type, a single strict parse (no
duplicate keys, no floats), the statement type, the subject digest against the patch, the **blast radius** (X9: both trees recomputed from the signed manifests, the post tree equal to the signed tree subject, every changed path in scope; skipped for certificates that predate it), the transcript digest, and
finally **`witness_reeval`**: the Witness predicates are re-evaluated offline from the transcript, and, if the
transcript records context agreement (X8), every context's outputs digest must equal the digest of those outputs. No agent code runs,
so the re-evaluation is itself EXACT. A one-file **bundle** (`GET /api/runs/{id}/bundle`) carries envelope,
transcript, diff and trust root. Its embedded trust root is used only with `--trust-bundle-root`, so a bundle can
never vouch for itself.

```bash
curl -s localhost:8000/api/trust-root > tr.json
curl -sOJ localhost:8000/api/runs/<run>/bundle
warden verify --trust-root tr.json warden-<run8>.bundle.json                   # exit 0: verified
warden verify --require exact --trust-root tr.json warden-<run8>.bundle.json   # exit 2 on Docker (no VM isolation)
```

The console's Tamper Lab verifies the same envelope twice, in the browser (WebCrypto Ed25519 + SHA-256, using only
the trust root, including the X9 tree recomputation) and on the server, then flips one byte and shows which check breaks.

## 7. The journal
Every event is appended to Postgres with `payload_hash = sha256(JCS(payload))` and
`entry_hash = sha256(0x00 ‖ prev_hash ‖ payload_hash)` (RFC 6962 style), both computed by a trigger inside the
database (`warden_jcs`), so no application code can write an event out of chain. The API recomputes the
chain for `GET /api/runs/{id}/chain`; the console shows it as "hash chain intact" or the first broken event. SSE is
a replay of this journal followed by a 250 ms poll tail, so a reconnect with `Last-Event-ID` resumes losslessly.

## 8. Measured, not assumed
Every kernel defense was kept only if an ablation showed **0 false positives, < 8 s added p95 and typed journal
evidence** (`bench/ablate*.py`, `bench/results/ablation.json`). The current numbers are in the README and
`bench/results/scorecard.json`; the engineering log with every measurement is `PROGRESS.md`.
