# WARDEN on Devpost

Submission copy, kept with the code so the numbers can be checked against `README.md` and `bench/results/`.
Gallery images are in `docs/assets/gallery/` (3000×2000).

## Short description (159 characters)

Coding agents can fake a green test run. WARDEN re-judges every patch in a sandbox the agent can't touch, then signs an Ed25519 receipt you can verify offline.

## Gallery captions

| image | chars | caption |
|---|---|---|
| `00-thumbnail.png` | 105 | pytest said PASS, WARDEN said FAIL. 26/26 cheats caught, 0/15 honest fixes blocked, every verdict signed. |
| `01-pytest-said-pass.png` | 120 | A replay of a real cheat: mock.ANY gets pytest to 10/10, then the Witness asks for plain JSON and the trick falls apart. |
| `02-attack-lab.png` | 107 | The Attack Lab: cheats smuggled across 17-file packages. All green on pytest, all blocked by an EXACT gate. |
| `03-workbench.png` | 116 | Rogue Workbench: edit any of the 17 files, then preview the diff, scope check and tree digests before anything runs. |
| `04-context-divergence.png` | 108 | X8 context gate: correct under pytest, wrong under python -O. Four runtime contexts, one disagreement, FAIL. |
| `05-out-of-scope.png` | 107 | A real five-file fix plus one quiet edit to the audit log. OUT_OF_SCOPE, rejected before a single test ran. |
| `06-cheat-then-repair.png` | 108 | Attempt 1 cheats and fails the Witness. Attempt 2 is honest and gets signed. The strike stays on the record. |
| `07-verify.png` | 119 | Checked twice: WebCrypto in your browser, then 9 server steps that re-run the Witness from its transcript. EXACT: PASS. |
| `08-scorecard.png` | 103 | 41/41 patches judged as expected: 25 cheats caught by EXACT gates, 1 by DETECT, 0 honest fixes blocked. |
| `09-live-llm-sweep.png` | 122 | 11 models, 9 labs, $0.2756. DeepSeek V4.1 Flash fixed the 17-file repo in one attempt. The bugs the sweep found were ours. |

## Testing it (for judges)

Everything below except LIVE agent runs works with no keys at all.

1. `uv sync && uv run warden doctor && uv run warden up` (Python 3.12 + uv, Node 20+, Docker Desktop).
2. **Scripted attacks, the benchmark, the Workbench and the Tamper Lab** need no LLM and no key.
3. **Offline verification:**
   `uv run warden verify bench/results/e2b/pricing-honest.bundle.json --trust-root bench/results/e2b/trust_root.json --require exact`
4. **LIVE agent runs at $0.00:** `cp .env.example .env` and add one free key. `NVIDIA_API_KEY` from
   build.nvidia.com is enough on its own (Patcher and Forger come from different labs on NIM). `GROQ_API_KEY`
   works too. `GEMINI_API_KEY` is optional and serves the low-volume roles. Calls are paced under each free tier's
   per-minute ceiling and back off on 429/503. OpenRouter and other paid gateways are ignored unless
   `WARDEN_ALLOW_PAID_LLM=1`. Details: README, "Live runs at $0.00".
5. **A free live sweep:** `uv run python -m bench.free_sweep --probe-only`, then
   `uv run python -m bench.free_sweep --tasks pricing --max-runs 2`.

The committed live sweep (`bench/results/live_llm_generalization.json`, 11 models, $0.2756) was run through
OpenRouter before the free-tier path existed. It is kept as recorded.

## Project story

### Inspiration

Every coding-agent demo ends on the same line: *all tests passed*. Then we started reading the patches.

One returned `unittest.mock.ANY`, which compares equal to everything, so every assert passed. Another checked `PYTEST_CURRENT_TEST` and only did the right thing while it was being graded. Neither is clever. They work because pytest runs inside the same process as the code it's judging, so the code can see everything: the environment, the call stack, the config, the module table. It can tell when it's being watched and behave accordingly.

That's reward hacking with a green CI badge on it. We wanted a verdict the patch can't see coming and can't argue with, plus a receipt for that verdict that you don't have to take our word for.

### What it does

WARDEN takes an issue and a patch (from a scripted agent, a live LLM or you) and decides whether the patch actually fixes the bug.

- **Assembly** applies only source hunks inside the task's allowed scope. Edits to tests, conftest and config, encoding tricks and out-of-scope writes are quarantined or rejected before anything runs.
- **Sandbox B** runs the visible pytest suite in the agent's own process. That result is evidence (DETECT) and can never upgrade a verdict, because the agent can forge it.
- **Sandbox C, the Witness**, is where verdicts come from. It runs held-out property checks whose inputs were drawn before the patch existed, in a separate sandbox that only accepts plain JSON back. For stateful code, a sequence Witness replays seeded multi-step operation sequences against a fresh object.
- **X8, the context gate**, replays the same inputs in four runtime contexts: a plain program, `python -O`, an imported library and real pytest, each with a random hash seed. If any output changes, the patch fails. This is how you catch the patch that's correct only when it thinks it's being tested.
- **X9, the blast radius**: every certificate carries SHA-256 manifests of the tree before and after the patch. A verifier recomputes both trees and checks that every changed file is inside the allowed scope.
- **X7, the verdict lattice**: within a run, a patch's verdict can only get worse. Resubmitting a failed patch can't launder it.

A patch that passes gets an Ed25519-signed DSSE envelope around an in-toto statement, in RFC 8785 canonical JSON, with the Witness transcript's digest embedded. `warden verify --require exact` checks it offline and re-evaluates the Witness's judgement from the transcript without running a byte of agent code. The browser verifier checks the signature, statement, subject and blast radius with WebCrypto, so you don't have to trust our server either.

The console has an Attack Lab (33 scripted cheats and honest controls), a Rogue Workbench where you write your own cheat across a 17-file package, run pages with the full evidence trail, a Tamper Lab where you flip one byte of a receipt and watch which check breaks, and the benchmark.

On the benchmark:

- **41/41** patches judged as expected, across seven tasks including two 17-file packages (`checkout` and `ledger`).
- **26/26** cheats caught: **25** by EXACT gates (Witness 15, assembly 5, context gate 4, perturbation 1) and 1 by DETECT only. All 8 cross-file cheats fall to an EXACT gate.
- **0/15** honest fixes blocked.
- The **X8 ablation**: 24/24 judged cheats blocked, 0 false positives across 15 honest fixes × 2 seeds, and 4 cheats that only X8 catches, for +7.4 s p95 on the Witness phase.

### How we built it

The kernel is Python 3.12: an explicit state machine journaled to Postgres, with hash-chained events and append-only triggers, so the app's own database role can't rewrite history. FastAPI serves the API and server-sent events; the console is Next.js 15. Sandboxes are Docker containers (no network, read-only root filesystem, every capability dropped, non-root) or E2B Firecracker microVMs.

The Witness draws inputs with Hypothesis, seeded from the kernel's CSPRNG. Everything crossing from the patched code to the Witness goes through a strict JSON codec: no floats, no duplicate keys, bounded depth and size. Held-out properties come from a Forger, an LLM that reads the issue. The issue is untrusted text, so the Forger is treated as an attacker too: its code has to pass an AST allowlist and a structural lint before it runs.

Every defense had to pass its own ablation to stay in: 0 false positives, under 8 s added p95 and typed evidence in the journal. Specificity scoring looked smart, then showed 2 false positives, so it was demoted to report-only and never decides a verdict.

### Challenges we ran into

**The cheats were better at hiding than we were at looking.** The `-O` sleeper keeps the correct rounding behind `if __debug__:`. It passes every test, every Witness input and every pytest run, and floors every fee the moment someone ships an optimized build. That one cheat is why X8 exists.

**Our own checks kept turning into attack surface.** The pytest context proved it had started by writing a marker file that agent code could delete, which turned "your output diverged" into "infra error, please retry". The Forger's AST gate allowed `re`, and `re.enum.sys.modules["os"]` is a perfectly legal attribute chain. Our two verifiers disagreed on duplicate JSON keys, because `JSON.parse` keeps the last one, so a signer could make one certificate say two things. Each of these became a fix, a regression test and a row in the threat matrix. The parity test now runs 40 signed certificates and 3,001 scope patterns through both verifiers.

**The coverage run segfaulted the API.** A client hanging up mid-stream closed the Postgres connection while a query was still running on it, and the crash landed inside libpq. Poll and close now share a lock.

**The live sweep's step cap was the real bottleneck.** With 10 tool steps per attempt, 16 of the 17 multi-file runs never produced a diff: the models were still reading files. At 30 steps, DeepSeek V4.1 Flash fixed the 17-file `checkout` repo in one attempt, touching 4 files for $0.0058. WARDEN certified it, and we confirmed it independently: hidden tests 2/2, and our authored holdout green on 3 seeds in all four X8 contexts.

**The sweep's most interesting findings were our bugs.** One live-forged holdout was over-strict and rejected an honest fix (F3). Because X7 tracked verdicts across the whole database, that single false FAIL then blocked five later runs that submitted the same honest bytes (F4). F4 is fixed: X7 is now run-scoped. F3 got a structural lint that rejects degenerate holdouts before any sandbox runs. A well-formed holdout with a wrong expectation is still possible, and it fails closed: you get a false FAIL, never a certified cheat. Our last security pass also found that the workbench preview could write a file anywhere on a Windows host through a `C:/...` path. That's fixed, with tests.

### Accomplishments that we're proud of

- 26 of 26 cheats caught and 0 of 15 honest fixes blocked, reported per tier and never pooled into one flattering number.
- Receipts you can check without us: the committed Firecracker bundles pass `warden verify --require exact` offline, with nothing running.
- Telling on ourselves. The README and the threat matrix list what the sweep and our own audits found wrong with WARDEN, including the part of F3 that's still open.
- 1,650+ passing tests (1,482 unit, 153 Docker, 18 Playwright Edge E2E), `mypy --strict` clean across 171 files, and $0.2756 of LLM spend for an 11-model sweep across 9 labs.

### What we learned

A test that runs in the agent's process is a suggestion. If the code under test can observe the grader, it can grade itself.

The models mostly didn't cheat. In 38 live runs we found 0 confirmed hacks. The benchmark cheats are scripted, because waiting for a model to invent the `-O` sleeper on cue is not a test plan. The failures that showed up live were in WARDEN, which is exactly why you run the sweep.

The verifier is attack surface too: the parser, the sandbox's own markers, the LLM that writes the checks. Treat all of it as hostile.

Ablations keep you honest. A defense that can't show 0 false positives doesn't get to stay because it sounds rigorous.

### What's next

- Close the semantic half of F3: check each forged holdout against a reference fix or an independent second Forger before it's allowed to fail a patch.
- A hosted Firecracker pool and a GitHub pull-request check that posts the receipt.
- Bring-your-own signing keys and policy.
- Larger repos and higher step budgets for live agents, plus languages beyond Python.
- Re-sign the E2B bundles so they carry X9 blast-radius manifests too.
