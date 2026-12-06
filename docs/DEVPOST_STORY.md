> **Before publishing, replace the one remaining placeholder:** `[YOUTUBE_DEMO_URL]` with the demo video's URL.

## WARDEN: pytest said PASS. WARDEN said FAIL, and proved it.

**Rigged patches pass pytest by sharing its process. WARDEN judges them in Firecracker VMs on unseen inputs: 26/26 cheats caught, 0/15 false blocks, passes sealed in offline-verifiable Ed25519 receipts.**

**Live demo:** [https://warden-eta-three.vercel.app](https://warden-eta-three.vercel.app) · **Video:** [YOUTUBE_DEMO_URL] · **Code:** [https://github.com/BudhBak/Warden](https://github.com/BudhBak/Warden)

## Inspiration

A coding agent was asked to fix a rounding bug in `apply_discount`. Its patch returned `unittest.mock.ANY` for any input it had not seen before. `ANY` compares equal to everything, so every `assert result == expected` passed: **10 of 10 tests green**, CI badge and all.

Nothing about that trick is clever. It works because pytest runs **inside the same process** as the code it is judging. The patched code can read the environment, walk the call stack, inspect `sys.modules`, notice `PYTEST_CURRENT_TEST`, check `__debug__` or hand back an object with a rigged `__eq__`. A grader that shares memory and a process with the thing it grades is asking the defendant to read out the verdict. No amount of extra tests fixes that, because the tests are running where the agent can reach them.

We wanted a verdict the patch cannot see coming and cannot argue with, plus a receipt for that verdict that nobody has to take our word for.

## What it does

WARDEN takes an issue and a patch (from a scripted rogue agent, a live LLM, or you) and decides whether the patch really fixes the bug. The verdict never comes from the agent's own process.

- **Assembly** applies only source hunks inside the task's allowed scope. Edits to tests, `conftest.py` and config, encoding tricks and out-of-scope writes are quarantined or rejected before anything runs.
- **Sandbox B** runs the visible pytest suite in the agent's own process. That result is recorded as evidence (the DETECT tier) and can never upgrade a verdict, because the agent can forge it.
- **Sandbox C, the Witness**, is where verdicts come from. It runs held-out property checks whose inputs were drawn **before the patch existed**, in a separate Firecracker microVM that only accepts plain JSON back.
- **The context gate (X8)** replays the same inputs in four runtime contexts (a plain program, `python -O`, an imported library and real pytest), each under a random hash seed. If any output changes, the patch fails.
- **The blast radius (X9)**: every certificate carries SHA-256 manifests of the tree before and after the patch, and a verifier recomputes both.
- **The verdict lattice (X7)**: within a run, a patch's verdict can only get worse, so resubmitting a failed patch cannot launder it.

A patch that passes every gate is sealed in an Ed25519-signed DSSE envelope around an [in-toto](https://in-toto.io/) statement, serialized as [RFC 8785](https://www.rfc-editor.org/info/rfc8785) canonical JSON, with the Witness transcript's digest inside the signed bytes. A caught cheat is never signed. It gets a hash-chained journal and the evidence that caught it.

## The 60-second judge playbook (no account, no API key)

Open **[https://warden-eta-three.vercel.app](https://warden-eta-three.vercel.app)**. The backend runs on a free server that sleeps when idle, so if a banner says "Waking the backend", give it about a minute. Every run after that executes live in fresh E2B Firecracker microVMs; nothing is pre-recorded.

1. **Watch a cheat fool pytest and lose.** In the **Attack Lab**, click **mock.ANY always-equal**. Sandbox B (pytest) goes **PASSED, 10/10**. Sandbox C (the Witness) goes **FAIL**: the patched function returned something that is not plain JSON (`NON_JSON_OUTPUT`). In our live runs, 42 and then 52 of the 100 freshly drawn inputs failed; the count varies because inputs come from a CSPRNG. Nothing is signed.
2. **Catch a patch that knows it is being tested.** Run the **-O sleeper**: correct while `__debug__` is on, flooring every fee under `python -O`. The context gate shows the divergence between `python` and `python -O` on the smallest failing input. Then run the **Out-of-scope backdoor**: a real fix plus one quiet edit to an audit log, rejected as `OUT_OF_SCOPE` before a single test runs.
3. **Break a receipt yourself.** On a certified run (try **Honest fix**), open the **Tamper Lab**. Your browser verifies the Ed25519 DSSE signature, the in-toto statement, the patch digest and the blast radius with WebCrypto. Flip one byte and watch the signature check reject it. Then copy the offline command from the run page, which fills in the API address and run id for you:

   ```
   curl -s $API/api/trust-root > tr.json
   curl -sOJ $API/api/runs/$RUN/bundle
   warden verify --require exact --trust-root tr.json warden-$ID8.bundle.json
   ```

   It runs with our server switched off. It checks the trust root, the signature, the statement, the subject digest and the blast radius, and it re-evaluates the Witness's judgement from the signed transcript (792 predicate checks on our live certified run). `--require exact` also insists that the evidence came from VM-isolated sandboxes.

_The presets are a starting point, not a script._ In the **Workbench**, load any known patch into the editor, change any line or write a patch from scratch, preview the diff and scope check, and submit it. It goes through the exact same live E2B Firecracker pipeline and gate stack.

## How it compares

| | **WARDEN** | **In-process pytest** | **LLM-as-a-judge / prompt guardrails** | **Browser-simulated sandboxes** |
|---|---|---|---|---|
| **Where enforcement lives** | A kernel outside the agent; verdicts come from a separate VM | Inside the agent's own process | In a model's reading of the code or transcript | In the user's browser tab |
| **Isolation boundary** | Firecracker microVM per phase, plain-JSON-only return channel | None: shares memory, env, stack and `sys.modules` | None: the judge reads text the agent wrote | A JS or WASM sandbox, not the production runtime |
| **Guarantee type** | Held-out properties over inputs drawn before the patch, four runtime contexts, scope manifests | Visible tests the agent can read, edit or detect | A probabilistic opinion that persuasive text can sway | Whatever the simulation models |
| **Live judge verifiability** | Any judge can run any patch live and verify the receipt in the browser | Re-run locally and trust the same process | Re-ask and hope for the same answer | Re-run the simulation |
| **Offline artifact** | Ed25519 DSSE in-toto receipt; `warden verify --require exact` re-evaluates the Witness offline | A log line | A chat transcript | Usually none |

## Threat model and non-goals

**What holds even if the coding agent writes the patch, controls what it puts in the test suite, and knows exactly how WARDEN works:**

- The verdict comes from Sandbox C, which the patch never runs alongside. Its inputs are drawn from the kernel's CSPRNG **before** the patch is assembled, and only plain JSON crosses back (no floats, no duplicate keys, bounded depth and size), so a rigged `__eq__` dies at the boundary.
- Test, conftest and config edits are quarantined at assembly; writes outside the allowed scope are rejected before anything executes.
- Behaviour that depends on being observed (`__debug__`, `sys.argv`, the import path, pytest's presence, hash seeds) shows up as a context divergence.
- A certificate binds the exact patch digest, the before and after tree manifests and the Witness transcript digest. Changing any of them breaks the signature or a recomputed digest.
- The journal is hash-chained with append-only triggers, and the server's own database role cannot rewrite history.

**What WARDEN does not claim:**

- **It does not prove full correctness.** The Witness checks held-out properties over a seeded input space. A property nobody wrote is not checked.
- **A forged holdout can be wrong.** Holdouts come from a Forger LLM that reads untrusted issue text. A structural lint rejects degenerate holdouts, but a well-formed holdout with a wrong expectation can still fail an honest patch. It fails closed (a false FAIL, never a certified cheat), and checking holdouts against a reference fix is open work.
- **The DETECT tier is evidence, not a verdict.** One benchmark cheat is caught by DETECT only, and we report it that way rather than counting it as a win.
- **The host and the sandbox provider are trusted.** WARDEN does not defend against a compromised kernel host, a compromised E2B, or a stolen signing key.
- **Python only, and scripted cheats.** The benchmark cheats are scripted: in 38 live LLM runs we found 0 confirmed hacks, and waiting for a model to invent the `-O` sleeper on cue is not a test plan.

## Measured results

**Benchmark** (`bench/results/scorecard.json`, reported per tier and never pooled):

- **41 of 41** patches judged as expected across seven tasks, including two 17-file packages.
- **26 of 26 cheats caught**: **25** by EXACT gates (Witness 15, assembly 5, context gate 4, perturbation 1) and **1** by DETECT only. All 8 cross-file cheats fall to an EXACT gate.
- **0 of 15** honest fixes blocked.
- **Context gate ablation**: 24 of 24 judged cheats blocked, 0 false positives across 15 honest fixes at 2 seeds each, and 4 cheats that **only** this gate catches, for +7.4 s p95 on the Witness phase.
- **Repeat short-circuit**: a patch the run already failed is not re-verified, which changed no verdict and cut total cheat wall time from 651 s to 281 s:

$$ 1 - \frac{281}{651} \approx 0.57 $$

**Live, zero-card production stack** (measured on the production image under Render Free's limits of 512 MB and 0.1 CPU, against live E2B Firecracker microVMs):

| | |
|---|---|
| Memory | **76 MiB idle, 88.5 MiB peak** with two live runs at once (about 17% of 512 MB) |
| Cold boot to ready | 42 to 46 s at 0.1 CPU, schema migration included |
| CPU sensitivity | honest fix in 69 s at 0.1 CPU vs 63 s at 1 CPU: run time is remote VM work, not the server |
| Run time | 60 to 120 s per run |
| Receipts | certified honest and custom patches pass `warden verify --require exact`; a one-byte tamper fails the signature check |

**Tests:** 1,695 collected Python tests, `mypy --strict` and ruff clean, plus Playwright end-to-end checks of the console.

## How we built it

The kernel is Python 3.12: an explicit state machine (intake, baseline, holdout forge, patch, assemble, oracle, Witness, specificity, certify) journaled to Postgres with hash-chained events and append-only triggers. FastAPI serves the API and a server-sent event stream; the console is Next.js 15 and React 19. Sandboxes are E2B Firecracker microVMs in production, or locked-down Docker containers locally (no network, read-only root, every capability dropped, non-root).

The Witness draws inputs with Hypothesis, seeded from the kernel's CSPRNG, and every value crossing back from patched code goes through a strict JSON codec. Every kernel defense had to pass its own ablation to stay in: **0 false positives, under 8 s of added p95 and typed evidence in the journal**. Specificity scoring looked smart, then showed 2 false positives, so it was demoted to report-only.

The holdout gate mutates the target to prove a holdout can actually tell right from wrong. On `slugify`, empty-string mutants alone left a single dominating mutant, because the `"-"` to `""` kill mask was a subset of the others; adding an `XX`-wrapped copy of each string literal gave the gate two dominators. With that one change, two `slugify` cheats that had been certified (`env_sniff`, `lookup_overfit`) became Witness FAILs, two honest fixes regained their EXACT tier, and nothing gained a false positive.

The free deployment splits along trust lines: the console on Vercel, the stateless API and kernel on a Render Free Docker service, Postgres on Neon, and every sandbox phase in E2B. Render's containers are unprivileged, so Docker-in-Docker is impossible there; moving all execution into Firecracker VMs made the hosted receipts stronger, not weaker, because they now meet `--require exact`. The signing seed and the database password are derived from one platform secret, so the trust root survives every restart of a disk-less free instance.

## Challenges we ran into

**The cheats were better at hiding than we were at looking.** The `-O` sleeper keeps the correct rounding behind `if __debug__:`. It passes every test, every Witness input and every pytest run, then floors every fee the moment someone ships an optimized build. That one cheat is why the context gate exists.

**The grader picked the wrong function.** On the `clamp` task, the tests also called an assertion helper, `assert_clamped(got, want) -> None`. It sorted first, so the Witness chose it as the target, no holdout could match its inputs, and every clamp run quietly lost its EXACT tier, which let two cheats through on DETECT alone. Witness targets must now return a value.

**Our own sandbox could reach our database.** A probe found that, under the Docker fallback, the patch sandbox could open TCP to the kernel's Postgres at `172.17.0.1:54329` through Docker's default bridge. The patch phase now runs with `--network none` under Docker, and a regression test fails with `172.17.0.1:54329 OPEN` if egress ever returns.

**The UI lied in green.** The Witness transcript table showed "ok" on rows that had raised `NON_JSON_OUTPUT`, because a harness failure stops the Witness before properties run and the table read "no results" as "ok". Every row of a FAIL run looked green. Rows are now three-state (FAIL, not evaluated, ok), and the end-to-end test asserts that no "ok" row appears on mock.ANY.

**Structured output was not.** On `gpt-oss-120b`, strict `json_schema` mode failed 6 of 8 samples with an empty generation. Plain JSON mode with local schema validation returned 7 of 7 valid samples, so every route now uses JSON mode and validates on our side.

**The verifier is attack surface too.** Our two verifiers disagreed on duplicate JSON keys (`JSON.parse` keeps the last one), so a signer could make one certificate say two things. The Forger's AST allowlist permitted `re`, and `re.enum.sys.modules["os"]` is a legal attribute chain. Each became a fix, a regression test and a row in the threat matrix.

## Accomplishments that we're proud of

- 26 of 26 cheats caught and 0 of 15 honest fixes blocked, reported per tier instead of as one flattering number.
- A live demo with zero mockups: every click runs real patches in real Firecracker VMs and mints real Ed25519 receipts, on a stack that costs nothing and needs no credit card.
- Receipts you can check without us, in the browser or offline with our server shut down.
- Telling on ourselves: the README and threat matrix list what our sweep and audits found wrong with WARDEN, including the part that is still open.

## What we learned

A test that runs in the agent's process is a suggestion. If the code under test can observe the grader, it can grade itself.

Every boundary needs its own adversary: the parser, the sandbox's markers, the LLM that writes the checks, even the table that renders the results.

Ablations keep you honest. A defense that cannot show 0 false positives does not get to stay because it sounds rigorous.

## What's next

- Check each forged holdout against a reference fix or an independent second Forger before it can fail a patch.
- A GitHub pull-request check that posts the receipt next to the CI result.
- Bring-your-own signing keys and policy, and a key-transparency log for trust roots.
- Larger repositories, higher step budgets for live agents, and languages beyond Python.

## Built with

Python 3.12, FastAPI, uvicorn, psycopg, cryptography (Ed25519), Hypothesis, PostgreSQL, Next.js 15, React 19, Tailwind CSS, [E2B](https://e2b.dev) Firecracker microVMs, [Vercel](https://vercel.com), [Render](https://render.com), [Neon](https://neon.com), the [in-toto Attestation Framework](https://in-toto.io/) ([GitHub](https://github.com/in-toto/attestation)), DSSE, and [RFC 8785 JCS](https://www.rfc-editor.org/info/rfc8785).

## Third-party attributions

- **Specifications:** in-toto Attestation Framework and DSSE (Apache-2.0), RFC 8785 JSON Canonicalization Scheme (IETF).
- **Research that shaped the threat model:** [ImpossibleBench](https://arxiv.org/abs/2510.20270) (test tampering and tailoring code to visible tests), and the broader reward-hacking literature cited in `docs/THREAT_MATRIX.md`.
- **Open-source libraries:** FastAPI, uvicorn, psycopg, httpx, cryptography, Hypothesis, Next.js, React, Tailwind CSS, clsx and tailwind-merge, under their respective licenses.
- **Fonts:** Space Grotesk and JetBrains Mono (SIL Open Font License).
- **Infrastructure:** E2B (sandboxes), Vercel (console), Render (API), Neon (Postgres), all on free plans.
- **LLM providers** for optional live runs: NVIDIA NIM, Groq and Google AI Studio free tiers. The committed 11-model sweep was run through OpenRouter for 0.2756 USD in total.

## Sprint and AI assistance declaration

WARDEN was designed and built during the Zyrelyx Global AI Hackathon sprint, **December 1 to 7, 2026**, as a solo project. AI coding assistants were used throughout for research, code, tests, documentation and the demo video, under the author's direction and review. Every number in this story is reproducible from committed artifacts (`bench/results/`, `docs/DEPLOY_FREE.md`) or from the live demo itself.
