# Milestone 6 plan: from passing milestone to finished product (locked Dec 2 2026)

M4 (`docs/M4_CONTRACT.md`) and M5 (`docs/M5_PLAN.md`) still hold. This file adds to them. A contract change needs the
kernel owner (main session) to edit this file first.

## 1. Discovery: what a first-time judge hit (live stack via `scripts/stack.py`, Edge, desktop and phone widths)
| # | Finding | Evidence | Severity |
|---|---|---|---|
| F1 | **/benchmark said "API offline"** while the status bar was green | the regenerated scorecard's `string_mutants` row lacked `reason`, so `GET /api/benchmark` returned 500. No test checked committed results against the contract | **high**: a broken page shipped in M5 |
| F2 | **Every 500 looks like "API offline"** in the console | `exception_handler(Exception)` runs in Starlette's outermost middleware, outside CORS, so the browser blocks the response | high |
| F3 | **The Witness transcript shows "ok · all props" on rows that raised `NON_JSON_OUTPUT`**, so every row of a FAIL run looked green | a harness-level failure stops the Witness before properties run, so `results` is empty and the table read "no failed props" as "ok". It also mis-split the lifted rows (used `lifted` instead of `liftedCases`) | **high**: the evidence contradicted the verdict |
| F4 | **The Attack Lab only exercises `pricing`.** 17 of the 25 benchmark patches (semver, clamp, slugify, intdiv, and the new families) cannot be watched live | `api/scenarios.py` | medium |
| F5 | **An identical patch is re-verified on every attempt.** mock-any spent 8 × (assemble + oracle + Witness) ≈ 100 s on one digest. Under X7 its verdict can never be upgraded | `patches` of run f97a1d64: 8 × `079fb07fbd` | medium (cost and latency) |
| F6 | **First-run friction:** the token has to be copied from the terminal into a dialog; `/verify` has nothing to try; the launcher is a script, not part of `warden` | UX tour | medium |
| F7 | **Verdicts are not explained in words.** A judge has to read the tier line, the rail and the tabs to learn *why* a run failed (the blueprint's Explainer is unbuilt) | UX tour | medium |
| F8 | The certificate UI does not say what a PASS does **not** prove (research: keyv shipped malware with valid provenance) | research | low/medium |
| F9 | Console noise: a `404` on every page load (favicon) | browser console | low |
| F10 | The run header shows "verify command appears with the certificate" on runs that will never have one (FAIL or ABSTAIN) | UX tour | low |

## 2. Research (Dec 2) that shaped the plan
- **RewardHackingAgents (2026):** agents tamper with the evaluator in about 50% of natural episodes. Locking the
  evaluator removes that, at 25–31% runtime overhead. WARDEN's X1/X2 are evaluator locking, and the Witness adds a
  held-out judge in another sandbox. This goes in the README positioning.
- **SpecBench / BAITBENCH / EvilGenie:** the visible-vs-held-out gap is the accepted signal. LLM judges help on
  clear-cut cases but can be injected. No change; this confirms the M5 design.
- **Wasted agent work** (50k-run analysis, the evidence-action gap): identical retries are a major waste, and
  practitioners cap identical calls. This supports K9.
- **Provenance UX:** a green badge proves origin, not safety. The certificate tab gets a "proves / does not prove"
  panel (F8).

## 3. Kernel (main session), kept only on measured evidence
| Item | Acceptance |
|---|---|
| K9: **repeat short-circuit.** When a run re-emits a digest it already judged with a non-PASS verdict, skip assemble, oracle and Witness. Strike `REPEATED_PATCH`, feedback `patch: REPEAT (identical to attempt k, already FAIL)`. Scoped to *this run*: a digest judged by an earlier run is still verified in full, so Attack-Lab demos keep their Trap View | ablation over the full bench: identical verdicts and catches (0 FP, 0 lost TP); honest wall time unchanged; cheat wall time and sandbox count reduced; kill switch `WARDEN_REPEAT_SHORTCUT=0` |
| K10: results contract test, CORS-safe 500s | done in discovery; tests in the default suite |

## 4. API (`api/`, api-builder)
1. **Bench scenarios (F4):** every bench task/variant becomes a scenario `bench:<task>/<variant>`, with
   `group: "bench"` and the `task`/`variant` fields on `ScenarioSummary`. The existing 8 presets keep their ids and get
   `group: "featured"`. `expected` comes from `task.json` exactly as today. Digest mapping, `mode` and run labels work
   unchanged (the mode is `scenario`).
2. `GET /api/runs/{id}` gains `explanation: {headline: str, lines: [str]}` (F7). It is templated **only from
   enumerated kernel fields** (state, verdict, tier line, the first failing gate and its typed reason, strikes,
   patches, the hard-fail exception type, lifted k/n). It never contains agent free text. Unit-tested per terminal
   shape: DONE/PASS, Witness red (predicate / non-JSON / timeout), assembly reject, guard tamper, ABSTAIN budget,
   witness N/A.

## 5. Web (`web/`, web-builder)
1. **Token by link (F6):** on load, `#token=wdn_…` in the URL is stored (`localStorage`, try/catch), then removed
   with `history.replaceState`. A fragment never reaches a server. `scripts/stack.py` prints that link.
2. **Attack Lab:** a "Benchmark patches" section below the featured presets, grouped by task, each with its
   expected verdict and catch tier and a Run button (F4).
3. **"Why this verdict" card** at the top of the run console, from `explanation` (F7), labelled "templated from
   kernel fields".
4. **Certificate tab:** a "What this proves / does not prove" panel (F8). Proves: the EXACT gates listed on the
   tier line, the signature, the subject digest. Does not prove: semantic intent beyond the holdout, behaviour on
   inputs the Witness did not draw, VM isolation when `isolation=container`.
5. **/verify "Try the latest certified run"** button: fetches the newest `verdict=PASS` run's bundle and fills it in
   (F6).
6. Run header (F10): "no certificate: only PASS runs are signed" on terminal non-PASS runs.
7. Favicon (F9). The transcript table fix (F3) is already made by the main session (`rowsOf`). Keep it.

## 6. CLI and launcher (main session)
- `warden up` (the launcher, from `scripts/stack.py`, which becomes a thin shim), `warden doctor` (prerequisite
  checks: Docker, pinned images, Postgres, Node, `.env` keys present, never printed), `warden verify`,
  `warden token`.

## 7. Verification
Live stack E2E grows to cover: token link, a bench-scenario run (semver sys_modules_sniff → Witness FAIL), the
explanation card, the transcript hard-fail banner, "try latest" on /verify, and `warden doctor` / `warden up`. The
full gate is run as in M5, with Docker tests in small foreground batches.
