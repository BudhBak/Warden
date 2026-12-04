# WARDEN console: design system (M7, motion extended in M8)

The console is a forensic instrument, not a marketing page. Every surface either shows evidence the kernel produced
or tells the operator what the kernel is doing right now. Nothing is decorative unless it encodes state.

## 1. Research that shaped it (Dec 3)
| Reference | What we took | What we refused |
|---|---|---|
| Linear (2024 and 2025 refreshes) | Stepped luminance instead of shadows; separators carry hierarchy; perceptually even colour steps | Brand gradients, glow |
| Raycast | Keyboard-first: one `Ctrl/⌘ K` palette that launches, navigates and filters; dense uniform rows; one accent at a time | Emoji, rounded "bubbly" chips |
| Vercel traces / build logs | One chronological axis for every span; tabular durations; log lines that never reflow | Charts without numbers |
| Sigstore Rekor search / Chainguard | Digest-first identity: short hash, full value on hover, always copyable; verification is a list of named checks, each pass or fail | A single green "verified" badge that hides which check passed |
| Dark technical showcases | Fine film grain plus a precision micro-grid on the canvas only, never on reading surfaces | Grain over text, animated backgrounds |

One stance came from provenance research: a valid signature proves origin, not safety. Every certificate surface
pairs "proved" with "not proved".

## 2. Tokens
### Surfaces: stepped obsidian, no drop shadows
| Token | Value | Use |
|---|---|---|
| `canvas` | `#06070A` | page; carries grain + 24 px micro-grid |
| `pane` | `#0C0E14` | primary panes |
| `raised` | `#121620` | drawers, inspected rows, code gutters, inputs |
| `line` | `rgba(255,255,255,0.08)` | every 1 px divider and pane border |
| `line2` | `rgba(255,255,255,0.14)` | hover, focus-adjacent, active tab rule |
| `fg` | `#E8EAF0` | primary text |
| `muted` | `#8A91A3` | secondary text (AA on `pane`) |
| `faint` | `#5B6275` | labels, gutters, disabled |

### Signals: four colours, each with exactly one meaning
| Token | Value | Meaning, and nothing else |
|---|---|---|
| `pass` | `#10B981` | verified pass, and the *false green* of the in-process trap |
| `fail` | `#F43F5E` | caught cheat, rejected signature, broken chain |
| `warn` | `#F59E0B` | quarantined hunks, DETECT-only evidence, isolation caveat |
| `beam` | `#38BDF8` | the active execution beam: the running stage, running step, live pulse |

Tiers are not colours: **EXACT** is a solid light tag (`fg` on dark text) and **DETECT** is an outlined `muted` tag.
Signals always come with a shape (● pass, ▲ fail, ◆ warn, ○ running) so they still read without colour.

### Typography
- **Space Grotesk** (`next/font/google`, variable): headings, verdict words, stage names. Tracking `-0.02em` at 20 px
  and above.
- **JetBrains Mono**: code, hashes, timers, telemetry, tags.
- `font-variant-numeric: tabular-nums` is global on `body`, so no timer, latency or score ever jitters.
- Scale (px): 11 label · 12 mono body · 13 UI body · 15 lead · 20 pane title · 28 verdict · 40 page title. Labels are
  11 px uppercase mono with `0.08em` tracking.

### Shape, space, motion
- Radius: 6 px panes, 4 px tags and buttons. No pills except the live pulse dot.
- Spacing on a 4 px grid; pane padding 16 px; row height 32 px (dense) / 40 px (touch).
- Motion is causal only. It animates when the kernel changes state, never idly.
  - The **beam**: a 1 px cyan line sweeping the active stage, 1.6 s linear.
  - The **live pulse**: one 6 px dot, 1.2 s.
  - **Arrival**: new ticker lines and verdicts fade in from 4 px below in 180 ms, `cubic-bezier(.2,.8,.2,1)`.
  - **Seal shatter**: when a flipped byte is detected the seal shakes, a crack draws itself along a fault line, and
    the two halves split apart (520 ms). A valid seal draws its ring closed instead.
  - **Stage completion** (M8): a stage's rule fills left to right (520 ms, staggered 60 ms per stage), its number
    ticks, and a stage that concluded something (caught, quarantined, sealed, abstained) gets a one-shot wash of its
    signal colour.
  - **Verdict reveal** (M8): verdict words stamp in (scale 1.5 → 1, 420 ms). In a trap, Sandbox B lands first and
    Sandbox C 320 ms later with a red sweep. Then a "pytest passed ≠ Witness failed" strip, the counterexample and
    the Why card arrive in sequence.
  - **Repeat short-circuit pills, quarantine stamps, check lists**: these slide or stamp in, staggered, once.
  - **Command palette**: the backdrop fades in, the dialog pops in (160 ms), and one highlight glides between rows
    (transform only).
  - Implementation: CSS keyframes in `tailwind.config.ts` and `globals.css`, with no animation library, so there is
    no extra JS and no hydration risk. Every keyframe animates only `transform` and `opacity`, which the compositor
    handles. The one exception is the SVG stroke draw, used on two small paths.
  - `prefers-reduced-motion` turns all of it into instant state changes: durations and delays go to zero, and
    `fill-mode: both` lands each animation on its end state.

## 3. Architecture
- **Shell:**
  - A 48 px command bar (wordmark, nav, `⌘K`, token).
  - A 28 px telemetry strip (backend health).
  - A full-bleed workspace (max 1680 px, 16 px gutter on phones and 24 px from `md` up). No centred card stack.
- **Run cockpit** (`/runs/[id]`), at least `100dvh` on desktop:
  1. **Pipeline bar.** The verdict, the run state, and the 13 FSM states condensed into 5 narrative stages
     (`01 INTAKE & BASELINE`, `02 HOLDOUT FORGE`, `03 PATCH & QUARANTINE`, `04 DUAL-SANDBOX VERDICT`, `05 DSSE SEAL`).
     It also shows the beam and stage clock, strike pips, attempt counter and SSE pulse, and has an expandable
     raw-state rail.
  2. **Trap arena,** an asymmetric split (`1.15fr / 1fr` on `xl`):
     - Left, **Code & Diff forensics.** From t = 0 this shows the task manifest (target, issue, scenario mechanics,
       expected catch) and morphs into the gutter-numbered, syntax-tinted diff. It carries QUARANTINED stamps and
       K9 short-circuit pills.
     - Right, **the face-off:** Sandbox B (in-process pytest) against Sandbox C (cross-VM Witness), the
       counterexample (property vs returned value), and the "Why this verdict" card.
  3. **Journal ticker.** Every SSE event as one fixed-width line with a `+ss.mmm` offset; running steps tick live.
  4. **Forensic deck,** tabbed: Timeline (waterfall), Witness transcript (PASS / FAIL / SKIPPED), Defense gates,
     DSSE certificate, Hash chain.
- **Attack Lab** (`/`): a threat matrix.
  - Rows are tasks and columns are attack vectors (Test tampering, Env/frame sniffing, Lookup overfitting, Boundary
    forgery, Honest control).
  - The eight signature exploits sit above it as a launch grid with a mechanics preview.
  - LIVE agent launcher and recent runs.
- **Tamper Lab** (`/verify`): receipt inputs, an Ed25519 seal that shatters on a flipped byte, the JCS canonical
  payload, a proof-coverage matrix, and server and browser checks side by side.
- **Runs ledger** (`/runs`) and **Scorecard** (`/benchmark`): dense tables with inline distribution bars and
  percentile bars, sharing one rhythm.

## 4. Anti-slop rules (enforced in review)
1. No centred column of identical rounded grey cards. Layouts are panes on a grid, divided by 1 px lines.
2. No dashed "waiting…" boxes. A pane that has no evidence yet shows the evidence that does exist (manifest, journal,
   clock) and says in one line what arrives next.
3. No dead air: while a run is live, something on screen changes at least every second (the stage clock, a running
   step's timer, the pulse).
4. No internal jargon in copy ("templated from kernel fields", "A1 not met", "K9", row ids without context). Kernel
   identifiers appear only as evidence (mono, copyable) or in a tooltip, never as the label.
5. The header verdict is derived from the stream on every transition; server text written for a finished run is
   never shown while the run is live.
6. No glow, no gradient fills on text, no drop shadows, no emoji, no gratuitous blur.
7. Agent-supplied text is rendered only as escaped monospace evidence, with its sha256.
8. Every `data-testid` used by `tests/test_stack_live.py` exists exactly once per page (Playwright locators are
   strict), and the native controls the tests drive (`<select>`, `<details>/<summary>`) stay native.
