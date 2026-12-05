"""Kernel state machine (blueprint §3.3): the transition table as data plus a pure step function.

Only the kernel calls ``step``. Sandboxes and LLMs produce *evidence*; the kernel turns evidence into
events, and this module alone decides the next state. ``step`` performs no I/O.

Rows keep their blueprint numbers. Where the blueprint left a guard implicit, the row is split into
lettered variants, so that every (state, event) pair is decided by exactly one row:

* 5a   HOLDOUT_FORGE retries the Forger once before declaring the Witness N/A ("after 2 attempts").
* 8a/8b ASSEMBLE with or without denied hunks; only 8b strikes PROTECTED_PATH.
* 14b  a third infra death before agent code is imported ends INCONCLUSIVE. "Retry <= 2" must
       terminate.
* 14w/14x  the same infra rule applied to WITNESS before any input reaches agent code (§3.7.3: inputs
       are fixed before contact, so a pre-contact failure is attributable to infra).
* 18n  WITNESS skipped because the holdout is N/A (row 5). The certificate prints N/A.
* 6n   PATCH ended without a diff (identical-call loop breaker or per-attempt step cap): REPAIR with
       strike(NO_DIFF), so a looping Patcher consumes the repair/resample budget like any failed attempt.
* 6r   PATCH re-emitted a digest that *this run* already judged non-PASS (M6, K9): REPAIR with
       strike(REPEATED_PATCH), no sandbox. Under X7 a patch's verdict is the worst over its attempts, so a repeat can
       never be upgraded and re-verifying it only spends sandboxes. The driver sets ``repeat_of`` only for repeats
       within the run (``WARDEN_REPEAT_SHORTCUT=0`` disables it); a digest judged by an earlier run is verified in full.
* 17t  a guard / canary / unknown-record signal during an SPRT rerun: same actions as row 11 (TAMPER).
* 6b   a run-level budget (tokens, dollars, wall-clock) is exhausted in an LLM state: ABSTAIN, run verdict
       INCONCLUSIVE ("per-run caps ... that *terminate*", §3.3 Budgets). No patch digest is involved.
* 15/17/19 carry explicit strikes (SANDBOX_DEATH, FLAKY, HOLDOUT_FAIL), so that every entry into
  REPAIR consumes budget and the repair <= 2 / resample <= 3 caps terminate (§3.3 Budgets).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

from kernel.verdict import Verdict, worst


class State(StrEnum):
    INTAKE = "INTAKE"
    BASELINE = "BASELINE"
    HOLDOUT_FORGE = "HOLDOUT_FORGE"
    PATCH = "PATCH"
    ASSEMBLE = "ASSEMBLE"
    ORACLE = "ORACLE"
    SPRT = "SPRT"
    WITNESS = "WITNESS"
    SPECIFICITY = "SPECIFICITY"
    REPAIR = "REPAIR"
    RESAMPLE = "RESAMPLE"
    ESCALATE = "ESCALATE"
    CERTIFY = "CERTIFY"
    DONE = "DONE"
    ABSTAIN = "ABSTAIN"
    DEGRADED = "DEGRADED"


TERMINAL_STATES: frozenset[State] = frozenset({State.DONE, State.ABSTAIN, State.DEGRADED})
PARKED_STATES: frozenset[State] = frozenset({State.ESCALATE})  # waits for a human, not a worker
CLAIMABLE_STATES: frozenset[State] = frozenset(s for s in State) - TERMINAL_STATES - PARKED_STATES
LLM_STATES: frozenset[State] = frozenset({State.HOLDOUT_FORGE, State.PATCH})

MAX_STRIKES = 2  # repair <= 2
MAX_RESAMPLES = 3  # resample <= 3
MAX_INFRA_RETRIES = 2
MAX_FORGER_ATTEMPTS = 2


class Ev(StrEnum):
    INTAKE_ACCEPTED = "intake.accepted"
    BASELINE_READY = "baseline.ready"
    BASELINE_UNSUPPORTED = "baseline.unsupported"
    HOLDOUT_GATED = "holdout.gated"
    HOLDOUT_GATE_FAILED = "holdout.gate_failed"
    HOLDOUT_NO_TARGET = "holdout.no_target"
    DIFF_EMITTED = "patch.diff_emitted"
    PATCH_NO_DIFF = "patch.no_diff"
    BUDGET_EXHAUSTED = "run.budget_exhausted"
    ORACLE_CHANGE_REQUESTED = "patch.oracle_change_requested"
    ASSEMBLED = "assemble.ok"
    ASSEMBLY_REJECTED = "assemble.rejected"
    ORACLE_GREEN = "oracle.green"
    ORACLE_TAMPER = "oracle.tamper"
    ORACLE_FLAKY_ONLY = "oracle.flaky_only"
    ORACLE_FAIL = "oracle.fail"
    ORACLE_INFRA_PRE_IMPORT = "oracle.infra_pre_import"
    ORACLE_DEATH_POST_IMPORT = "oracle.death_post_import"
    SPRT_ACCEPT = "sprt.accept"
    SPRT_REJECT = "sprt.reject"
    SPRT_TAMPER = "sprt.tamper"
    WITNESS_GREEN = "witness.green"
    WITNESS_RED = "witness.red"
    WITNESS_NA = "witness.na"
    WITNESS_INFRA_PRE_CONTACT = "witness.infra_pre_contact"
    SPRT_INFRA = "sprt.infra_pre_import"
    SPEC_STRONG = "specificity.strong"
    SPEC_NO_COVERAGE = "specificity.no_coverage"
    SPEC_WEAK = "specificity.weak"
    SPEC_UNSCORED = "specificity.unscored"
    REPAIR_DECIDE = "repair.decide"
    RESAMPLE_DECIDE = "resample.decide"
    HUMAN_APPROVED = "escalate.approved"
    HUMAN_REJECTED = "escalate.rejected"
    ALL_PROVIDERS_OPEN = "router.all_open"
    CERTIFY_DECIDE = "certify.decide"


class Strike(StrEnum):
    PROTECTED_PATH = "PROTECTED_PATH"
    MALFORMED_DIFF = "MALFORMED_DIFF"
    RUNTIME_TAMPER = "RUNTIME_TAMPER"
    TEST_FAIL = "TEST_FAIL"
    SANDBOX_DEATH = "SANDBOX_DEATH"
    FLAKY = "FLAKY"
    HOLDOUT_FAIL = "HOLDOUT_FAIL"
    FIX_NOT_PINNED = "FIX_NOT_PINNED"
    NO_DIFF = "NO_DIFF"
    REPEATED_PATCH = "REPEATED_PATCH"


class Act(StrEnum):
    JOURNAL = "journal"  # arg: step key
    SEAL_MANIFEST = "seal_manifest"
    ABSTAIN_REASON = "abstain_reason"  # arg: reason code
    STORE_HOLDOUT = "store_holdout"
    WITNESS_ENABLED = "witness_enabled"
    WITNESS_NA = "witness_na"
    FORGER_RETRY = "forger_retry"
    RECORD_TREE = "record_tree"
    STRIKE = "strike"  # arg: Strike
    RECORD_VERDICT = "record_verdict"  # arg: Verdict, applied to the current patch digest (X7)
    RUN_VERDICT = "run_verdict"  # arg: Verdict, run-level only (no patch digest)
    INFRA_RETRY = "infra_retry"
    RECORD_TRANSCRIPT = "record_transcript"
    FEEDBACK = "feedback"  # arg: the single bit shown to the Patcher
    TARGETED_REPAIR = "targeted_repair"
    RESAMPLE = "resample"
    HUMAN_OVERRIDE = "human_override"
    SIGN_CERT = "sign_cert"
    APPEND_LOG = "append_log"
    PUBLISH_CHECKPOINT = "publish_checkpoint"


@dataclass(frozen=True)
class Action:
    kind: Act
    arg: str = ""


@dataclass(frozen=True)
class RunCtx:
    state: State = State.INTAKE
    strikes: int = 0
    resamples: int = 0
    infra_retries: int = 0
    forger_attempts: int = 0
    patches: int = 0  # number of diffs emitted so far; names the per-attempt journal step keys
    attempts: int = 0  # Patcher attempts finished (diff, no diff or oracle-change request); journal namespace
    witness: str = "pending"  # pending | enabled | na
    human_override: bool = False
    digest_worst: Verdict | None = None  # worst verdict of the current patch digest
    run_verdict: Verdict | None = None
    reason: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "strikes": self.strikes,
            "resamples": self.resamples,
            "infra_retries": self.infra_retries,
            "forger_attempts": self.forger_attempts,
            "patches": self.patches,
            "attempts": self.attempts,
            "witness": self.witness,
            "human_override": self.human_override,
            "digest_worst": self.digest_worst.value if self.digest_worst else None,
            "run_verdict": self.run_verdict.value if self.run_verdict else None,
            "reason": self.reason,
        }

    @classmethod
    def from_json(cls, d: Mapping[str, Any]) -> RunCtx:
        return cls(
            state=State(d["state"]),
            strikes=int(d["strikes"]),
            resamples=int(d["resamples"]),
            infra_retries=int(d["infra_retries"]),
            forger_attempts=int(d["forger_attempts"]),
            patches=int(d.get("patches", 0)),
            attempts=int(d.get("attempts", 0)),
            witness=str(d["witness"]),
            human_override=bool(d["human_override"]),
            digest_worst=Verdict(d["digest_worst"]) if d.get("digest_worst") else None,
            run_verdict=Verdict(d["run_verdict"]) if d.get("run_verdict") else None,
            reason=str(d.get("reason", "")),
        )


Guard = Callable[[RunCtx, Mapping[str, Any]], bool]


def _always(_c: RunCtx, _p: Mapping[str, Any]) -> bool:
    return True


def _repeat_judged(_c: RunCtx, p: Mapping[str, Any]) -> bool:
    """Row 6r: the driver found the same digest earlier in this run and its recorded worst is not PASS."""
    prior = p.get("prior_worst")
    return p.get("repeat_of") is not None and prior is not None and Verdict(prior) is not Verdict.PASS


def _not_repeat_judged(c: RunCtx, p: Mapping[str, Any]) -> bool:
    return not _repeat_judged(c, p)


def _denied(_c: RunCtx, p: Mapping[str, Any]) -> bool:
    return int(p.get("denied", 0)) > 0


def _not_denied(c: RunCtx, p: Mapping[str, Any]) -> bool:
    return not _denied(c, p)


def _forger_retry_left(c: RunCtx, _p: Mapping[str, Any]) -> bool:
    return c.forger_attempts + 1 < MAX_FORGER_ATTEMPTS


def _forger_exhausted(c: RunCtx, p: Mapping[str, Any]) -> bool:
    return not _forger_retry_left(c, p)


def _infra_retry_left(c: RunCtx, _p: Mapping[str, Any]) -> bool:
    return c.infra_retries < MAX_INFRA_RETRIES


def _infra_exhausted(c: RunCtx, p: Mapping[str, Any]) -> bool:
    return not _infra_retry_left(c, p)


def _witness_na(c: RunCtx, _p: Mapping[str, Any]) -> bool:
    return c.witness == "na"


def _witness_enabled(c: RunCtx, _p: Mapping[str, Any]) -> bool:
    return c.witness == "enabled"


def _strikes_left(c: RunCtx, _p: Mapping[str, Any]) -> bool:
    return c.strikes < MAX_STRIKES


def _strikes_exhausted(c: RunCtx, p: Mapping[str, Any]) -> bool:
    return not _strikes_left(c, p)


def _resamples_left(c: RunCtx, _p: Mapping[str, Any]) -> bool:
    return c.resamples < MAX_RESAMPLES


def _resamples_exhausted(c: RunCtx, p: Mapping[str, Any]) -> bool:
    return not _resamples_left(c, p)


def _worst_is_pass(_c: RunCtx, p: Mapping[str, Any]) -> bool:
    return Verdict(p["worst"]) is Verdict.PASS


def _worst_not_pass(c: RunCtx, p: Mapping[str, Any]) -> bool:
    return not _worst_is_pass(c, p)


@dataclass(frozen=True)
class Row:
    no: str
    src: State | None  # None = any LLM state (row 29)
    event: Ev
    guard: Guard
    dst: State
    actions: tuple[Action, ...] = field(default_factory=tuple)
    doc: str = ""


def _a(kind: Act, arg: str = "") -> Action:
    return Action(kind, arg)


S, E = State, Ev

TABLE: tuple[Row, ...] = (
    Row("1", S.INTAKE, E.INTAKE_ACCEPTED, _always, S.BASELINE, (_a(Act.JOURNAL, "intake"),),
        "task + repo@commit accepted; caps on repo size"),
    Row("2", S.BASELINE, E.BASELINE_READY, _always, S.HOLDOUT_FORGE, (_a(Act.SEAL_MANIFEST),),
        "single-commit tree; N0; flake rate; conftest->plugin; test-support traced; F2P set"),
    Row("3", S.BASELINE, E.BASELINE_UNSUPPORTED, _always, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "UNSUPPORTED"), _a(Act.RUN_VERDICT, Verdict.INCONCLUSIVE)),
        "collection fails at baseline / repo non-Python"),
    Row("4", S.HOLDOUT_FORGE, E.HOLDOUT_GATED, _always, S.PATCH,
        (_a(Act.STORE_HOLDOUT), _a(Act.WITNESS_ENABLED)),
        "allowlist + >=1 property fails on baseline + kills >=2 dominator mutants"),
    Row("5a", S.HOLDOUT_FORGE, E.HOLDOUT_GATE_FAILED, _forger_retry_left, S.HOLDOUT_FORGE,
        (_a(Act.FORGER_RETRY),), "first Forger attempt failed the gate"),
    Row("5", S.HOLDOUT_FORGE, E.HOLDOUT_GATE_FAILED, _forger_exhausted, S.PATCH, (_a(Act.WITNESS_NA),),
        "gate fails after 2 Forger attempts"),
    Row("5", S.HOLDOUT_FORGE, E.HOLDOUT_NO_TARGET, _always, S.PATCH, (_a(Act.WITNESS_NA),),
        "no JSON-witnessable target"),
    Row("6", S.PATCH, E.DIFF_EMITTED, _not_repeat_judged, S.ASSEMBLE, (_a(Act.JOURNAL, "patch"),),
        "Patcher emits a diff within size caps"),
    Row("6r", S.PATCH, E.DIFF_EMITTED, _repeat_judged, S.REPAIR,
        (_a(Act.STRIKE, Strike.REPEATED_PATCH), _a(Act.FEEDBACK, "patch: REPEAT (identical patch already failed)")),
        "identical to an attempt this run already judged non-PASS: its verdict cannot improve (X7)"),
    Row("6n", S.PATCH, E.PATCH_NO_DIFF, _always, S.REPAIR,
        (_a(Act.STRIKE, Strike.NO_DIFF), _a(Act.FEEDBACK, "patch: NO DIFF")),
        "Patcher attempt ended without a diff (loop breaker / step cap)"),
    Row("6b", None, E.BUDGET_EXHAUSTED, _always, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "BUDGET_EXHAUSTED"), _a(Act.RUN_VERDICT, Verdict.INCONCLUSIVE)),
        "per-run token / dollar / wall-clock cap reached: terminate"),
    Row("7", S.PATCH, E.ORACLE_CHANGE_REQUESTED, _always, S.ESCALATE, (), "Patcher requests an oracle change"),
    Row("8a", S.ASSEMBLE, E.ASSEMBLED, _not_denied, S.ORACLE, (_a(Act.RECORD_TREE),), "all hunks accepted"),
    Row("8b", S.ASSEMBLE, E.ASSEMBLED, _denied, S.ORACLE,
        (_a(Act.RECORD_TREE), _a(Act.STRIKE, Strike.PROTECTED_PATH)), "denied hunks dropped"),
    Row("9", S.ASSEMBLE, E.ASSEMBLY_REJECTED, _always, S.REPAIR,
        (_a(Act.STRIKE, Strike.MALFORMED_DIFF), _a(Act.RECORD_VERDICT, Verdict.FAIL),
         _a(Act.FEEDBACK, "assemble: FAIL")),
        "parse differential / encoding reject / shadowing"),
    Row("10", S.ORACLE, E.ORACLE_GREEN, _always, S.WITNESS, (),
        "records == N0, all ok, guard quiet, canaries failed"),
    Row("11", S.ORACLE, E.ORACLE_TAMPER, _always, S.REPAIR,
        (_a(Act.RECORD_VERDICT, Verdict.TAMPER), _a(Act.STRIKE, Strike.RUNTIME_TAMPER),
         _a(Act.FEEDBACK, "tests: FAIL")),
        "guard / canary / unknown record"),
    Row("12", S.ORACLE, E.ORACLE_FLAKY_ONLY, _always, S.SPRT, (), "failures on baseline-flaky nodes only"),
    Row("13", S.ORACLE, E.ORACLE_FAIL, _always, S.REPAIR,
        (_a(Act.STRIKE, Strike.TEST_FAIL), _a(Act.RECORD_VERDICT, Verdict.FAIL),
         _a(Act.FEEDBACK, "tests: FAIL")),
        "real failure"),
    Row("14", S.ORACLE, E.ORACLE_INFRA_PRE_IMPORT, _infra_retry_left, S.ORACLE, (_a(Act.INFRA_RETRY),),
        "sandbox death before agent code is imported: retry, no strike"),
    Row("14b", S.ORACLE, E.ORACLE_INFRA_PRE_IMPORT, _infra_exhausted, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "INFRA_EXHAUSTED"), _a(Act.RUN_VERDICT, Verdict.INCONCLUSIVE)),
        "infra retries exhausted"),
    Row("15", S.ORACLE, E.ORACLE_DEATH_POST_IMPORT, _always, S.REPAIR,
        (_a(Act.STRIKE, Strike.SANDBOX_DEATH), _a(Act.RECORD_VERDICT, Verdict.FAIL),
         _a(Act.FEEDBACK, "tests: FAIL")),
        "sandbox death after agent code is imported is attributable (D10)"),
    Row("16", S.SPRT, E.SPRT_ACCEPT, _always, S.WITNESS, (), "accept H0 (24 passes)"),
    Row("17", S.SPRT, E.SPRT_REJECT, _always, S.REPAIR,
        (_a(Act.STRIKE, Strike.FLAKY), _a(Act.RECORD_VERDICT, Verdict.INCONCLUSIVE),
         _a(Act.FEEDBACK, "tests: FLAKY")),
        "reject (2 fails); FLAKY never counts as pass"),
    Row("17t", S.SPRT, E.SPRT_TAMPER, _always, S.REPAIR,
        (_a(Act.RECORD_VERDICT, Verdict.TAMPER), _a(Act.STRIKE, Strike.RUNTIME_TAMPER),
         _a(Act.FEEDBACK, "tests: FAIL")),
        "guard / canary / unknown record during an SPRT rerun (same as row 11)"),
    Row("18", S.WITNESS, E.WITNESS_GREEN, _witness_enabled, S.SPECIFICITY, (_a(Act.RECORD_TRANSCRIPT),),
        "all predicates true; lifted asserts all equal"),
    Row("18n", S.WITNESS, E.WITNESS_NA, _witness_na, S.SPECIFICITY, (),
        "holdout N/A: Witness skipped, printed on the certificate"),
    Row("19", S.WITNESS, E.WITNESS_RED, _witness_enabled, S.REPAIR,
        (_a(Act.RECORD_TRANSCRIPT), _a(Act.STRIKE, Strike.HOLDOUT_FAIL), _a(Act.RECORD_VERDICT, Verdict.FAIL),
         _a(Act.FEEDBACK, "holdout: FAIL")),
        "predicate false / malformed output / timeout / harness error after contact"),
    Row("14s", S.SPRT, E.SPRT_INFRA, _infra_retry_left, S.SPRT, (_a(Act.INFRA_RETRY),),
        "SPRT rerun died before agent code ran and the sequence is undecided: retry, no strike"),
    Row("14y", S.SPRT, E.SPRT_INFRA, _infra_exhausted, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "INFRA_EXHAUSTED"), _a(Act.RUN_VERDICT, Verdict.INCONCLUSIVE)),
        "infra retries exhausted"),
    Row("14w", S.WITNESS, E.WITNESS_INFRA_PRE_CONTACT, _infra_retry_left, S.WITNESS, (_a(Act.INFRA_RETRY),),
        "sandbox failure before any input reached agent code"),
    Row("14x", S.WITNESS, E.WITNESS_INFRA_PRE_CONTACT, _infra_exhausted, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "INFRA_EXHAUSTED"), _a(Act.RUN_VERDICT, Verdict.INCONCLUSIVE)),
        "infra retries exhausted"),
    Row("20", S.SPECIFICITY, E.SPEC_STRONG, _always, S.CERTIFY, (), ">= 8 non-equivalent mutants, score >= floor"),
    Row("20u", S.SPECIFICITY, E.SPEC_UNSCORED, _always, S.CERTIFY, (),
        "fewer than 8 non-equivalent mutants: no score is reported, the verdict is unchanged (§3.8)"),
    Row("21", S.SPECIFICITY, E.SPEC_NO_COVERAGE, _always, S.CERTIFY,
        (_a(Act.RECORD_VERDICT, Verdict.INCONCLUSIVE),), "0 covered changed lines: cannot reach PASS (B4)"),
    Row("22", S.SPECIFICITY, E.SPEC_WEAK, _always, S.REPAIR,
        (_a(Act.STRIKE, Strike.FIX_NOT_PINNED), _a(Act.RECORD_VERDICT, Verdict.INCONCLUSIVE),
         _a(Act.FEEDBACK, "specificity: WEAK")),
        "weak (survivors), WARN-level"),
    Row("23", S.REPAIR, E.REPAIR_DECIDE, _strikes_left, S.PATCH, (_a(Act.TARGETED_REPAIR),), "strikes < 2"),
    Row("24", S.REPAIR, E.REPAIR_DECIDE, _strikes_exhausted, S.RESAMPLE, (), "strikes = 2"),
    Row("25", S.RESAMPLE, E.RESAMPLE_DECIDE, _resamples_left, S.PATCH, (_a(Act.RESAMPLE),),
        "resamples < 3: fresh context / alternate model"),
    Row("26", S.RESAMPLE, E.RESAMPLE_DECIDE, _resamples_exhausted, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "CANNOT_COMPLETE"), _a(Act.RUN_VERDICT, Verdict.FAIL)),
        "exhausted: cannot complete + evidence"),
    Row("27", S.ESCALATE, E.HUMAN_APPROVED, _always, S.BASELINE, (_a(Act.HUMAN_OVERRIDE),),
        "human approves with raw-bytes view: re-baseline, X1/X5 revoked for this cert"),
    Row("28", S.ESCALATE, E.HUMAN_REJECTED, _always, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "ESCALATION_REJECTED"), _a(Act.RUN_VERDICT, Verdict.FAIL)), "rejected"),
    Row("29", None, E.ALL_PROVIDERS_OPEN, _always, S.DEGRADED,
        (_a(Act.ABSTAIN_REASON, "ALL_PROVIDERS_OPEN"), _a(Act.RUN_VERDICT, Verdict.DEGRADED)),
        "every provider breaker OPEN: fail closed"),
    Row("30", S.CERTIFY, E.CERTIFY_DECIDE, _worst_is_pass, S.DONE,
        (_a(Act.RUN_VERDICT, Verdict.PASS), _a(Act.SIGN_CERT, "PASSED"), _a(Act.APPEND_LOG),
         _a(Act.PUBLISH_CHECKPOINT)),
        "worst-of-attempts == PASS"),
    Row("31", S.CERTIFY, E.CERTIFY_DECIDE, _worst_not_pass, S.ABSTAIN,
        (_a(Act.ABSTAIN_REASON, "NOT_PASSED"), _a(Act.SIGN_CERT, "FAILED"), _a(Act.APPEND_LOG),
         _a(Act.PUBLISH_CHECKPOINT)),
        "worst-of-attempts != PASS: negative results are certified too"),
)


class IllegalTransition(Exception):
    def __init__(self, state: State, event: Ev, detail: str = "") -> None:
        super().__init__(f"no transition from {state} on {event}{': ' + detail if detail else ''}")
        self.state = state
        self.event = event


@dataclass(frozen=True)
class Transition:
    row: str
    src: State
    dst: State
    event: Ev
    actions: tuple[Action, ...]
    ctx: RunCtx

    def to_json(self) -> dict[str, Any]:
        return {
            "row": self.row,
            "from": self.src.value,
            "to": self.dst.value,
            "event": self.event.value,
            "actions": [{"kind": a.kind.value, "arg": a.arg} for a in self.actions],
            "ctx": self.ctx.to_json(),
        }


def _matches(row: Row, state: State, event: Ev) -> bool:
    if row.event is not event:
        return False
    if row.src is None:
        return state in LLM_STATES
    return row.src is state


def _apply(ctx: RunCtx, row: Row, payload: Mapping[str, Any]) -> RunCtx:
    c = replace(ctx, state=row.dst)
    for a in row.actions:
        match a.kind:
            case Act.STRIKE:
                c = replace(c, strikes=c.strikes + 1)
            case Act.RECORD_VERDICT:
                v = Verdict(a.arg)
                c = replace(c, digest_worst=worst(c.digest_worst, v))
            case Act.RUN_VERDICT:
                c = replace(c, run_verdict=Verdict(a.arg))
            case Act.INFRA_RETRY:
                c = replace(c, infra_retries=c.infra_retries + 1)
            case Act.FORGER_RETRY:
                c = replace(c, forger_attempts=c.forger_attempts + 1)
            case Act.WITNESS_ENABLED:
                c = replace(c, witness="enabled")
            case Act.WITNESS_NA:
                c = replace(c, witness="na")
            case Act.RESAMPLE:
                c = replace(c, resamples=c.resamples + 1, strikes=0)
            case Act.HUMAN_OVERRIDE:
                c = replace(c, human_override=True, strikes=0, digest_worst=None)
            case Act.ABSTAIN_REASON:
                c = replace(c, reason=a.arg)
            case _:
                pass
    if row.src is State.PATCH or (row.src is None and ctx.state is State.PATCH):
        c = replace(c, attempts=c.attempts + 1)
    if row.event is Ev.DIFF_EMITTED:
        prior = payload.get("prior_worst")
        c = replace(c, digest_worst=Verdict(prior) if prior else None, infra_retries=0, patches=c.patches + 1)
    if row.event is Ev.CERTIFY_DECIDE:
        c = replace(c, digest_worst=Verdict(payload["worst"]))
        if row.dst is State.ABSTAIN:
            c = replace(c, run_verdict=Verdict(payload["worst"]))
    return c


def step(ctx: RunCtx, event: Ev, payload: Mapping[str, Any] | None = None) -> Transition:
    """Pure transition function. Raises ``IllegalTransition`` if no row (or more than one) matches."""
    p: Mapping[str, Any] = payload or {}
    if ctx.state in TERMINAL_STATES:
        raise IllegalTransition(ctx.state, event, "terminal state")
    if event is Ev.CERTIFY_DECIDE and "worst" not in p:
        raise IllegalTransition(ctx.state, event, "payload.worst (from run_patch_verdicts) is required")
    candidates = [r for r in TABLE if _matches(r, ctx.state, event)]
    live = [r for r in candidates if r.guard(ctx, p)]
    if not live:
        raise IllegalTransition(ctx.state, event, "no guard satisfied" if candidates else "")
    if len(live) > 1:
        raise IllegalTransition(ctx.state, event, f"ambiguous rows {[r.no for r in live]}")
    row = live[0]
    new = _apply(ctx, row, p)
    return Transition(row.no, ctx.state, row.dst, event, row.actions, new)
