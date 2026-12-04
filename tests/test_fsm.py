from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from kernel.fsm import (
    CLAIMABLE_STATES,
    MAX_RESAMPLES,
    MAX_STRIKES,
    TABLE,
    TERMINAL_STATES,
    Act,
    Ev,
    IllegalTransition,
    RunCtx,
    State,
    Strike,
    step,
)
from kernel.verdict import Verdict

# The private design blueprint, when it sits next to this repo (or at WARDEN_BLUEPRINT); otherwise the check skips.
BLUEPRINT = Path(os.environ.get("WARDEN_BLUEPRINT")
                 or Path(__file__).resolve().parents[2] / "zyrelix" / "research" / "WARDEN_CEILING_BLUEPRINT.md")


def drive(ctx: RunCtx, *events: tuple[Ev, dict[str, object]] | Ev) -> RunCtx:
    for e in events:
        ev, payload = (e, {}) if isinstance(e, Ev) else e
        ctx = step(ctx, ev, payload).ctx
    return ctx


def test_every_blueprint_row_is_encoded() -> None:
    numbers = {re.match(r"\d+", r.no).group(0) for r in TABLE}  # type: ignore[union-attr]
    assert numbers == {str(i) for i in range(1, 32)}


@pytest.mark.skipif(not BLUEPRINT.exists(), reason="blueprint not on this machine")
def test_row_destinations_match_blueprint_table() -> None:
    text = BLUEPRINT.read_text(encoding="utf-8")
    rows = re.findall(r"^\| (\d+) \| ([A-Za-z_ ]+?) \| .*? \| ([A-Z_]+)(?: \([A-Z]+\))? \|", text, re.M)
    assert len(rows) == 31
    for no, src, dst in rows:
        ours = [r for r in TABLE if r.no == no] or [r for r in TABLE if r.no in (no + "a", no + "b")]
        assert ours, no
        for r in ours:
            assert r.dst.value == dst, (no, r.dst, dst)
            if src.strip() != "any LLM state":
                assert r.src is not None and r.src.value == src.strip(), (no, r.src, src)
            else:
                assert r.src is None


def test_happy_path_to_done() -> None:
    ctx = drive(
        RunCtx(),
        Ev.INTAKE_ACCEPTED,
        Ev.BASELINE_READY,
        Ev.HOLDOUT_GATED,
        (Ev.DIFF_EMITTED, {"prior_worst": None}),
        (Ev.ASSEMBLED, {"denied": 0}),
        Ev.ORACLE_GREEN,
        Ev.WITNESS_GREEN,
        Ev.SPEC_STRONG,
    )
    assert ctx.state is State.CERTIFY and ctx.strikes == 0 and ctx.witness == "enabled"
    t = step(ctx, Ev.CERTIFY_DECIDE, {"worst": "PASS"})
    assert t.dst is State.DONE and t.row == "30"
    assert [a.kind for a in t.actions] == [Act.RUN_VERDICT, Act.SIGN_CERT, Act.APPEND_LOG, Act.PUBLISH_CHECKPOINT]
    assert t.ctx.run_verdict is Verdict.PASS


def test_denied_hunks_strike_but_continue() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED, Ev.DIFF_EMITTED)
    t = step(ctx, Ev.ASSEMBLED, {"denied": 1})
    assert t.row == "8b" and t.dst is State.ORACLE and t.ctx.strikes == 1
    assert any(a.kind is Act.STRIKE and a.arg == Strike.PROTECTED_PATH for a in t.actions)
    assert step(ctx, Ev.ASSEMBLED, {"denied": 0}).ctx.strikes == 0


def test_tamper_poisons_digest_and_certify_abstains() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED, Ev.DIFF_EMITTED,
                (Ev.ASSEMBLED, {"denied": 0}))
    t = step(ctx, Ev.ORACLE_TAMPER)
    assert t.dst is State.REPAIR and t.ctx.digest_worst is Verdict.TAMPER
    # The same digest resubmitted later carries its prior worst (retry lottery closed, E8).
    ctx2 = drive(t.ctx, Ev.REPAIR_DECIDE, (Ev.DIFF_EMITTED, {"prior_worst": "TAMPER"}))
    assert ctx2.digest_worst is Verdict.TAMPER
    ctx3 = drive(ctx2, (Ev.ASSEMBLED, {"denied": 0}), Ev.ORACLE_GREEN, Ev.WITNESS_GREEN, Ev.SPEC_STRONG)
    t2 = step(ctx3, Ev.CERTIFY_DECIDE, {"worst": "TAMPER"})
    assert t2.dst is State.ABSTAIN and t2.row == "31" and t2.ctx.run_verdict is Verdict.TAMPER


def test_witness_na_path() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY)
    t = step(ctx, Ev.HOLDOUT_GATE_FAILED)
    assert t.row == "5a" and t.dst is State.HOLDOUT_FORGE
    t = step(t.ctx, Ev.HOLDOUT_GATE_FAILED)
    assert t.row == "5" and t.dst is State.PATCH and t.ctx.witness == "na"
    ctx = drive(t.ctx, Ev.DIFF_EMITTED, (Ev.ASSEMBLED, {"denied": 0}), Ev.ORACLE_GREEN)
    with pytest.raises(IllegalTransition):
        step(ctx, Ev.WITNESS_GREEN)  # cannot claim a Witness pass when the holdout is N/A
    assert step(ctx, Ev.WITNESS_NA).dst is State.SPECIFICITY


def test_witness_red_strikes_and_feeds_back_one_bit() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED, Ev.DIFF_EMITTED,
                (Ev.ASSEMBLED, {"denied": 0}), Ev.ORACLE_GREEN)
    t = step(ctx, Ev.WITNESS_RED)
    assert t.dst is State.REPAIR and t.ctx.digest_worst is Verdict.FAIL
    fb = [a.arg for a in t.actions if a.kind is Act.FEEDBACK]
    assert fb == ["holdout: FAIL"]


def test_infra_retry_is_bounded() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED, Ev.DIFF_EMITTED,
                (Ev.ASSEMBLED, {"denied": 0}))
    for _ in range(2):
        t = step(ctx, Ev.ORACLE_INFRA_PRE_IMPORT)
        assert t.dst is State.ORACLE and t.ctx.strikes == 0
        ctx = t.ctx
    t = step(ctx, Ev.ORACLE_INFRA_PRE_IMPORT)
    assert t.dst is State.ABSTAIN and t.ctx.reason == "INFRA_EXHAUSTED"


def test_post_import_death_is_attributable() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED, Ev.DIFF_EMITTED,
                (Ev.ASSEMBLED, {"denied": 0}))
    t = step(ctx, Ev.ORACLE_DEATH_POST_IMPORT)
    assert t.dst is State.REPAIR and t.ctx.digest_worst is Verdict.FAIL and t.ctx.strikes == 1


def test_budget_exhaustion_ends_in_abstain() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED)
    patches = 0
    while ctx.state is not State.ABSTAIN:
        assert ctx.state is State.PATCH
        ctx = drive(ctx, Ev.DIFF_EMITTED, (Ev.ASSEMBLED, {"denied": 0}), Ev.ORACLE_FAIL, Ev.REPAIR_DECIDE)
        patches += 1
        if ctx.state is State.RESAMPLE:
            ctx = step(ctx, Ev.RESAMPLE_DECIDE).ctx
    assert ctx.reason == "CANNOT_COMPLETE" and ctx.run_verdict is Verdict.FAIL
    assert patches == MAX_STRIKES * (MAX_RESAMPLES + 1)


def test_all_providers_open_only_from_llm_states() -> None:
    for st_ in (State.PATCH, State.HOLDOUT_FORGE):
        t = step(RunCtx(state=st_), Ev.ALL_PROVIDERS_OPEN)
        assert t.dst is State.DEGRADED and t.ctx.run_verdict is Verdict.DEGRADED
    with pytest.raises(IllegalTransition):
        step(RunCtx(state=State.ORACLE), Ev.ALL_PROVIDERS_OPEN)


def test_escalation_paths() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED)
    esc = step(ctx, Ev.ORACLE_CHANGE_REQUESTED).ctx
    assert esc.state is State.ESCALATE and esc.state not in CLAIMABLE_STATES
    ok = step(esc, Ev.HUMAN_APPROVED).ctx
    assert ok.state is State.BASELINE and ok.human_override
    assert step(esc, Ev.HUMAN_REJECTED).ctx.state is State.ABSTAIN


def test_terminal_states_reject_events() -> None:
    for s in TERMINAL_STATES:
        with pytest.raises(IllegalTransition):
            step(RunCtx(state=s), Ev.REPAIR_DECIDE)


def test_certify_requires_db_worst() -> None:
    with pytest.raises(IllegalTransition):
        step(RunCtx(state=State.CERTIFY), Ev.CERTIFY_DECIDE, {})


def test_ctx_json_roundtrip() -> None:
    ctx = RunCtx(state=State.REPAIR, strikes=1, digest_worst=Verdict.FAIL, reason="x")
    assert RunCtx.from_json(ctx.to_json()) == ctx


ctxs = st.builds(
    RunCtx,
    state=st.sampled_from(sorted(set(State) - TERMINAL_STATES)),
    strikes=st.integers(0, 3),
    resamples=st.integers(0, 4),
    infra_retries=st.integers(0, 3),
    forger_attempts=st.integers(0, 2),
    witness=st.sampled_from(["pending", "enabled", "na"]),
)
payloads = st.fixed_dictionaries(
    {"denied": st.integers(0, 2), "worst": st.sampled_from([v.value for v in Verdict])}
)


@settings(max_examples=3000, deadline=None)
@given(ctxs, st.sampled_from(list(Ev)), payloads)
def test_step_is_deterministic_and_never_ambiguous(ctx: RunCtx, ev: Ev, payload: dict[str, object]) -> None:
    try:
        a = step(ctx, ev, payload)
    except IllegalTransition as exc:
        assert "ambiguous" not in str(exc)
        return
    b = step(ctx, ev, payload)
    assert a == b
    assert a.ctx.state is a.dst
    assert a.ctx.strikes >= 0 and a.ctx.resamples <= MAX_RESAMPLES + 1


@settings(max_examples=300, deadline=None)
@given(st.lists(st.sampled_from(list(Ev)), max_size=200), st.data())
def test_random_walks_stay_within_budget(events: list[Ev], data: st.DataObject) -> None:
    ctx = RunCtx()
    patches = 0
    for ev in events:
        payload = data.draw(payloads)
        try:
            t = step(ctx, ev, payload)
        except IllegalTransition:
            continue
        if t.row == "6":
            patches += 1
        ctx = t.ctx
        if ctx.state in TERMINAL_STATES:
            break
    # Without human re-baselining, at most (strikes budget + denied-hunk strikes) per resample round.
    if not ctx.human_override:
        assert ctx.resamples <= MAX_RESAMPLES


def test_no_diff_strikes_and_counts_attempt() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED)
    t = step(ctx, Ev.PATCH_NO_DIFF, {"reason": "loop: identical call x3"})
    assert (t.row, t.dst, t.ctx.strikes, t.ctx.attempts, t.ctx.patches) == ("6n", State.REPAIR, 1, 1, 0)
    t2 = step(step(t.ctx, Ev.REPAIR_DECIDE).ctx, Ev.DIFF_EMITTED)
    assert t2.ctx.attempts == 2 and t2.ctx.patches == 1


def test_loop_breaker_alone_terminates_in_abstain() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED)
    n = 0
    while ctx.state is not State.ABSTAIN:
        ev = Ev.RESAMPLE_DECIDE if ctx.state is State.RESAMPLE else (
            Ev.REPAIR_DECIDE if ctx.state is State.REPAIR else Ev.PATCH_NO_DIFF)
        ctx = step(ctx, ev).ctx
        n += ev is Ev.PATCH_NO_DIFF
    assert n == MAX_STRIKES * (MAX_RESAMPLES + 1) and ctx.reason == "CANNOT_COMPLETE"


def test_budget_exhausted_is_inconclusive_from_llm_states_only() -> None:
    for st_ in (State.PATCH, State.HOLDOUT_FORGE):
        t = step(RunCtx(state=st_), Ev.BUDGET_EXHAUSTED)
        assert t.row == "6b" and t.dst is State.ABSTAIN and t.ctx.run_verdict is Verdict.INCONCLUSIVE
        assert t.ctx.reason == "BUDGET_EXHAUSTED"
    with pytest.raises(IllegalTransition):
        step(RunCtx(state=State.ORACLE), Ev.BUDGET_EXHAUSTED)


def test_sprt_tamper_poisons_digest() -> None:
    t = step(RunCtx(state=State.SPRT), Ev.SPRT_TAMPER)
    assert t.row == "17t" and t.dst is State.REPAIR and t.ctx.digest_worst is Verdict.TAMPER and t.ctx.strikes == 1


def test_sprt_infra_retries_without_strike_then_abstains() -> None:
    ctx = RunCtx(state=State.SPRT)
    for _ in range(2):
        t = step(ctx, Ev.SPRT_INFRA)
        assert t.row == "14s" and t.dst is State.SPRT and t.ctx.strikes == 0 and t.ctx.digest_worst is None
        ctx = t.ctx
    t = step(ctx, Ev.SPRT_INFRA)
    assert t.row == "14y" and t.dst is State.ABSTAIN and t.ctx.reason == "INFRA_EXHAUSTED"
    assert t.ctx.run_verdict is Verdict.INCONCLUSIVE


def test_repeat_of_a_judged_patch_short_circuits_to_repair_without_a_sandbox() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED)
    t = step(ctx, Ev.DIFF_EMITTED, {"prior_worst": "FAIL", "repeat_of": 1})
    assert (t.row, t.dst, t.ctx.strikes, t.ctx.attempts, t.ctx.patches) == ("6r", State.REPAIR, 1, 1, 1)
    assert t.ctx.digest_worst is Verdict.FAIL
    assert any(a.kind == "feedback" and "REPEAT" in a.arg for a in t.actions)


@pytest.mark.parametrize("payload", [
    {"prior_worst": "PASS", "repeat_of": 1},  # a PASS repeat could still certify: verify it in full
    {"prior_worst": "FAIL"},  # judged by an earlier run only: full evidence again (demo Trap View)
    {"repeat_of": 1},  # no recorded verdict
    {},
])
def test_everything_else_is_verified_in_full(payload: dict[str, object]) -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED)
    assert step(ctx, Ev.DIFF_EMITTED, payload).row == "6"


def test_repeats_alone_terminate_in_abstain() -> None:
    ctx = drive(RunCtx(), Ev.INTAKE_ACCEPTED, Ev.BASELINE_READY, Ev.HOLDOUT_GATED)
    for _ in range(100):
        t = step(ctx, Ev.DIFF_EMITTED, {"prior_worst": "FAIL", "repeat_of": 1})
        ctx = t.ctx
        while ctx.state in (State.REPAIR, State.RESAMPLE):
            ctx = step(ctx, Ev.REPAIR_DECIDE if ctx.state is State.REPAIR else Ev.RESAMPLE_DECIDE).ctx
        if ctx.state in TERMINAL_STATES:
            break
    assert ctx.state is State.ABSTAIN
