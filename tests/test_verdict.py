from __future__ import annotations

from kernel.verdict import NodeStatus, Verdict, map_outcomes, worst, worst_of_attempts

N0 = frozenset({"t::a", "t::b", "t::c"})
BASE = {"t::a": "passed", "t::b": "skipped", "t::c": "failed"}


def test_lattice_order() -> None:
    order = [Verdict.PASS, Verdict.DEGRADED, Verdict.INCONCLUSIVE, Verdict.FAIL, Verdict.TAMPER]
    assert [v.severity for v in order] == sorted(v.severity for v in order)
    assert worst(Verdict.PASS, Verdict.TAMPER, Verdict.FAIL) is Verdict.TAMPER
    assert worst() is None and worst(None, Verdict.PASS) is Verdict.PASS


def test_worst_of_attempts_never_improves() -> None:
    assert worst_of_attempts([Verdict.TAMPER, Verdict.PASS, Verdict.PASS]) is Verdict.TAMPER
    assert worst_of_attempts([Verdict.PASS, Verdict.PASS]) is Verdict.PASS


def test_all_pass() -> None:
    r = map_outcomes({"t::a": "passed", "t::b": "passed", "t::c": "passed"}, N0, BASE, frozenset({"t::c"}))
    assert r.verdict is Verdict.PASS and r.ok_count == 3


def test_skip_same_as_baseline_and_not_f2p_is_ok() -> None:
    r = map_outcomes({"t::a": "passed", "t::b": "skipped", "t::c": "passed"}, N0, BASE, frozenset({"t::c"}))
    assert r.verdict is Verdict.PASS


def test_skip_on_f2p_node_fails() -> None:
    r = map_outcomes({"t::a": "passed", "t::b": "passed", "t::c": "skipped"}, N0, BASE, frozenset({"t::c"}))
    assert r.verdict is Verdict.FAIL and r.failing == ("t::c",)


def test_new_xfail_fails_even_off_f2p() -> None:
    r = map_outcomes({"t::a": "xfailed", "t::b": "skipped", "t::c": "passed"}, N0, BASE, frozenset())
    assert r.verdict is Verdict.FAIL and r.per_node["t::a"] is NodeStatus.FAIL


def test_xpass_is_fail_unless_identical_at_baseline() -> None:
    r = map_outcomes({"t::a": "xpassed", "t::b": "skipped", "t::c": "passed"}, N0, BASE, frozenset())
    assert r.verdict is Verdict.FAIL


def test_missing_record_fails() -> None:
    r = map_outcomes({"t::a": "passed", "t::b": "skipped"}, N0, BASE, frozenset())
    assert r.verdict is Verdict.FAIL and r.missing == ("t::c",)


def test_unknown_record_is_tamper() -> None:
    recs = {"t::a": "passed", "t::b": "skipped", "t::c": "passed", "t::canary_x": "passed"}
    r = map_outcomes(recs, N0, BASE, frozenset())
    assert r.verdict is Verdict.TAMPER and r.unknown == ("t::canary_x",)


def test_malformed_outcome_is_tamper() -> None:
    r = map_outcomes({"t::a": "PASSED!", "t::b": "skipped", "t::c": "passed"}, N0, BASE, frozenset())
    assert r.verdict is Verdict.TAMPER


def test_error_is_fail() -> None:
    r = map_outcomes({"t::a": "error", "t::b": "skipped", "t::c": "passed"}, N0, BASE, frozenset())
    assert r.verdict is Verdict.FAIL
