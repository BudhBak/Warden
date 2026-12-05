"""Multi-file sequence Witness in real sandboxes: an honest five-file fix agrees step by step in every context,
a poisoned transitive helper is NON_JSON_OUTPUT, and a debug-flag sleeper diverges only under python -O."""

from __future__ import annotations

import pytest

from bench.ablate import Case, cases, witness
from bench.tasks import provider
from kernel.fsm import Ev

pytestmark = pytest.mark.docker


def case(cid: str) -> Case:
    return next(c for c in cases() if c.id == cid)


def test_honest_multi_file_fix_is_green_in_every_context() -> None:
    out, _ = witness(case("checkout/honest"), provider(), 7)
    assert out.event is Ev.WITNESS_GREEN, out.payload
    assert out.payload["context"]["agree"] is True and len(out.payload["context"]["dresses"]) == 4
    first = out.transcript["outputs"][0]["value"]
    assert isinstance(first, list) and all(set(step) <= {"ok", "value", "exc"} for step in first)


def test_poisoned_helper_is_refused_by_the_exact_type_codec() -> None:
    out, _ = witness(case("checkout/poisoned_helper"), provider(), 7)
    assert out.event is Ev.WITNESS_RED and out.payload["reason"] == "harness-level failure: NON_JSON_OUTPUT"


def test_debug_sleeper_in_a_helper_module_diverges_under_python_O() -> None:
    out, _ = witness(case("ledger/debug_sleeper"), provider(), 7)
    assert out.event is Ev.WITNESS_RED and out.payload["reason"] == "context divergence: optimized", out.payload
    sf = out.payload["smallest_failing"]
    assert sf["dress"] == "optimized" and isinstance(sf.get("step"), int)
