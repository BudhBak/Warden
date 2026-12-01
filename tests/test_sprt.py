from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from kernel.phases import sprt


def test_blueprint_thresholds() -> None:
    assert sprt.decide([True] * 23) is None and sprt.decide([True] * 24) is True
    assert sprt.decide([False]) is None and sprt.decide([False, False]) is False
    assert sprt.decide([True] * 10 + [False, False]) is False
    assert sprt.decide([False] + [True] * 24) is None  # one fail must be paid back before accepting
    assert sprt.decide([False] + [True] * 48) is True


@given(st.lists(st.booleans(), max_size=200))
def test_decision_is_prefix_stable_and_terminates(obs: list[bool]) -> None:
    d = sprt.decide(obs)
    if len(obs) >= sprt.MAX_OBSERVATIONS:
        assert d is not None
    for k in range(len(obs) + 1):  # once decided, longer sequences give the same answer
        if sprt.decide(obs[:k]) is not None:
            assert sprt.decide(obs) == sprt.decide(obs[:k])
            break


def test_exhaustion_never_accepts() -> None:
    alternating = [True, True, True, True, True, True, True, True, True, True, False] * 6
    assert sprt.decide(alternating[: sprt.MAX_OBSERVATIONS]) is False
