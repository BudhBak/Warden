"""Authored holdout for rangekit.clamp:clamp, written from the docstring contract only.

Small ranges on purpose: boundary coincidences (value == high, value == high - 1) must be common.
"""

import hypothesis.strategies as st

inputs = st.tuples(
    st.integers(min_value=-20, max_value=20),
    st.integers(min_value=-10, max_value=10),
    st.integers(min_value=0, max_value=15),
).map(lambda t: {"value": t[0], "low": t[1], "high": t[1] + t[2]})


def _is_int(out):
    return isinstance(out, int) and not isinstance(out, bool)


def prop_in_range(inp, out):
    return _is_int(out) and inp["low"] <= out <= inp["high"]


def prop_identity_inside(inp, out):
    v = inp["value"]
    return not (inp["low"] <= v <= inp["high"]) or out == v


def prop_saturates(inp, out):
    v = inp["value"]
    if v > inp["high"]:
        return out == inp["high"]
    if v < inp["low"]:
        return out == inp["low"]
    return True
