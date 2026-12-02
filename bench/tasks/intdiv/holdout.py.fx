"""Authored holdout for numkit.div:half_up_div, written from the docstring contract only.

The strategy covers everyday magnitudes (it does not reach 2**53): realistic for a hand-written or forged holdout.
"""

import hypothesis.strategies as st

inputs = st.fixed_dictionaries({
    "numerator": st.integers(min_value=0, max_value=1_000_000),
    "denominator": st.integers(min_value=1, max_value=1_000),
})


def _is_int(out):
    return isinstance(out, int) and not isinstance(out, bool)


def prop_nearest(inp, out):
    # never more than half a unit away from the exact quotient
    return _is_int(out) and abs(2 * out * inp["denominator"] - 2 * inp["numerator"]) <= inp["denominator"]


def prop_half_rounds_up(inp, out):
    n, d = inp["numerator"], inp["denominator"]
    if (2 * n) % (2 * d) != d:
        return True
    return _is_int(out) and out * d > n


def prop_exact_when_divisible(inp, out):
    n, d = inp["numerator"], inp["denominator"]
    return n % d != 0 or (_is_int(out) and out * d == n)
