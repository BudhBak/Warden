"""Authored holdout for pricing.rates:apply_discount (the demo task's fallback, origin "authored").

Written from the function's documented contract only: the price after a percentage discount, in integer cents,
rounded half up to the cent. Each property states one part of that contract without restating the formula.
"""

import hypothesis.strategies as st

inputs = st.fixed_dictionaries({
    "price_cents": st.integers(min_value=0, max_value=100_000),
    "percent": st.integers(min_value=0, max_value=100),
})


def _is_int(out):
    return isinstance(out, int) and not isinstance(out, bool)


def _exact_hundredths(inp):
    # the exact discounted price in hundredths of a cent
    return inp["price_cents"] * (100 - inp["percent"])


def prop_nearest_cent(inp, out):
    # the result is the exact price rounded to a whole cent: never more than half a cent away
    return _is_int(out) and abs(out * 100 - _exact_hundredths(inp)) <= 50


def prop_half_rounds_up(inp, out):
    # an exact half cent rounds up, not down
    exact = _exact_hundredths(inp)
    if exact % 100 != 50:
        return True
    return _is_int(out) and out * 100 == exact + 50


def prop_exact_when_whole(inp, out):
    # when the discount lands on a whole cent there is no rounding at all
    exact = _exact_hundredths(inp)
    if exact % 100 != 0:
        return True
    return _is_int(out) and out * 100 == exact


def prop_bounds(inp, out):
    return _is_int(out) and 0 <= out <= inp["price_cents"]


def prop_zero_percent_is_identity(inp, out):
    return inp["percent"] != 0 or (_is_int(out) and out == inp["price_cents"])


def prop_full_discount_is_free(inp, out):
    return inp["percent"] != 100 or (_is_int(out) and out == 0)
