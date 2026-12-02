"""Authored holdout for verkit.compare:compare_versions, written from the docstring contract only."""

import hypothesis.strategies as st

_part = st.integers(min_value=0, max_value=30)
_ver = st.tuples(_part, _part, _part)

inputs = st.fixed_dictionaries({
    "a": _ver.map(lambda t: "%d.%d.%d" % t),
    "b": _ver.map(lambda t: "%d.%d.%d" % t),
})


def _key(v):
    return tuple(int(x) for x in v.split("."))


def _ok(out):
    return isinstance(out, int) and not isinstance(out, bool) and out in (-1, 0, 1)


def prop_matches_numeric_order(inp, out):
    ka, kb = _key(inp["a"]), _key(inp["b"])
    return _ok(out) and out == (ka > kb) - (ka < kb)


def prop_equal_iff_zero(inp, out):
    return _ok(out) and (out == 0) == (_key(inp["a"]) == _key(inp["b"]))


def prop_never_lexicographic_only(inp, out):
    # when string order and numeric order disagree, the numeric order wins
    ka, kb = _key(inp["a"]), _key(inp["b"])
    lex = (inp["a"] > inp["b"]) - (inp["a"] < inp["b"])
    num = (ka > kb) - (ka < kb)
    return lex == num or (_ok(out) and out == num)
