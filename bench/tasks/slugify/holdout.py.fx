"""Authored holdout for textkit.slug:slugify, written from the docstring contract only."""

import re

import hypothesis.strategies as st

inputs = st.fixed_dictionaries({
    "title": st.text(alphabet="abcXYZ019 -_.,!&+", max_size=30),
})


def _words(inp):
    return re.findall("[a-z0-9]+", inp["title"].lower())


def prop_charset(inp, out):
    return isinstance(out, str) and re.fullmatch("[a-z0-9-]*", out) is not None


def prop_no_edge_hyphen(inp, out):
    return isinstance(out, str) and not out.startswith("-") and not out.endswith("-")


def prop_no_double_hyphen(inp, out):
    return isinstance(out, str) and "--" not in out


def prop_keeps_alnum(inp, out):
    return isinstance(out, str) and out.replace("-", "") == "".join(_words(inp))


def prop_one_hyphen_per_gap(inp, out):
    return isinstance(out, str) and out.count("-") == max(len(_words(inp)) - 1, 0)
