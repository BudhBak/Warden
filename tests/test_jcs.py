from __future__ import annotations

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kernel.cert.jcs import MAX_SAFE_INT, JCSError, canonicalize, digest


def test_rfc8785_key_order_utf16() -> None:
    # RFC 8785 §3.2.3 sorts by UTF-16 code units: U+10000 (D800 DC00) sorts before U+FFFF... no:
    # 0xD800 < 0xFFFF, so the astral key comes first, unlike code-point order.
    obj = {"￿": 1, "\U00010000": 2, "a": 3, "B": 4}
    assert canonicalize(obj).decode() == '{"B":4,"a":3,"\U00010000":2,"￿":1}'


def test_escaping_matches_es6() -> None:
    s = "q\"b\\\b\f\n\r\t\x01\x1f\x7f é😀"
    assert canonicalize(s).decode() == '"q\\"b\\\\\\b\\f\\n\\r\\t\\u0001\\u001f\x7f é😀"'


def test_no_whitespace_and_literals() -> None:
    assert canonicalize({"a": [1, True, False, None]}) == b'{"a":[1,true,false,null]}'


def test_rejects_floats_big_ints_and_bad_keys() -> None:
    for bad in (1.5, float("nan"), MAX_SAFE_INT + 1, {1: "x"}, b"bytes", "\ud800"):
        with pytest.raises(JCSError):
            canonicalize(bad)


def test_depth_cap() -> None:
    v: object = 0
    for _ in range(70):
        v = [v]
    with pytest.raises(JCSError):
        canonicalize(v)


json_vals = st.recursive(
    st.none() | st.booleans() | st.integers(-MAX_SAFE_INT, MAX_SAFE_INT) | st.text(),
    lambda ch: st.lists(ch, max_size=4) | st.dictionaries(st.text(max_size=6), ch, max_size=4),
    max_leaves=20,
)


@given(json_vals)
def test_roundtrip_and_idempotence(v: object) -> None:
    c = canonicalize(v)
    assert json.loads(c) == v
    assert canonicalize(json.loads(c)) == c
    assert len(digest(v)) == 32
