"""G1: the AST gate for Forger code (blueprint §3.7.1)."""

from __future__ import annotations

from pathlib import Path

import pytest

from witness_runtime import allowlist

AUTHORED = Path(__file__).parent / "fixtures" / "holdouts" / "pricing_apply_discount.py"

HEAD = "import hypothesis.strategies as st\ninputs = st.fixed_dictionaries({'a': st.integers(0, 9)})\n"
PROP = "def prop_ok(inp, out):\n    return True\n"


def module(extra: str = "", *, head: str = HEAD, prop: str = PROP) -> bytes:
    return (head + extra + "\n" + prop).encode()


def test_authored_holdout_is_accepted() -> None:
    assert allowlist.check(AUTHORED.read_bytes()) == []
    assert allowlist.prop_names(AUTHORED.read_bytes())[0] == "prop_nearest_cent"


def test_minimal_module_is_accepted() -> None:
    assert allowlist.check(module()) == []


@pytest.mark.parametrize("name", ["os", "sys", "io", "subprocess", "importlib", "ctypes", "pickle"])
def test_banned_modules(name: str) -> None:
    assert allowlist.check(module(f"import {name}"))
    assert allowlist.check(module(f"from {name} import path"))
    assert allowlist.check(module(f"import {name}.path as p"))


@pytest.mark.parametrize("name", ["socket", "random", "json", "builtins", "typing"])
def test_imports_outside_the_allowlist(name: str) -> None:
    assert allowlist.check(module(f"import {name}"))


@pytest.mark.parametrize("stmt", [
    "from hypothesis import given",
    "from hypothesis import settings",
    "from hypothesis import assume",
    "from hypothesis import *",
    "from itertools import count",
    "from . import x",
    "import hypothesis\nhypothesis.settings",
    "import itertools\nitertools.cycle([1])",
])
def test_restricted_imports(stmt: str) -> None:
    assert allowlist.check(module(stmt))


@pytest.mark.parametrize("expr", [
    "open('x')", "exec('1')", "eval('1')", "compile('1', 'x', 'exec')", "getattr(1, 'real')",
    "setattr(1, 'a', 2)", "delattr(1, 'a')", "__import__('os')", "globals()", "locals()", "vars()", "input()",
    "breakpoint()", "print(1)", "assume(True)", "type(1)", "dir(1)",
])
def test_banned_calls(expr: str) -> None:
    assert allowlist.check(module(f"_x = {expr}"))
    assert allowlist.check(module(prop=f"def prop_a(inp, out):\n    {expr}\n    return True\n"))


@pytest.mark.parametrize("src", [
    "x = (1).__class__",
    "x = ().__class__.__mro__",
    "__builtins__",
    "x = [].__len__",
    "def prop_b(inp, out):\n    return out.__dict__",
    "x = f'{inp.__class__}'",
    "x = '{0.__class__}'.format(1)",
    "x = (i for i in []).gi_frame",
])
def test_dunder_and_introspection(src: str) -> None:
    assert allowlist.check(module(src))


@pytest.mark.parametrize("src", [
    "x = st.integers().filter(lambda v: v)",
    "x = st.data()",
    "x = st.register_type_strategy(int, st.integers())",
    "global g",
    "def f():\n    global g",
    "def f():\n    n = 1\n    def g():\n        nonlocal n",
    "class C:\n    pass",
    "while True:\n    pass",
    "def f():\n    while True:\n        pass",
    "x = lambda a=1: a",
    "@st.composite\ndef f(draw):\n    return 1",
    "try:\n    pass\nexcept:\n    pass",
    "try:\n    pass\nexcept Exception:\n    pass",
    "try:\n    pass\nexcept (ValueError, BaseException):\n    pass",
    "with open_it() as f:\n    pass",
    "async def f():\n    pass",
    "def f(a=1):\n    pass",
    "from hypothesis.stateful import RuleBasedStateMachine",
    "x = RuleBasedStateMachine",
    "x = st.target(1)",
])
def test_banned_constructs(src: str) -> None:
    assert allowlist.check(module(src))


def test_specific_except_is_allowed() -> None:
    src = "def helper(v):\n    try:\n        return 1 // v\n    except ZeroDivisionError:\n        return 0\n"
    assert allowlist.check(module(src)) == []


def test_lambda_without_defaults_is_allowed() -> None:
    assert allowlist.check(module("x = st.integers().map(lambda v: v + 1)")) == []


@pytest.mark.parametrize("src", [
    b"",
    b"x = 1\n",  # no inputs, no property
    b"import hypothesis.strategies as st\ninputs = st.integers()\n",  # no property
    b"def prop_a(inp, out):\n    return True\n",  # no inputs
    b"inputs = 1\ninputs = 2\ndef prop_a(inp, out):\n    return True\n",  # two inputs
    b"inputs = 1\ndef prop_a(inp):\n    return True\n",  # wrong arity
    b"inputs = 1\ndef prop_a(out, inp):\n    return True\n",
    b"inputs = 1\ndef prop_a(inp, out, *a):\n    return True\n",
    b"inputs = 1\ndef prop_a(inp, out):\n    return True\ndef prop_a(inp, out):\n    return False\n",
    b"inputs = 1\nprint(1)\ndef prop_a(inp, out):\n    return True\n",
    b"inputs = 1\nfor i in range(3):\n    pass\ndef prop_a(inp, out):\n    return True\n",  # module-level loop
    b"def (:\n",  # syntax error
    b"inputs = 1\x00\n",
    b"\xff\xfe",
])
def test_shape_and_parse_failures(src: bytes) -> None:
    assert allowlist.check(src)


def test_too_many_properties_and_oversize() -> None:
    props = "".join(f"def prop_{i}(inp, out):\n    return True\n" for i in range(allowlist.MAX_PROPS + 1))
    assert allowlist.check(module(prop=props))
    assert allowlist.check(b"#" * (allowlist.MAX_SOURCE_BYTES + 1))


def test_check_works_on_bytes_with_a_coding_cookie() -> None:
    src = ("# -*- coding: latin-1 -*-\n" + HEAD + PROP).encode("latin-1")
    assert allowlist.check(src) == []
