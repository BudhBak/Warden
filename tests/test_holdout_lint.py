"""Structural holdout lint (THREAT_MATRIX row 21): every rule fires on its degenerate form, stays silent on the
sound neighbour, every authored bench holdout is clean, and forge/gate reject before anything runs."""

from __future__ import annotations

from typing import Any

import pytest

from bench.tasks import list_tasks, load_task
from kernel.phases import holdout as hd
from kernel.phases.holdout_lint import LintFinding, check
from tests.fixtures.holdouts.env import authored_holdout, baseline_tree, demo_target, regression_cases, witness_image
from tests.fixtures.repos.oracle_env import image
from tests.test_holdout import GOOD, ISSUE, FakeLLM

PARAMS = ("price_cents", "percent")
HEADER = "import hypothesis.strategies as st\n"
INPUTS = 'inputs = st.fixed_dictionaries({"price_cents": st.integers(0, 9), "percent": st.integers(0, 100)})\n'


def codes(props: str, inputs: str = INPUTS, params: tuple[str, ...] = PARAMS,
          ops: tuple[str, ...] = ()) -> list[str]:
    return [f.code for f in check((HEADER + inputs + props).encode(), params, ops)]


# --- PROP_IGNORES_OUTPUT ----------------------------------------------------------------------------


def test_a_property_that_never_reads_out_is_rejected() -> None:
    assert codes("def prop_a(inp, out):\n    return inp['percent'] <= 50\n") == ["PROP_IGNORES_OUTPUT"]


@pytest.mark.parametrize("body", [
    "    return out == inp['price_cents']\n",
    "    return helper(inp, out)\n",  # through a helper
    "    return all(x >= 0 for x in [out])\n",  # inside a comprehension
    "    return (lambda o: o >= 0)(out)\n",  # inside a lambda
    "    if isinstance(out, Raised):\n        return False\n    return True\n",  # branches on out
])
def test_reading_out_anywhere_counts(body: str) -> None:
    helper = "def helper(i, o):\n    return o >= 0\n"
    assert "PROP_IGNORES_OUTPUT" not in codes(helper + "def prop_a(inp, out):\n" + body)


# --- PROP_NEVER_TRUE / PROP_TAUTOLOGY ---------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "    return False\n",
    "    if out:\n        return False\n",  # falls through to None
    "    if out > 0:\n        return 1\n    return None\n",  # 1 is not True under `is True`
    "    out\n",  # no return at all
    "    if out:\n        return\n    return 0\n",
])
def test_a_property_that_can_never_return_true_is_rejected(body: str) -> None:
    assert "PROP_NEVER_TRUE" in codes("def prop_a(inp, out):\n" + body)


def test_a_constant_true_property_is_a_tautology() -> None:
    assert codes("def prop_a(inp, out):\n    if out > 0:\n        return True\n    return True\n") == [
        "PROP_TAUTOLOGY"]


@pytest.mark.parametrize("body", [
    "    assert out >= 0\n    return True\n",  # assert-style checks are real checks
    "    if out < 0:\n        raise ValueError(out)\n    return True\n",
    "    return out >= 0\n",
    "    if out < 0:\n        return False\n    return True\n",
])
def test_sound_neighbours_are_accepted(body: str) -> None:
    assert codes("def prop_a(inp, out):\n" + body) == []


def test_returns_inside_nested_functions_are_not_the_propertys() -> None:
    src = "def prop_a(inp, out):\n    def inner():\n        return True\n    return out == inner()\n"
    assert codes(src) == []
    src = "def prop_a(inp, out):\n    f = lambda: False\n    return out > 0 and f() is False\n"
    assert codes(src) == []


# --- UNREACHABLE_CODE --------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "    return out >= 0\n    assert out < 10\n",
    "    if out:\n        return True\n        assert False\n    return False\n",
    "    for x in [out]:\n        continue\n        x = 1\n    return out > 0\n",
    "    try:\n        return out > 0\n    except ValueError:\n        raise\n        x = 1\n",
    "    match out:\n        case 1:\n            return True\n            y = 2\n    return False\n",
])
def test_statements_after_a_jump_are_rejected(body: str) -> None:
    assert "UNREACHABLE_CODE" in codes("def prop_a(inp, out):\n" + body)


def test_unreachable_code_in_a_helper_is_rejected_too() -> None:
    src = "def helper(o):\n    return o\n    o = 1\ndef prop_a(inp, out):\n    return helper(out) > 0\n"
    assert codes(src) == ["UNREACHABLE_CODE"]


# --- inputs ---------------------------------------------------------------------------------------------


def test_an_inputs_key_that_is_not_a_parameter_is_rejected() -> None:
    inputs = 'inputs = st.fixed_dictionaries({"price": st.integers(0, 9), "percent": st.integers(0, 9)})\n'
    found = check((HEADER + inputs + "def prop_a(inp, out):\n    return out >= 0\n").encode(), PARAMS)
    assert [f.code for f in found] == ["INPUT_UNKNOWN_PARAM"] and "price" in found[0].detail


@pytest.mark.parametrize("inputs", [
    'inputs = st.fixed_dictionaries({"price_cents": st.integers(0, 9)})\n',  # a subset: defaults may exist
    'inputs = st.fixed_dictionaries({**base})\n',  # not statically known: left to the gates
    'inputs = st.one_of(st.fixed_dictionaries({"nope": st.just(1)}))\n',  # not a literal at the top
    'inputs = st.builds(dict, price_cents=st.integers(0, 9))\n',
])
def test_inputs_that_are_not_provably_wrong_are_accepted(inputs: str) -> None:
    assert codes("def prop_a(inp, out):\n    return out >= 0\n", inputs) == []


SEQ_OPS = ("add", "quote", "remove")
SEQ_PROP = "def prop_a(inp, out):\n    return len(out) == len(inp['steps'])\n"


def seq(steps: str) -> str:
    return f'inputs = st.fixed_dictionaries({{"steps": st.lists({steps}, min_size=1, max_size=4)}})\n'


def test_sequence_ops_must_exist() -> None:
    step = 'st.fixed_dictionaries({"op": st.just("refund"), "args": st.just({})})'
    found = codes(SEQ_PROP, seq(step), ("steps",), SEQ_OPS)
    assert found == ["INPUT_UNKNOWN_OP"]
    step = 'st.fixed_dictionaries({"op": st.sampled_from(["add", "void"]), "args": st.just({})})'
    assert codes(SEQ_PROP, seq(step), ("steps",), SEQ_OPS) == ["INPUT_UNKNOWN_OP"]


def test_sequence_inputs_must_be_a_steps_dict() -> None:
    inputs = 'inputs = st.fixed_dictionaries({"ops": st.just([])})\n'
    assert codes(SEQ_PROP, inputs, ("steps",), SEQ_OPS) == ["INPUT_SHAPE"]


def test_known_sequence_ops_are_accepted() -> None:
    step = ('st.one_of(st.fixed_dictionaries({"op": st.just("add"), "args": st.just({})}), '
            'st.fixed_dictionaries({"op": st.sampled_from(("quote", "remove")), "args": st.just({})}))')
    assert codes(SEQ_PROP, seq(step), ("steps",), SEQ_OPS) == []


def test_no_target_means_no_inputs_check_and_unparsable_source_is_left_to_g1() -> None:
    bad = 'inputs = st.fixed_dictionaries({"zzz": st.just(1)})\n'
    assert codes("def prop_a(inp, out):\n    return out >= 0\n", bad, (), ()) == []
    assert check(b"def prop_a(inp, out:\n") == []
    assert str(LintFinding("X", 3, "d")) == "X (line 3): d"


# --- corpus and wiring --------------------------------------------------------------------------------


@pytest.mark.parametrize("task", list_tasks())
def test_every_authored_bench_holdout_is_lint_clean(task: str) -> None:
    """The lint must not cost the bench any catch: every authored holdout passes it against its real target."""
    from kernel.phases.holdout import sequence_target, witness_targets

    t = load_task(task)
    full = {**t.visible_tree, **t.hidden_tests}
    target = sequence_target(t.visible_tree, t.witness) if t.witness else next(
        x for x in witness_targets(full, frozenset(t.f2p), t.package_dirs) if x.target == t.target)
    assert hd.lint(t.authored_holdout, target) == []


def test_the_sequence_lint_sees_the_authored_ops() -> None:
    """Renaming one op in the authored checkout holdout is caught: the op check really reads the strategy."""
    from kernel.phases.holdout import sequence_target

    t = load_task("checkout")
    assert t.witness is not None
    target = sequence_target(t.visible_tree, t.witness)
    src = t.authored_holdout.replace(b'"coupon"', b'"voucher"', 1)
    assert src != t.authored_holdout
    assert [f.code for f in hd.lint(src, target)] == ["INPUT_UNKNOWN_OP"]


@pytest.mark.parametrize("properties", [
    "def prop_a(inp, out):\n    return inp['percent'] < 200\n",
    "def prop_a(inp, out):\n    return False\n",
    "def prop_a(inp, out):\n    return True\n",
])
def test_forge_rejects_degenerate_holdouts_for_a_retry(properties: str) -> None:
    out = hd.forge(ISSUE, demo_target(), llm=FakeLLM({**GOOD, "properties": properties}), attempt=1)
    assert isinstance(out, hd.ForgeRejected) and all(r.startswith("lint: ") for r in out.reasons)


class NoSandbox:
    def create(self, *_a: Any, **_k: Any) -> Any:
        raise AssertionError("the lint must reject before any sandbox is created")


def test_gate_rejects_a_degenerate_holdout_before_any_sandbox() -> None:
    src = authored_holdout().source + b"\n\ndef prop_input_only(inp, out):\n    return inp['percent'] < 50\n"
    bad = hd.Holdout(demo_target(), src, "authored", "authored")
    rep = hd.gate(NoSandbox(), witness_image(), image(), baseline_tree(), bad,  # type: ignore[arg-type]
                  regression_cases=regression_cases(), seed=1, n=5)
    assert rep.ok is False and rep.reasons and rep.reasons[0].startswith("lint: PROP_IGNORES_OUTPUT")
