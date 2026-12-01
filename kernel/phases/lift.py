"""Literal F2P assertion lifting (blueprint §3.7.4, guarantee X5).

At BASELINE, the bodies of fail-to-pass tests are scanned with ``ast``, parsed from **bytes**, for:

    assert <target>(<literals>) == <literal>
    assert <target>(<literals>) == pytest.approx(<literal>[, rel=<literal>][, abs=<literal>])
    assert <target>(<literals>) is None | True | False

Each match becomes an ``(input kwargs, expected)`` case. The case is replayed through B′ and compared
in C, outside every VM that ran agent code. Literals are JSON-encodable Python literals plus
``Decimal("<str>")`` and unary minus. Positional arguments are mapped to parameter names from the
target's own ``def`` in the baseline tree. Anything else is counted in ``n`` but not lifted, so the
certificate honestly prints ``lifted k/n``.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

MAX_SAFE_INT = 2**53 - 1


class NotLiteral(Exception):
    pass


@dataclass(frozen=True)
class LiftedCase:
    test: str  # "<file>::<test function>"
    line: int
    target: str  # function name
    kwargs: Mapping[str, Any]  # tagged JSON (floats -> {"$f"}, Decimals -> {"$d"})
    expected: Any  # tagged JSON; for "is" comparisons one of None/True/False
    op: str  # "eq" | "approx" | "is"
    rel: Any = None  # tagged JSON number or None (approx only)
    abs: Any = None

    def to_json(self) -> dict[str, Any]:
        return {
            "test": self.test, "line": self.line, "target": self.target, "kwargs": dict(self.kwargs),
            "expected": self.expected, "op": self.op, "rel": self.rel, "abs": self.abs,
        }


@dataclass(frozen=True)
class LiftReport:
    cases: tuple[LiftedCase, ...]
    total_asserts: int  # n: every assert statement in the F2P test bodies
    skipped: tuple[tuple[str, int, str], ...] = field(default_factory=tuple)  # (test, line, reason)

    @property
    def label(self) -> str:
        return f"{len(self.cases)}/{self.total_asserts}"


def literal(node: ast.expr) -> Any:
    """Evaluate a restricted literal to tagged JSON. Raises ``NotLiteral``."""
    if isinstance(node, ast.Constant):
        v = node.value
        if v is None or isinstance(v, bool | str):
            return v
        if isinstance(v, int):
            return v if -MAX_SAFE_INT <= v <= MAX_SAFE_INT else {"$i": str(v)}
        if isinstance(v, float):
            if v != v or v in (float("inf"), float("-inf")):
                raise NotLiteral("non-finite float")
            return {"$f": repr(v)}
        raise NotLiteral(type(v).__name__)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = literal(node.operand)
        if isinstance(inner, bool) or inner is None:
            raise NotLiteral("unary minus on non-number")
        if isinstance(inner, int):
            return -inner
        if isinstance(inner, dict) and len(inner) == 1:
            (tag, val), = inner.items()
            if tag in ("$f", "$d", "$i") and isinstance(val, str):
                neg = val[1:] if val.startswith("-") else "-" + val
                return int(neg) if tag == "$i" and -MAX_SAFE_INT <= int(neg) <= MAX_SAFE_INT else {tag: neg}
        raise NotLiteral("unary minus")
    if isinstance(node, ast.List | ast.Tuple):
        return [literal(e) for e in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values, strict=True):
            if k is None or not isinstance(k, ast.Constant) or not isinstance(k.value, str):
                raise NotLiteral("dict key")
            if k.value.startswith("$") or k.value in out:
                raise NotLiteral("reserved or duplicate key")
            out[k.value] = literal(v)
        return out
    if (
        isinstance(node, ast.Call)
        and _callee_name(node.func) == "Decimal"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str | int)
    ):
        try:
            d = Decimal(node.args[0].value)
        except InvalidOperation as exc:
            raise NotLiteral("bad Decimal") from exc
        if not d.is_finite():
            raise NotLiteral("non-finite Decimal")
        return {"$d": str(d)}
    raise NotLiteral(type(node).__name__)


def _callee_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def target_params(source: bytes, target: str) -> list[str] | None:
    """Positional parameter names of ``def target`` in a module's source, or None if absent or unsupported
    (``*args``/``**kwargs``, or positional-only parameters, which cannot be passed as keywords)."""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == target:
            a = node.args
            if a.vararg or a.kwarg or a.posonlyargs:
                return None
            return [p.arg for p in a.args]
    return None


def _call_kwargs(call: ast.Call, params: Sequence[str]) -> dict[str, Any]:
    if len(call.args) > len(params):
        raise NotLiteral("too many positional args")
    kwargs: dict[str, Any] = {}
    for name, arg in zip(params, call.args, strict=False):
        if isinstance(arg, ast.Starred):
            raise NotLiteral("starred arg")
        kwargs[name] = literal(arg)
    for kw in call.keywords:
        if kw.arg is None or kw.arg in kwargs or kw.arg not in params:
            raise NotLiteral("bad keyword")
        kwargs[kw.arg] = literal(kw.value)
    return kwargs


def _lift_assert(node: ast.Assert, target: str, params: Sequence[str], test: str) -> LiftedCase:
    t = node.test
    if not isinstance(t, ast.Compare) or len(t.ops) != 1 or len(t.comparators) != 1:
        raise NotLiteral("not a single comparison")
    left, op, right = t.left, t.ops[0], t.comparators[0]
    if not (isinstance(left, ast.Call) and _callee_name(left.func) == target):
        raise NotLiteral("left side is not a call to the target")
    kwargs = _call_kwargs(left, params)
    if isinstance(op, ast.Is):
        if not (isinstance(right, ast.Constant) and right.value in (None, True, False)
                and (right.value is None or isinstance(right.value, bool))):
            raise NotLiteral("'is' against a non-singleton")
        return LiftedCase(test, node.lineno, target, kwargs, right.value, "is")
    if not isinstance(op, ast.Eq):
        raise NotLiteral("operator")
    if isinstance(right, ast.Call) and _callee_name(right.func) == "approx":
        if len(right.args) != 1:
            raise NotLiteral("approx arity")
        rel = abs_ = None
        for kw in right.keywords:
            if kw.arg == "rel":
                rel = literal(kw.value)
            elif kw.arg == "abs":
                abs_ = literal(kw.value)
            else:
                raise NotLiteral("approx keyword")
        return LiftedCase(test, node.lineno, target, kwargs, literal(right.args[0]), "approx", rel, abs_)
    return LiftedCase(test, node.lineno, target, kwargs, literal(right), "eq")


def lift(
    test_files: Mapping[str, bytes],
    f2p_nodes: frozenset[str],
    target: str,
    params: Sequence[str],
) -> LiftReport:
    """Lift literal asserts from the F2P test functions (node ids ``<file>::<func>``; parametrised ids
    are matched on their function name)."""
    wanted: dict[str, set[str]] = {}
    for nid in f2p_nodes:
        path, _, rest = nid.partition("::")
        func = rest.split("::")[-1].split("[")[0]
        wanted.setdefault(path, set()).add(func)
    cases: list[LiftedCase] = []
    skipped: list[tuple[str, int, str]] = []
    total = 0
    for path in sorted(wanted):
        src = test_files.get(path)
        if src is None:
            continue
        tree = ast.parse(src)  # bytes in: PEP 263 decoding happens inside the parser (no str round-trip)
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef) or fn.name not in wanted[path]:
                continue
            test = f"{path}::{fn.name}"
            for node in ast.walk(fn):
                if not isinstance(node, ast.Assert):
                    continue
                total += 1
                try:
                    cases.append(_lift_assert(node, target, params, test))
                except NotLiteral as exc:
                    skipped.append((test, node.lineno, str(exc)))
    return LiftReport(tuple(cases), total, tuple(skipped))
