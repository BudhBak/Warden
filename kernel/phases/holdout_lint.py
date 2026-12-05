"""Structural lint for holdouts (THREAT_MATRIX row 21): deterministic, static, and *sound*.

The AST allowlist (G1, ``witness_runtime/allowlist.py``) decides whether holdout code is safe to run. This lint
decides whether it can be *meaningful*, and it rejects only properties that are degenerate under the evaluator's
exact semantics (``witness_runtime/evaluate._call``: a property passes iff ``fn(inp, out) is True``; any exception
is a failure). Each rule below follows from those semantics, so a rejected property is useless or harmful to every
implementation, never a sound check that happens to look odd:

* ``PROP_IGNORES_OUTPUT``: the property never reads ``out``. Its result is the same for every implementation, so
  it either passes everything (worthless) or, on the inputs where it is false, rejects every fix, correct ones
  included: the over-strict false FAIL of the live sweep in its purest form.
* ``PROP_NEVER_TRUE``: every ``return`` is a constant other than ``True`` (or there is none). ``is True`` can
  never hold, so the property rejects every implementation.
* ``PROP_TAUTOLOGY``: every ``return`` is the constant ``True`` and nothing in the body asserts or raises. Only an
  incidental exception could make it fail.
* ``UNREACHABLE_CODE``: statements after ``return``/``raise``/``break``/``continue`` in the same block: a check the
  author meant to make that never runs.
* ``INPUT_UNKNOWN_PARAM`` / ``INPUT_SHAPE``: where ``inputs`` is a literal ``st.fixed_dictionaries({...})``, a key
  that is not a parameter (single function) or a top level other than ``{"steps": ...}`` (sequence) makes every
  call fail with the same ``TypeError``, for the baseline, every mutant and every fix alike.
* ``INPUT_UNKNOWN_OP``: a step dict built at module level (``{"op": "x"}``, ``{"op": st.just("x")}``,
  ``st.sampled_from``) names an operation the sequence target does not have.
  Strategies that are not statically literal are left to the gates (no guessing, so no false rejects).

The lint runs on source that already passed G1 (``check`` returns ``[]`` for anything that does not parse).
"""

from __future__ import annotations

import ast
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

_TERMINAL = (ast.Return, ast.Raise, ast.Break, ast.Continue)


@dataclass(frozen=True)
class LintFinding:
    code: str
    line: int
    detail: str

    def __str__(self) -> str:
        return f"{self.code} (line {self.line}): {self.detail}"


def _own_nodes(fn: ast.FunctionDef) -> Iterator[ast.AST]:
    """Nodes of ``fn``'s body, not descending into nested defs or lambdas (their returns are not ``fn``'s)."""
    stack: list[ast.AST] = list(fn.body)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                stack.append(child)


def _reads(fn: ast.FunctionDef, name: str) -> bool:
    """Whether ``name`` is loaded anywhere in ``fn`` (nested lambdas and comprehensions included)."""
    return any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load) for n in ast.walk(fn))


def _unreachable(body: Sequence[ast.stmt]) -> Iterator[ast.stmt]:
    for i, stmt in enumerate(body):
        if isinstance(stmt, _TERMINAL) and i + 1 < len(body):
            yield body[i + 1]
            break
    for stmt in body:
        for field in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, field, None)
            if isinstance(sub, list) and not isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                yield from _unreachable(sub)
        if isinstance(stmt, ast.Try):
            for h in stmt.handlers:
                yield from _unreachable(h.body)
        if isinstance(stmt, ast.Match):
            for case in stmt.cases:
                yield from _unreachable(case.body)


def _prop(fn: ast.FunctionDef) -> list[LintFinding]:
    out: list[LintFinding] = []
    params = [a.arg for a in fn.args.args]
    out_name = params[1] if len(params) == 2 else "out"
    if not _reads(fn, out_name):
        out.append(LintFinding("PROP_IGNORES_OUTPUT", fn.lineno,
                               f"{fn.name} never reads {out_name!r}: it judges every implementation alike"))
    own = list(_own_nodes(fn))
    returns = [n for n in own if isinstance(n, ast.Return)]
    values = [r.value for r in returns]
    if all(v is None or (isinstance(v, ast.Constant) and v.value is not True) for v in values):
        out.append(LintFinding("PROP_NEVER_TRUE", fn.lineno,
                               f"{fn.name} never returns True: it rejects every implementation"))
    elif all(isinstance(v, ast.Constant) and v.value is True for v in values) and not any(
            isinstance(n, ast.Assert | ast.Raise) for n in own):
        out.append(LintFinding("PROP_TAUTOLOGY", fn.lineno, f"{fn.name} returns True on every path"))
    return out


def _fixed_dict(node: ast.expr) -> ast.Dict | None:
    """The dict literal of ``st.fixed_dictionaries({...})`` (any module alias), or None."""
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "fixed_dictionaries" and node.args and isinstance(node.args[0], ast.Dict)):
        return node.args[0]
    return None


def _literal_keys(d: ast.Dict) -> list[str] | None:
    keys: list[str] = []
    for k in d.keys:
        if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
            return None  # ``**spread`` or a computed key: not statically known
        keys.append(k.value)
    return keys


def _op_names(value: ast.expr) -> list[str]:
    """Literal op names of a step's ``"op"`` value: ``"x"``, ``st.just("x")`` or ``st.sampled_from([...])``."""
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return [value.value]
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.args:
        arg = value.args[0]
        if value.func.attr == "just":
            return _op_names(arg)
        if value.func.attr == "sampled_from" and isinstance(arg, ast.List | ast.Tuple):
            return [e.value for e in arg.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


def _unknown_ops(nodes: Sequence[ast.expr], ops: Sequence[str]) -> list[LintFinding]:
    """Every step dict (``{"op": ..., ...}``) built at module level, ``inputs`` or the strategies it composes."""
    unknown: dict[str, int] = {}
    for expr in nodes:
        for node in ast.walk(expr):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values, strict=True):
                    if isinstance(k, ast.Constant) and k.value == "op":
                        for name in _op_names(v):
                            if name not in ops:
                                unknown.setdefault(name, getattr(node, "lineno", 0))
    if not unknown:
        return []
    return [LintFinding("INPUT_UNKNOWN_OP", min(unknown.values()),
                        f"inputs use operations {sorted(unknown)} the target does not have ({list(ops)})")]


def _inputs(expr: ast.expr, params: Sequence[str], ops: Sequence[str]) -> list[LintFinding]:
    d = _fixed_dict(expr)
    keys = None if d is None else _literal_keys(d)
    if keys is None:
        return []
    line = getattr(expr, "lineno", 0)
    if not ops:
        extra = sorted(set(keys) - set(params))
        return [LintFinding("INPUT_UNKNOWN_PARAM", line,
                            f"inputs draw {extra} but the target's parameters are {list(params)}")] if extra else []
    if keys != ["steps"]:
        return [LintFinding("INPUT_SHAPE", line, f"a sequence input must be {{'steps': [...]}}, not keys {keys}")]
    return []


def check(source: bytes, params: Sequence[str] = (), ops: Sequence[str] = ()) -> list[LintFinding]:
    """Findings for a holdout module that already passed G1. ``params`` / ``ops`` are the target's
    (``TargetSig.params``, the op names of ``TargetSig.ops``); empty means "do not check inputs keys"."""
    try:
        tree = ast.parse(source, filename="<holdout>")
    except (SyntaxError, ValueError, RecursionError):
        return []  # G1 owns parse errors
    findings: list[LintFinding] = []
    if ops:
        assigned = [st.value for st in tree.body if isinstance(st, ast.Assign)]
        findings += _unknown_ops(assigned, ops)
    for stmt in tree.body:
        if isinstance(stmt, ast.FunctionDef):
            if stmt.name.startswith("prop_"):
                findings += _prop(stmt)
            findings += [LintFinding("UNREACHABLE_CODE", s.lineno, f"statement after a jump in {stmt.name}")
                         for s in _unreachable(stmt.body)]
        elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
              and stmt.targets[0].id == "inputs" and (params or ops)):
            findings += _inputs(stmt.value, params, ops)
    return findings
