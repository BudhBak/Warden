"""G1: the AST gate for Holdout Forger code (blueprint §3.7.1). Stdlib only; runs on **bytes**.

The Forger is an LLM that reads untrusted issue text, so its output is hostile until proven otherwise. The
gate runs in the kernel at forge time and again inside sandbox C before anything is executed. It is a
whitelist for imports and a blacklist for constructs, and it also checks the module *shape*:

    inputs = <strategy expression producing kwargs dicts>        # exactly one module-level assignment
    def prop_<name>(inp, out) -> bool: ...                       # one or more top-level properties

``out`` is the decoded output value when the call returned, or an ``evaluate.Raised`` instance (with
``exc_type``) when it raised. The gate returns violations as strings; an empty list means the source is
acceptable. It never executes the source.
"""

from __future__ import annotations

import ast
import importlib
import types

MAX_SOURCE_BYTES = 32_768
MAX_PROPS = 8

ALLOWED_MODULES = frozenset({
    "hypothesis", "hypothesis.strategies", "math", "re", "decimal", "fractions", "itertools", "functools",
    "collections",
})
# `from hypothesis import X` is limited to the strategies module: settings/seed/given/assume would let the
# Forger change how inputs are drawn.
ALLOWED_HYPOTHESIS_NAMES = frozenset({"strategies"})
UNBOUNDED_ITERTOOLS = frozenset({"count", "cycle", "repeat"})
BANNED_MODULES = frozenset({"os", "sys", "io", "subprocess", "importlib", "ctypes", "pickle"})
BANNED_CALLS = frozenset({
    "open", "exec", "eval", "compile", "getattr", "setattr", "delattr", "__import__", "globals", "locals",
    "vars", "input", "breakpoint", "print", "assume", "target", "dir", "type", "object", "memoryview",
    # Leaving the process or raising past ``except Exception``: a property that raised SystemExit for one output
    # killed the evaluator in C, and an evaluation crash is a Witness RED, so a prompt-injected Forger could turn a
    # correct patch into a FAIL. (evaluate._call also catches BaseException, as a second layer.)
    "exit", "quit", "help", "copyright", "credits", "license", "SystemExit", "KeyboardInterrupt", "GeneratorExit",
    "BaseException", "BaseExceptionGroup",
})
STATEFUL_NAMES = frozenset({"RuleBasedStateMachine", "rule", "initialize", "invariant", "precondition", "Bundle"})
BANNED_ATTRS = frozenset({
    "filter", "data", "target", "assume", "register_type_strategy", "settings", "seed", "given", "event", "note",
    "format", "format_map", "mro", "tb_frame", "tb_next",
})
BANNED_ATTR_PREFIXES = ("gi_", "cr_", "ag_", "f_")
BROAD_EXCEPTIONS = frozenset({"Exception", "BaseException"})
# Allowed modules hold other modules as plain attributes (``re.enum``, ``fractions.sys``, ``collections._sys``,
# ``fractions.operator``): ``re.enum.sys.modules["os"]`` reached os in sandbox C through a chain whose head was
# allowed. So a module may only be used as ``module.attr``, and every chain rooted at one is resolved against the
# real module: reaching any module outside this set is a violation.
REACHABLE_MODULES = ALLOWED_MODULES | {"collections.abc"}
# Names the evaluator pre-binds (witness_runtime.evaluate / kernel MODULE_HEADER) even without an import line.
PREBOUND_MODULES = {"st": "hypothesis.strategies", "math": "math", "re": "re", "itertools": "itertools",
                    "functools": "functools", "collections": "collections"}


def _dotted(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _module(name: str) -> types.ModuleType | None:
    try:
        return importlib.import_module(name)
    except ImportError:  # pragma: no cover - every allowed module is installed in the kernel and in C
        return None


class _Gate(ast.NodeVisitor):
    def __init__(self) -> None:
        self.violations: list[str] = []
        self.hypothesis_aliases: set[str] = set()
        self.modules: dict[str, str] = dict(PREBOUND_MODULES)  # local name -> module it is bound to
        self.attr_heads: set[int] = set()  # ids of Name nodes that are the head of an attribute chain

    def collect(self, tree: ast.AST) -> None:
        """First pass: module bindings (so use before the import line is judged too) and attribute heads."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                self.attr_heads.add(id(node.value))
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in REACHABLE_MODULES:
                        bound = alias.asname or alias.name.split(".")[0]
                        self.modules[bound] = alias.name if alias.asname else alias.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module in REACHABLE_MODULES and not node.level:
                mod = _module(node.module)
                for alias in node.names:
                    if isinstance(getattr(mod, alias.name, None), types.ModuleType):
                        self.modules[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def check_chain(self, node: ast.Attribute) -> None:
        """A chain rooted at a module: no step may reach a module outside REACHABLE_MODULES."""
        parts: list[str] = []
        cur: ast.expr = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if not (isinstance(cur, ast.Name) and cur.id in self.modules):
            return
        obj: object = _module(self.modules[cur.id])
        path = self.modules[cur.id]
        for attr in reversed(parts):
            obj = getattr(obj, attr, None)
            path = f"{path}.{attr}"
            if obj is None:
                return
            if isinstance(obj, types.ModuleType) and obj.__name__ not in REACHABLE_MODULES:
                self.bad(node, f"{path} reaches module {obj.__name__!r}, which is not on the allowlist")
                return

    def bad(self, node: ast.AST, msg: str) -> None:
        self.violations.append(f"line {getattr(node, 'lineno', 0)}: {msg}")

    # --- imports ---
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name in BANNED_MODULES or alias.name.split(".")[0] in BANNED_MODULES:
                self.bad(node, f"import of banned module {alias.name!r}")
            elif alias.name not in ALLOWED_MODULES:
                self.bad(node, f"import of {alias.name!r} is not on the allowlist")
            elif alias.name == "hypothesis" or (alias.name == "hypothesis.strategies" and not alias.asname):
                self.hypothesis_aliases.add(alias.asname or "hypothesis")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        if node.level:
            self.bad(node, "relative imports are not allowed")
        elif mod.split(".")[0] in BANNED_MODULES:
            self.bad(node, f"import from banned module {mod!r}")
        elif mod not in ALLOWED_MODULES:
            self.bad(node, f"import from {mod!r} is not on the allowlist")
        else:
            for alias in node.names:
                if alias.name == "*":
                    self.bad(node, "star imports are not allowed")
                elif mod == "hypothesis" and alias.name not in ALLOWED_HYPOTHESIS_NAMES:
                    self.bad(node, f"'from hypothesis import {alias.name}' is not allowed")
                elif mod == "itertools" and alias.name in UNBOUNDED_ITERTOOLS:
                    self.bad(node, f"unbounded itertools.{alias.name}")
                elif alias.name in BANNED_ATTRS | BANNED_CALLS | STATEFUL_NAMES:
                    self.bad(node, f"import of banned name {alias.name!r}")
                elif alias.name.startswith("_"):
                    self.bad(node, f"import of private name {alias.name!r}")
                else:
                    sub = getattr(_module(mod), alias.name, None)
                    if isinstance(sub, types.ModuleType) and sub.__name__ not in REACHABLE_MODULES:
                        self.bad(node, f"'from {mod} import {alias.name}' reaches module {sub.__name__!r}")
        self.generic_visit(node)

    # --- names and attributes ---
    def visit_Name(self, node: ast.Name) -> None:
        if node.id in self.modules and isinstance(node.ctx, ast.Load) and id(node) not in self.attr_heads:
            self.bad(node, f"module {node.id!r} may only be used as {node.id}.<name>, not as a value")
        if node.id.startswith("__"):
            self.bad(node, f"dunder name {node.id!r}")
        elif node.id in BANNED_CALLS:
            self.bad(node, f"banned name {node.id!r}")
        elif node.id in STATEFUL_NAMES:
            self.bad(node, f"stateful testing name {node.id!r}")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        attr = node.attr
        dotted = _dotted(node)
        self.check_chain(node)
        if attr.startswith("__"):
            self.bad(node, f"dunder attribute {attr!r}")
        elif attr.startswith("_"):
            self.bad(node, f"private attribute {attr!r}")
        elif attr in BANNED_ATTRS:
            self.bad(node, f"banned attribute {attr!r}")
        elif attr.startswith(BANNED_ATTR_PREFIXES):
            self.bad(node, f"frame/generator internals attribute {attr!r}")
        elif attr in STATEFUL_NAMES:
            self.bad(node, f"stateful testing attribute {attr!r}")
        elif attr in BANNED_CALLS:
            self.bad(node, f"banned attribute {attr!r}")
        elif dotted is not None:
            head, _, rest = dotted.partition(".")
            if head in BANNED_MODULES:
                self.bad(node, f"use of banned module {head!r}")
            elif head == "itertools" and rest in UNBOUNDED_ITERTOOLS:
                self.bad(node, f"unbounded itertools.{rest}")
            elif head in self.hypothesis_aliases and rest.split(".")[0] not in ALLOWED_HYPOTHESIS_NAMES:
                self.bad(node, f"hypothesis.{rest.split('.')[0]} is not allowed")
        self.generic_visit(node)

    # --- statements and expressions ---
    def visit_Global(self, node: ast.Global) -> None:
        self.bad(node, "global statement")

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.bad(node, "nonlocal statement")

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.bad(node, "class definitions are not allowed")

    def visit_While(self, node: ast.While) -> None:
        self.bad(node, "while loops are unbounded")

    def visit_With(self, node: ast.With) -> None:
        self.bad(node, "with statements are not allowed")

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.bad(node, "async functions are not allowed")

    def visit_Await(self, node: ast.Await) -> None:
        self.bad(node, "await is not allowed")

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node.decorator_list:
            self.bad(node, f"decorators are not allowed (on {node.name!r})")
        if node.name.startswith("__"):
            self.bad(node, f"dunder function name {node.name!r}")
        if node.args.defaults or any(d is not None for d in node.args.kw_defaults):
            self.bad(node, f"default arguments are not allowed (on {node.name!r})")
        self.generic_visit(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        if node.args.defaults or any(d is not None for d in node.args.kw_defaults):
            self.bad(node, "lambda with default arguments")
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        for h in node.handlers:
            names = [] if h.type is None else (h.type.elts if isinstance(h.type, ast.Tuple) else [h.type])
            if h.type is None or any(isinstance(n, ast.Name) and n.id in BROAD_EXCEPTIONS for n in names):
                self.bad(h, "broad except clause")
        self.generic_visit(node)

    def visit_TryStar(self, node: ast.TryStar) -> None:
        self.bad(node, "except* is not allowed")


def _shape(tree: ast.Module) -> list[str]:
    out: list[str] = []
    inputs_count = 0
    props: list[ast.FunctionDef] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.Import | ast.ImportFrom):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue  # module docstring
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            if stmt.targets[0].id == "inputs":
                inputs_count += 1
            continue
        if isinstance(stmt, ast.FunctionDef):
            if stmt.name.startswith("prop_"):
                props.append(stmt)
            continue
        out.append(f"line {stmt.lineno}: unsupported module-level statement {type(stmt).__name__}")
    if inputs_count != 1:
        out.append(f"the module must assign 'inputs' exactly once at top level (found {inputs_count})")
    if not props:
        out.append("the module must define at least one top-level 'def prop_<name>(inp, out)'")
    if len(props) > MAX_PROPS:
        out.append(f"at most {MAX_PROPS} properties are allowed (found {len(props)})")
    seen: set[str] = set()
    for p in props:
        a = p.args
        if p.name in seen:
            out.append(f"line {p.lineno}: duplicate property {p.name!r}")
        seen.add(p.name)
        if [x.arg for x in a.args] != ["inp", "out"] or a.vararg or a.kwarg or a.kwonlyargs or a.posonlyargs:
            out.append(f"line {p.lineno}: property {p.name!r} must have exactly the parameters (inp, out)")
    return out


def check(source: bytes) -> list[str]:
    """Violations in the Forger module ``source`` (bytes); an empty list means it passes the gate."""
    if len(source) > MAX_SOURCE_BYTES:
        return [f"source is {len(source)} bytes (limit {MAX_SOURCE_BYTES})"]
    try:
        tree = ast.parse(source, filename="<holdout>")
    except (SyntaxError, ValueError, RecursionError) as exc:  # ValueError: null bytes
        return [f"does not parse: {type(exc).__name__}: {str(exc)[:120]}"]
    gate = _Gate()
    gate.collect(tree)
    gate.visit(tree)
    return gate.violations + _shape(tree)


def prop_names(source: bytes) -> list[str]:
    """Names of the top-level ``prop_*`` functions, in source order (call ``check`` first)."""
    tree = ast.parse(source)
    return [s.name for s in tree.body if isinstance(s, ast.FunctionDef) and s.name.startswith("prop_")]
