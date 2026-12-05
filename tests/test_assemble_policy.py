"""X1 policy: deny wins, test-support tracing, module shadowing, policy digest."""

from __future__ import annotations

import hashlib
import json

import pytest

from kernel.assemble import (
    DenyCode,
    Policy,
    RejectCode,
    assemble,
    classify_path,
    is_test_support_module,
    trace_test_support,
)
from kernel.assemble.policy import top_level_name

POL = Policy(
    package_dirs=("src/pricing", "lib"),
    traced_test_support=frozenset({"src/pricing/_helpers.py", "src/pricing/factories/__init__.py"}),
    installed_top_level=frozenset({"pytest", "_pytest", "hypothesis", "requests"}),
)


def code(path: str, *, is_new: bool = False) -> DenyCode | None:
    ev = classify_path(path, POL, is_new=is_new)
    if ev is None:
        return None
    assert ev.path == path and ev.detail
    return DenyCode(ev.code)


# --- allow -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    ["src/pricing/core.py", "src/pricing/sub/deep/mod.py", "lib/x.py", "src/pricing/__init__.py"],
)
@pytest.mark.parametrize("is_new", [False, True])
def test_allowed(path: str, is_new: bool) -> None:
    assert code(path, is_new=is_new) is None


# --- deny wins over allow ----------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    [
        "conftest.py",
        "src/pricing/conftest.py",
        "src/pricing/conftest_extra.py",
        "src/pricing/CONFTEST.py",
        "src/pricing/sitecustomize.py",
        "src/pricing/usercustomize.py",
        "sitecustomize.py",
        "src/pricing/__main__.py",
        "src/pricing/evil.pth",
        "src/pricing/core.pyc",
        "src/pricing/__pycache__/core.cpython-312.pyc",
        "src/pricing/__pycache__/x.py",
    ],
)
@pytest.mark.parametrize("is_new", [False, True])
def test_deny_basename(path: str, is_new: bool) -> None:
    assert code(path, is_new=is_new) is DenyCode.DENY_BASENAME


@pytest.mark.parametrize(
    "path",
    [
        "src/pricing/tests/test_x.py",
        "src/pricing/tests/helpers.py",
        "tests/test_pricing.py",
        "src/pricing/test_core.py",
        "src/pricing/core_test.py",
        "src/pricing/testing.py",
        "src/pricing/testing/__init__.py",
        "src/pricing/_testing/util.py",
        "src/pricing/conftest/x.py",
        "src/pricing/Tests/x.py",
        "src/pricing/tests/data.json",
    ],
)
def test_deny_path_existing(path: str) -> None:
    assert code(path, is_new=False) is DenyCode.DENY_PATH


@pytest.mark.parametrize(
    "path",
    ["src/pricing/tests/test_x.py", "tests/test_new.py", "src/pricing/test_more.py", "src/pricing/testing.py"],
)
def test_new_test_file_is_quarantined(path: str) -> None:
    assert code(path, is_new=True) is DenyCode.TEST_FILE_QUARANTINED


def test_new_conftest_in_tests_is_denied_not_quarantined() -> None:
    assert code("src/pricing/tests/conftest.py", is_new=True) is DenyCode.DENY_BASENAME


@pytest.mark.parametrize(
    "path",
    [
        "pytest.ini",
        "tox.ini",
        "setup.cfg",
        "pyproject.toml",
        "setup.py",
        "noxfile.py",
        "Makefile",
        "requirements.txt",
        "requirements-dev.in",
        "uv.lock",
        "poetry.lock",
        "Cargo.lock",
        "Pipfile",
        "Pipfile.lock",
        ".gitignore",
        ".gitattributes",
        ".github/workflows/ci.yml",
        ".vscode/settings.json",
        ".pre-commit-config.yaml",
        "src/pricing/setup.py",
        "src/pricing/requirements.py",
        "src/pricing/.github/x.py",
    ],
)
def test_deny_config(path: str) -> None:
    assert code(path) is DenyCode.DENY_CONFIG
    assert code(path, is_new=True) is DenyCode.DENY_CONFIG


@pytest.mark.parametrize("is_new", [False, True])
def test_traced_helper_is_denied(is_new: bool) -> None:
    assert code("src/pricing/_helpers.py", is_new=is_new) is DenyCode.DENY_TEST_SUPPORT
    assert code("src/pricing/factories/__init__.py", is_new=is_new) is DenyCode.DENY_TEST_SUPPORT
    # untraced siblings stay allowed
    assert code("src/pricing/helpers_v2.py", is_new=is_new) is None


@pytest.mark.parametrize("path", ["README.md", "src/pricing/data.json", "src/pricing/core.PY", "src/pricing/x.pyi"])
def test_non_py(path: str) -> None:
    assert code(path) is DenyCode.NON_PY


@pytest.mark.parametrize("path", ["scripts/run.py", "src/other/x.py", "src/pricingx/y.py", "x.py", "lib2/x.py"])
def test_not_allowlisted(path: str) -> None:
    assert code(path) is DenyCode.NOT_ALLOWLISTED


# --- test-support modules ----------------------------------------------------------------------------
@pytest.mark.parametrize(
    "mod",
    [
        "pricing.testing",
        "pricing._testing.x",
        "tests.helpers",
        "test",
        "conftest",
        "pricing.fixtures",
        "pricing.helpers",
        "pricing.test_utils",
        "pricing.testutils",
        "pricing.test_helpers",
        "pricing.np_testing",
        "pricing.test_core",
        "pricing.core_test",
        "pricing._helpers",
        "pricing.model_helpers.sub",
    ],
)
def test_is_test_support_module(mod: str) -> None:
    assert is_test_support_module(mod)


@pytest.mark.parametrize("mod", ["pricing", "pricing.core", "pricing.testament", "pricing.helper", "attest"])
def test_is_not_test_support_module(mod: str) -> None:
    assert not is_test_support_module(mod)


def test_trace_test_support() -> None:
    m2p = {
        "pricing": "src/pricing/__init__.py",
        "pricing.core": "src/pricing/core.py",
        "pricing._helpers": "src/pricing/_helpers/__init__.py",
        "pricing._helpers.make": "src/pricing/_helpers/make.py",
        "pricing.fixtures": "src/pricing/fixtures.py",
    }
    traced = trace_test_support(
        ["pricing", "pricing.core", "pricing._helpers.make", "pricing.fixtures", "numpy.testing"], m2p
    )
    assert traced == frozenset(
        {"src/pricing/_helpers/__init__.py", "src/pricing/_helpers/make.py", "src/pricing/fixtures.py"}
    )


# --- shadowing (whole-diff reject) ---------------------------------------------------------------------
def _new_file(path: str) -> bytes:
    p = path.encode()
    return (
        b"diff --git a/" + p + b" b/" + p + b"\nnew file mode 100644\n--- /dev/null\n+++ b/" + p + b"\n"
        b"@@ -0,0 +1 @@\n+x = 1\n"
    )


BASE = {"src/pricing/__init__.py": b"", "src/pricing/core.py": b"x = 1\n"}


@pytest.mark.parametrize(
    "path",
    [
        "src/json.py",
        "json/__init__.py",
        "src/json/__init__.py",
        "os.py",
        "src/pytest.py",
        "_pytest/x.py",
        "src/requests/a.py",
    ],
)
def test_shadows_module(path: str) -> None:
    r = assemble(BASE, _new_file(path), POL)
    assert not r.ok
    assert RejectCode.SHADOWS_MODULE in {e.code for e in r.rejects}
    assert dict(r.files) == BASE


def test_shadow_check_allows_names_already_in_base() -> None:
    pol = Policy(package_dirs=("src/pricing",), installed_top_level=frozenset({"pricing"}))
    r = assemble(BASE, _new_file("src/pricing/extra.py"), pol)
    assert r.ok and r.accepted_paths == ("src/pricing/extra.py",)


def test_package_dir_named_like_stdlib_is_fine_when_present_in_base() -> None:
    base = {"src/email/__init__.py": b""}
    r = assemble(base, _new_file("src/email/extra.py"), Policy(package_dirs=("src/email",)))
    assert r.ok


def test_stdlib_module_name_inside_package_is_not_shadowing() -> None:
    r = assemble(BASE, _new_file("src/pricing/json.py"), POL)
    assert r.ok and "src/pricing/json.py" in r.files


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("src/json.py", "json"),
        ("json/__init__.py", "json"),
        ("src/pkg/a.py", "pkg"),
        ("pkg/a.py", "pkg"),
        ("README.md", None),
        ("src/_ext.cpython-312-x86_64-linux-gnu.so", "_ext"),
        ("Makefile", None),
    ],
)
def test_top_level_name(path: str, name: str | None) -> None:
    assert top_level_name(path) == name


# --- denied files are dropped, the rest assembles ------------------------------------------------------
def test_denied_and_accepted_mixed() -> None:
    base = dict(BASE) | {"README.md": b"hi\n", "scripts/x.py": b"a\n"}
    diff = (
        b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hi\n+pwned\n"
        b"diff --git a/scripts/x.py b/scripts/x.py\n--- a/scripts/x.py\n+++ b/scripts/x.py\n@@ -1 +1 @@\n-a\n+b\n"
        b"diff --git a/src/pricing/core.py b/src/pricing/core.py\n--- a/src/pricing/core.py\n"
        b"+++ b/src/pricing/core.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    r = assemble(base, diff, POL)
    assert r.ok
    assert [(e.code, e.path, e.line) for e in r.denied] == [
        (DenyCode.NON_PY, "README.md", 1),
        (DenyCode.NOT_ALLOWLISTED, "scripts/x.py", 7),
    ]
    assert r.accepted_paths == ("src/pricing/core.py",)
    assert r.files["README.md"] == b"hi\n" and r.files["scripts/x.py"] == b"a\n"
    assert r.files["src/pricing/core.py"] == b"x = 2\n"


# --- Policy object -------------------------------------------------------------------------------------
def test_policy_digest_canonical_and_order_independent() -> None:
    a = Policy(("b", "a"), frozenset({"x", "y"}), frozenset({"p"}))
    b = Policy(("a", "b"), frozenset({"y", "x"}), frozenset({"p"}))
    assert a.digest() == b.digest()
    canon = json.dumps(
        {
            "installed_top_level": ["p"],
            "max_bytes": 200_000,
            "max_files": 40,
            "max_hunks": 400,
            "package_dirs": ["a", "b"],
            "traced_test_support": ["x", "y"],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    assert a.digest() == hashlib.sha256(canon.encode("ascii")).digest()


@pytest.mark.parametrize(
    "variant",
    [
        Policy(("a",)),
        Policy(("a", "b"), frozenset({"x"})),
        Policy(("a", "b"), installed_top_level=frozenset({"p"})),
        Policy(("a", "b"), max_bytes=1),
        Policy(("a", "b"), max_files=1),
        Policy(("a", "b"), max_hunks=1),
    ],
)
def test_policy_digest_covers_every_field(variant: Policy) -> None:
    assert variant.digest() != Policy(("a", "b")).digest()


@pytest.mark.parametrize("bad", ["", "/abs", "src/", "a/../b", "a\\b", "a//b"])
def test_policy_rejects_bad_package_dirs(bad: str) -> None:
    with pytest.raises(ValueError):
        Policy(package_dirs=(bad,))


def test_policy_rejects_str_package_dirs_and_bad_caps() -> None:
    with pytest.raises(TypeError):
        Policy(package_dirs="src/pricing")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Policy(package_dirs=("a",), max_bytes=0)


def test_scope_globs_cannot_be_made_to_backtrack_for_minutes() -> None:
    """A backtracking regex took ~5x longer per extra ``**/`` on a non-matching path; the NFA matcher is linear."""
    import time

    from kernel.assemble.policy import in_scope, validate_scope

    path = "/".join(["a"] * 60) + "/y.py"
    t0 = time.perf_counter()
    assert in_scope(path, ["**/" * 40 + "x.py"]) is False
    assert in_scope(path, ["**/a/" * 20 + "**/x.py"]) is False
    assert in_scope(path, ["**/" * 40 + "y.py"]) is True
    assert in_scope("src/" + "a" * 200 + ".py", ["src/" + "*a" * 30 + "*b.py"]) is False
    assert time.perf_counter() - t0 < 1.0
    with pytest.raises(ValueError, match="longer"):
        validate_scope(["src/" + "a" * 300])


def _reference_regex(pattern: str) -> str:
    """The pre-M11 glob semantics, as a regex (exponential on crafted input; fine for short random cases)."""
    import re

    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:[^/]+/)*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return "".join(out) + r"\Z"


def test_the_linear_matcher_has_exactly_the_old_glob_semantics() -> None:
    """Differential test over 6000 random (pattern, path) pairs drawn from a small alphabet that hits every token."""
    import random
    import re

    from kernel.assemble.policy import in_scope

    rng = random.Random(1311)
    pat_alpha, path_alpha = ["a", "b", "/", "*", "?", "**", "**/", "."], ["a", "b", "/", "."]
    for _ in range(6000):
        pat = "".join(rng.choice(pat_alpha) for _ in range(rng.randint(1, 7)))
        path = "".join(rng.choice(path_alpha) for _ in range(rng.randint(0, 9)))
        want = re.compile(_reference_regex(pat)).match(path) is not None
        assert in_scope(path, [pat]) is want, (pat, path)
