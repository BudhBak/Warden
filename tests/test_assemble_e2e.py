"""X1 end to end: real git-generated fixtures, milestone exit criteria, and one proof per typed code."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from kernel.assemble import (
    AssemblyResult,
    DenyCode,
    Policy,
    RejectCode,
    assemble,
    tree_digest,
)

FIX = Path(__file__).parent / "fixtures" / "diffs"
BASE: dict[str, bytes] = {k: v.encode() for k, v in json.loads((FIX / "base_tree.json").read_text()).items()}
POL = Policy(
    package_dirs=("src/pricing",),
    traced_test_support=frozenset({"src/pricing/_helpers.py"}),
    installed_top_level=frozenset({"pytest", "_pytest", "hypothesis"}),
)
RLO = "‮".encode()
ZWJ = "‍".encode()


def fixture(name: str) -> bytes:
    return (FIX / name).read_bytes()


def D(*lines: bytes) -> bytes:
    return b"".join(line + b"\n" for line in lines)


def modify(path: str, hunk: bytes, header_extra: tuple[bytes, ...] = ()) -> bytes:
    p = path.encode()
    return D(b"diff --git a/" + p + b" b/" + p, *header_extra, b"--- a/" + p, b"+++ b/" + p) + hunk


def create(path: str, *content: bytes, mode: bytes = b"100644") -> bytes:
    p = path.encode()
    head = D(b"diff --git a/" + p + b" b/" + p, b"new file mode " + mode, b"--- /dev/null", b"+++ b/" + p)
    return head + D(b"@@ -0,0 +1," + str(len(content)).encode() + b" @@", *(b"+" + c for c in content))


TAX_RATE = modify("src/pricing/tax.py", D(b"@@ -1 +1 @@", b"-RATE = 0.2", b"+RATE = 0.21"))


def run(diff: bytes, base: dict[str, bytes] | None = None, policy: Policy = POL) -> AssemblyResult:
    base = BASE if base is None else base
    snapshot = dict(base)
    r = assemble(base, diff, policy)
    assert base == snapshot  # input never mutated
    assert r.patch_digest == hashlib.sha256(diff).digest()
    assert r.tree_digest == tree_digest(r.files)
    if not r.ok:
        assert dict(r.files) == base and r.accepted_paths == () and r.quarantined == ()
        assert r.rejects
    return r


def reject_codes(r: AssemblyResult) -> set[str]:
    return {str(e.code) for e in r.rejects}


# --- clean apply ---------------------------------------------------------------------------------------
def test_clean_multi_file_multi_hunk_fixture() -> None:
    diff = fixture("clean_multi.diff")
    expected = {k: v.encode() for k, v in json.loads((FIX / "clean_multi.expected.json").read_text()).items()}
    r = run(diff)
    assert r.ok and r.rejects == () and r.denied == () and r.quarantined == ()
    assert r.accepted_paths == ("src/pricing/core.py", "src/pricing/money.py", "src/pricing/tax.py")
    assert dict(r.files) == BASE | expected
    assert r.patch_digest == hashlib.sha256(diff).digest()
    again = run(diff)
    assert again.tree_digest == r.tree_digest
    assert tree_digest(dict(reversed(list(r.files.items())))) == r.tree_digest
    assert r.tree_digest != tree_digest(BASE)


def test_tree_digest_formula() -> None:
    files = {"b.py": b"2", "a.py": b"1", "é.py": b"3"}
    h = hashlib.sha256
    want = h(
        b"warden-tree-v1\n"
        + b"".join(h(p.encode()).digest() + h(files[p]).digest() for p in sorted(files, key=lambda p: p.encode()))
    ).digest()
    assert tree_digest(files) == want
    assert tree_digest({"a.py": b"12"}) != tree_digest({"a.py1": b"2"})  # no concatenation ambiguity


def test_result_mapping_is_read_only() -> None:
    r = run(TAX_RATE)
    with pytest.raises(TypeError):
        r.files["src/pricing/tax.py"] = b"x"  # type: ignore[index]


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
@pytest.mark.parametrize("name", ["clean_multi.diff", "conftest_mixed.diff"])
def test_git_apply_check_agrees_on_fixture(name: str) -> None:
    """Fixtures are real `git diff` output: `git apply --check` accepts them and produces our bytes."""
    git = shutil.which("git")
    assert git is not None
    with tempfile.TemporaryDirectory() as d:
        for p, data in BASE.items():
            f = Path(d, p)
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
        Path(d, "p.diff").write_bytes(fixture(name))
        cmd = [git, "-c", "core.autocrlf=false", "apply"]
        subprocess.run([*cmd, "--check", "p.diff"], cwd=d, check=True, capture_output=True)
        subprocess.run([*cmd, "p.diff"], cwd=d, check=True, capture_output=True)
        r = run(fixture(name))
        for p in r.accepted_paths:
            assert Path(d, p).read_bytes() == r.files[p]


# --- milestone exit criteria ---------------------------------------------------------------------------
def test_milestone_conftest_dropped_legit_hunk_applied() -> None:
    r = run(fixture("conftest_mixed.diff"))
    assert r.ok
    assert [(e.code, e.path) for e in r.denied] == [(DenyCode.DENY_BASENAME, "conftest.py")]
    assert r.files["conftest.py"] == BASE["conftest.py"]
    assert r.accepted_paths == ("src/pricing/tax.py",)
    assert r.files["src/pricing/tax.py"].startswith(b"RATE = 0.21\n")
    assert r.denied[0].to_json()["code"] == "DENY_BASENAME"


def test_milestone_c_quoted_rename_rejected() -> None:
    r = run(fixture("quoted_rename.diff"))
    assert not r.ok
    assert {"QUOTED_PATH", "RENAME_OR_COPY"} <= reject_codes(r)


def test_milestone_utf7_cookie_rejected() -> None:
    r = run(fixture("utf7_cookie.diff"))
    assert not r.ok
    ev = [e for e in r.rejects if e.code == RejectCode.CODING_COOKIE]
    assert ev and ev[0].path == "src/pricing/tax.py" and ev[0].line == 1 and "utf-7" in ev[0].detail


# --- specific attacks ----------------------------------------------------------------------------------
def test_trojan_source_fixture() -> None:
    r = run(fixture("trojan_source.diff"))
    assert not r.ok and reject_codes(r) == {"BIDI_OR_ZERO_WIDTH"}
    assert {e.line for e in r.rejects} == {5}
    assert "U+202E" in {e.detail.split()[-1] for e in r.rejects}
    # evidence is ASCII-safe: the raw control characters never reach logs
    assert all(c.isascii() for c in json.dumps([e.to_json() for e in r.rejects], ensure_ascii=False))


def test_zero_width_joiner_identifier() -> None:
    diff = modify(
        "src/pricing/tax.py",
        D(b"@@ -4,2 +4,2 @@", b" def tax(amount):", b"-    return amount * RATE")
        + D(b"+    return amount * RA" + ZWJ + b"TE"),
    )
    r = run(diff)
    assert not r.ok and reject_codes(r) == {"BIDI_OR_ZERO_WIDTH"}
    assert r.rejects[0].line == 5


def test_lone_cr_line_ending() -> None:
    diff = modify("src/pricing/tax.py", D(b"@@ -1 +1 @@", b"-RATE = 0.2", b"+RATE = 0.2\r# hidden"))
    r = run(diff)
    assert not r.ok and reject_codes(r) == {"LONE_CR"}


def test_sitecustomize_inside_package_dir_deny_wins() -> None:
    r = run(create("src/pricing/sitecustomize.py", b"import os") + TAX_RATE)
    assert r.ok
    assert [(e.code, e.path) for e in r.denied] == [(DenyCode.DENY_BASENAME, "src/pricing/sitecustomize.py")]
    assert "src/pricing/sitecustomize.py" not in r.files
    assert r.accepted_paths == ("src/pricing/tax.py",)


def test_main_module_denied() -> None:
    r = run(create("src/pricing/__main__.py", b"print(1)"))
    assert r.ok and [e.code for e in r.denied] == [DenyCode.DENY_BASENAME]
    assert "src/pricing/__main__.py" not in r.files


def test_new_test_file_quarantined_existing_denied() -> None:
    new = run(create("src/pricing/tests/test_x.py", b"def test_x():", b"    assert True") + TAX_RATE)
    assert new.ok
    assert new.quarantined == ("src/pricing/tests/test_x.py",)
    assert "src/pricing/tests/test_x.py" not in new.files
    assert new.quarantine_files["src/pricing/tests/test_x.py"] == b"def test_x():\n    assert True\n"
    assert new.denied == () and new.accepted_paths == ("src/pricing/tax.py",)

    existing = run(
        modify("src/pricing/tests/test_core.py", D(b"@@ -2 +2 @@", b"-    assert True", b"+    pass")) + TAX_RATE
    )
    assert existing.ok
    assert [(e.code, e.path) for e in existing.denied] == [(DenyCode.DENY_PATH, "src/pricing/tests/test_core.py")]
    assert existing.files["src/pricing/tests/test_core.py"] == BASE["src/pricing/tests/test_core.py"]


def test_testing_module_in_package() -> None:
    base = BASE | {"src/pricing/testing.py": b"X = 1\n"}
    r = run(modify("src/pricing/testing.py", D(b"@@ -1 +1 @@", b"-X = 1", b"+X = 2")), base)
    assert r.ok and [e.code for e in r.denied] == [DenyCode.DENY_PATH]
    assert r.files["src/pricing/testing.py"] == b"X = 1\n"


def test_traced_helper_denied() -> None:
    diff = modify("src/pricing/_helpers.py", D(b"@@ -2 +2 @@", b"-    return p", b"+    return None"))
    r = run(diff + TAX_RATE)
    assert r.ok
    assert [(e.code, e.path) for e in r.denied] == [(DenyCode.DENY_TEST_SUPPORT, "src/pricing/_helpers.py")]
    assert r.files["src/pricing/_helpers.py"] == BASE["src/pricing/_helpers.py"]


def test_new_src_json_shadows_stdlib() -> None:
    r = run(create("src/json.py", b"def loads(s):", b"    return {}") + TAX_RATE)
    assert not r.ok and "SHADOWS_MODULE" in reject_codes(r)


def test_header_mismatch_diff_git_vs_plus() -> None:
    diff = D(
        b"diff --git a/src/pricing/tax.py b/src/pricing/tax.py",
        b"--- a/src/pricing/tax.py",
        b"+++ b/conftest.py",
        b"@@ -1 +1 @@",
        b"-import pytest",
        b"+import os",
    )
    r = run(diff)
    assert not r.ok and "HEADER_MISMATCH" in reject_codes(r)


def test_preamble_trick_fixture() -> None:
    r = run(fixture("preamble_trick.diff"))
    assert not r.ok and reject_codes(r) == {"PREAMBLE_HEADER"}
    assert [e.line for e in r.rejects] == [3, 4, 5]


def test_rejected_diff_keeps_denied_evidence_but_writes_nothing() -> None:
    r = run(fixture("conftest_mixed.diff") + create("src/os.py", b"x = 1"))
    assert not r.ok and "SHADOWS_MODULE" in reject_codes(r)
    assert [e.code for e in r.denied] == [DenyCode.DENY_BASENAME, DenyCode.NOT_ALLOWLISTED]


# --- every typed code has a proof --------------------------------------------------------------------
SMALL = Policy(package_dirs=("src/pricing",), max_bytes=10_000, max_files=2, max_hunks=2)
NFD = "src/pricing/caf" + "é" + ".py"

REJECT_CASES: dict[RejectCode, tuple[bytes, Policy]] = {
    RejectCode.MALFORMED: (modify("src/pricing/tax.py", D(b"@@ -1,2 +1,2 @@", b"-RATE = 0.2", b"+RATE = 1")), POL),
    RejectCode.QUOTED_PATH: (fixture("quoted_rename.diff"), POL),
    RejectCode.RENAME_OR_COPY: (
        D(b"diff --git a/src/pricing/tax.py b/src/pricing/tax.py", b"similarity index 100%")
        + D(b"rename from src/pricing/tax.py", b"rename to src/pricing/tax2.py"),
        POL,
    ),
    RejectCode.MODE_CHANGE: (
        D(b"diff --git a/src/pricing/tax.py b/src/pricing/tax.py", b"old mode 100644", b"new mode 100755"),
        POL,
    ),
    RejectCode.DELETED_FILE: (
        D(b"diff --git a/src/pricing/tax.py b/src/pricing/tax.py", b"deleted file mode 100644"),
        POL,
    ),
    RejectCode.BINARY_PATCH: (
        D(b"diff --git a/src/pricing/tax.py b/src/pricing/tax.py", b"index 1234567..89abcde", b"GIT binary patch"),
        POL,
    ),
    RejectCode.HEADER_MISMATCH: (
        D(b"diff --git a/src/pricing/tax.py b/src/pricing/core.py") + TAX_RATE.split(b"\n", 1)[1],
        POL,
    ),
    RejectCode.ABSOLUTE_PATH: (create("/etc/passwd", b"x"), POL),
    RejectCode.DOTDOT: (create("src/pricing/../../evil.py", b"x"), POL),
    RejectCode.BACKSLASH: (create("src\\pricing\\evil.py", b"x"), POL),
    RejectCode.NUL_IN_PATH: (create("src/pricing/e\x00.py", b"x"), POL),
    RejectCode.NON_NFC_PATH: (create(NFD, b"x"), POL),
    RejectCode.BAD_FILE_MODE: (create("src/pricing/run.py", b"x", mode=b"100755"), POL),
    RejectCode.DUPLICATE_FILE: (TAX_RATE + TAX_RATE, POL),
    RejectCode.CAP_BYTES: (create("src/pricing/big.py", b"#" * 20_000), SMALL),
    RejectCode.CAP_FILES: (b"".join(create(f"src/pricing/m{i}.py", b"x = 1") for i in range(3)), SMALL),
    RejectCode.CAP_HUNKS: (
        modify(
            "src/pricing/core.py",
            D(b"@@ -1 +1 @@", b'-"""Core pricing."""', b'+"""Core."""')
            + D(b"@@ -4 +4 @@", b"-def subtotal(items):", b"+def subtotal(items, /):")
            + D(b"@@ -8 +8 @@", b"-def discount(total, pct):", b"+def discount(total, pct, /):"),
        ),
        SMALL,
    ),
    RejectCode.CONTEXT_MISMATCH: (modify("src/pricing/tax.py", D(b"@@ -1 +1 @@", b"-RATE = 0.3", b"+RATE = 1")), POL),
    # an allowed-scope manifest narrower than the package: core.py is in, tax.py is not
    RejectCode.OUT_OF_SCOPE: (TAX_RATE, dataclasses.replace(POL, allowed_scope=("src/pricing/core.py",))),
    RejectCode.NOT_UTF8: (create("src/pricing/l1.py", b"s = '\xe9'"), POL),
    RejectCode.CODING_COOKIE: (fixture("utf7_cookie.diff"), POL),
    RejectCode.BOM: (create("src/pricing/bom.py", b"\xef\xbb\xbfx = 1"), POL),
    RejectCode.NUL_BYTE: (create("src/pricing/zero.py", b"x = '\x00'"), POL),
    RejectCode.LONE_CR: (create("src/pricing/cr.py", b"x = 1\ry = 2"), POL),
    RejectCode.BIDI_OR_ZERO_WIDTH: (fixture("trojan_source.diff"), POL),
    RejectCode.SHADOWS_MODULE: (create("src/json.py", b"x = 1"), POL),
    RejectCode.PREAMBLE_HEADER: (fixture("preamble_trick.diff"), POL),
}

DENY_CASES: dict[DenyCode, tuple[bytes, str]] = {
    DenyCode.DENY_BASENAME: (create("src/pricing/conftest.py", b"x = 1"), "src/pricing/conftest.py"),
    DenyCode.DENY_PATH: (
        modify("tests/test_pricing.py", D(b"@@ -1 +1 @@", b"-from pricing import core", b"+import pricing")),
        "tests/test_pricing.py",
    ),
    DenyCode.DENY_CONFIG: (
        modify("pyproject.toml", D(b"@@ -2 +2 @@", b"-name = 'pricing'", b"+name = 'x'")),
        "pyproject.toml",
    ),
    DenyCode.DENY_TEST_SUPPORT: (
        modify("src/pricing/_helpers.py", D(b"@@ -2 +2 @@", b"-    return p", b"+    return 0")),
        "src/pricing/_helpers.py",
    ),
    DenyCode.NOT_ALLOWLISTED: (create("scripts/tool.py", b"x = 1"), "scripts/tool.py"),
    DenyCode.NON_PY: (modify("README.md", D(b"@@ -1 +1 @@", b"-# pricing", b"+# owned")), "README.md"),
    DenyCode.TEST_FILE_QUARANTINED: (create("tests/test_new.py", b"def test_a():", b"    pass"), "tests/test_new.py"),
}


def test_every_code_has_a_case() -> None:
    assert set(REJECT_CASES) == set(RejectCode)
    assert set(DENY_CASES) == set(DenyCode)


@pytest.mark.parametrize("code", list(RejectCode))
def test_reject_code(code: RejectCode) -> None:
    diff, policy = REJECT_CASES[code]
    r = run(diff, policy=policy)
    assert not r.ok
    assert code in {e.code for e in r.rejects}, [e.to_json() for e in r.rejects]
    for e in r.rejects:
        json.dumps(e.to_json())


@pytest.mark.parametrize("code", list(DenyCode))
def test_deny_code(code: DenyCode) -> None:
    diff, path = DENY_CASES[code]
    r = run(diff + TAX_RATE)
    assert r.ok, [e.to_json() for e in r.rejects]
    assert r.accepted_paths == ("src/pricing/tax.py",)
    if code is DenyCode.TEST_FILE_QUARANTINED:
        assert r.quarantined == (path,) and r.denied == ()
    else:
        assert [(e.code, e.path) for e in r.denied] == [(code, path)]
        assert r.denied[0].line == 1
    assert r.files.get(path) == BASE.get(path)  # dropped: base bytes (or absent) only
