"""X1 parser/applier: strict git-diff grammar, exact application, every structural RejectCode."""

from __future__ import annotations

import difflib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from kernel.assemble import AssemblyResult, Policy, RejectCode, assemble, parse_diff
from kernel.assemble.diffparse import apply_patch, split_lines, validate_path

POL = Policy(package_dirs=("src/pkg",))
MOD = b"".join(b"%c\n" % c for c in b"abcdefghij")  # a..j, one per line
BASE: dict[str, bytes] = {"src/pkg/__init__.py": b"", "src/pkg/mod.py": MOD}


def D(*lines: bytes) -> bytes:
    return b"".join(line + b"\n" for line in lines)


def H(path: str = "src/pkg/mod.py", new: bool = False) -> bytes:
    p = path.encode()
    head = [b"diff --git a/" + p + b" b/" + p]
    if new:
        head += [b"new file mode 100644", b"index 0000000..1234567", b"--- /dev/null"]
    else:
        head += [b"index 1234567..89abcde 100644", b"--- a/" + p]
    head.append(b"+++ b/" + p)
    return D(*head)


def _lines(data: bytes) -> list[bytes]:
    return [x for x in re.split(rb"(?<=\n)", data) if x]


def make_section(path: str, old: bytes | None, new: bytes, n: int = 3) -> bytes:
    """A git-style section built from difflib output, with '\\ No newline' markers added."""
    a = _lines(old) if old is not None else []
    body = list(difflib.diff_bytes(difflib.unified_diff, a, _lines(new), b"x", b"y", n=n))[2:]
    out = []
    for line in body:
        out.append(line)
        if not line.endswith(b"\n"):
            out.append(b"\n\\ No newline at end of file\n")
    return H(path, new=old is None) + b"".join(out)


def rejects_with(diff: bytes, code: RejectCode, base: dict[str, bytes] | None = None) -> AssemblyResult:
    base = BASE if base is None else base
    r = assemble(base, diff, POL)
    assert not r.ok
    assert code in {e.code for e in r.rejects}, [e.to_json() for e in r.rejects]
    assert dict(r.files) == base and r.accepted_paths == ()
    return r


def ok(diff: bytes, base: dict[str, bytes] | None = None) -> AssemblyResult:
    r = assemble(BASE if base is None else base, diff, POL)
    assert r.ok, [e.to_json() for e in r.rejects]
    return r


# --- clean application -------------------------------------------------------------------------------
def test_single_hunk_replace() -> None:
    diff = H() + D(b"@@ -2,3 +2,3 @@", b" b", b"-c", b"+C", b" d")
    r = ok(diff)
    assert r.files["src/pkg/mod.py"] == MOD.replace(b"c\n", b"C\n")
    assert r.accepted_paths == ("src/pkg/mod.py",)


def test_multi_hunk_and_zero_context() -> None:
    diff = H() + D(b"@@ -1,0 +2 @@", b"+a2", b"@@ -5 +5,0 @@", b"-e", b"@@ -10 +10 @@", b"-j", b"+J")
    r = ok(diff)
    assert r.files["src/pkg/mod.py"] == b"a\na2\nb\nc\nd\nf\ng\nh\ni\nJ\n"


def test_insert_at_beginning_and_end() -> None:
    diff = H() + D(b"@@ -0,0 +1 @@", b"+top", b"@@ -10,0 +12 @@", b"+bottom")
    assert ok(diff).files["src/pkg/mod.py"] == b"top\n" + MOD + b"bottom\n"


def test_new_file() -> None:
    diff = H("src/pkg/new.py", new=True) + D(b"@@ -0,0 +1,2 @@", b"+x = 1", b"+y = 2")
    assert ok(diff).files["src/pkg/new.py"] == b"x = 1\ny = 2\n"


def test_new_empty_file_without_hunks() -> None:
    diff = D(b"diff --git a/src/pkg/e.py b/src/pkg/e.py", b"new file mode 100644", b"index 0000000..e69de29")
    r = ok(diff)
    assert r.files["src/pkg/e.py"] == b""


def test_section_heading_after_hunk_header_is_ignored() -> None:
    diff = H() + D(b"@@ -1 +1 @@ def foo():", b"-a", b"+A")
    assert ok(diff).files["src/pkg/mod.py"].startswith(b"A\nb\n")


def test_no_newline_removed_at_eof() -> None:
    base = {"src/pkg/m.py": b"x\ny"}
    diff = H("src/pkg/m.py") + D(b"@@ -1,2 +1,2 @@", b" x", b"-y", b"\\ No newline at end of file", b"+y")
    assert ok(diff, base).files["src/pkg/m.py"] == b"x\ny\n"


def test_no_newline_added_at_eof() -> None:
    base = {"src/pkg/m.py": b"x\ny\n"}
    diff = H("src/pkg/m.py") + D(b"@@ -2 +2 @@", b"-y", b"+z", b"\\ No newline at end of file")
    assert ok(diff, base).files["src/pkg/m.py"] == b"x\nz"


def test_no_newline_on_context_line_both_sides() -> None:
    base = {"src/pkg/m.py": b"x\ny"}
    diff = H("src/pkg/m.py") + D(b"@@ -1,2 +1,2 @@", b"-x", b"+X", b" y", b"\\ No newline at end of file")
    assert ok(diff, base).files["src/pkg/m.py"] == b"X\ny"


def test_crlf_lines_are_content_and_preserved() -> None:
    base = {"src/pkg/m.py": b"a\r\nb\r\n"}
    diff = H("src/pkg/m.py") + D(b"@@ -1,2 +1,2 @@", b" a\r", b"-b\r", b"+B\r")
    assert ok(diff, base).files["src/pkg/m.py"] == b"a\r\nB\r\n"


def test_trailing_blank_lines_between_sections_are_harmless() -> None:
    diff = H() + D(b"@@ -1 +1 @@", b"-a", b"+A", b"")
    ok(diff)


def test_patch_digest_is_sha256_of_raw_bytes() -> None:
    import hashlib

    diff = H() + D(b"@@ -1 +1 @@", b"-a", b"+A")
    assert ok(diff).patch_digest == hashlib.sha256(diff).digest()


def test_split_lines_only_on_lf() -> None:
    assert split_lines(b"a\rb\x0cc\nd") == [b"a\rb\x0cc\n", b"d"]
    assert split_lines(b"") == []


# --- MALFORMED ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "body",
    [
        D(b"@@ -2,3 +2,3 @@", b" b", b"-c", b"+C"),  # body shorter than counts (EOF)
        D(b"@@ -2,2 +2,2 @@", b" b", b"-c", b"+C", b" d"),  # body longer than counts
        D(b"@@ -2,3 +2,4 @@", b" b", b"-c", b"+C", b" d", b"diff --git a/x b/x"),
        D(b"@@ -2,3 +2,3 @@", b" b", b"-c", b"-d", b"+C"),  # too many removed lines
    ],
)
def test_hunk_count_mismatch_is_malformed(body: bytes) -> None:
    rejects_with(H() + body, RejectCode.MALFORMED)


@pytest.mark.parametrize(
    "diff",
    [
        b"",
        b"just some prose\n",
        H() + D(b"@@ -1 +1 @@", b"-a", b"+A")[:-1],  # no final newline
        H() + D(b"@@ -1,2 +1,2 @@", b"-a", b"+A", b""),  # empty line inside a hunk body
        H() + D(b"@@ -1 +1 @@", b"-a", b"+A", b"garbage after hunk"),
        H() + D(b"@@ -1 +1 @@", b"-a", b"+A", b"", b"@@ -3 +3 @@", b"-c", b"+C"),  # blank splits hunks
        H() + D(b"@@ -1 +1 @@x", b"-a", b"+A"),  # junk right after @@
        H() + D(b"@@ -01 +1 @@", b"-a", b"+A"),  # leading zero
        H() + D(b"@@ -1, +1 @@", b"-a", b"+A"),
        H() + D(b"@@ -0,1 +0,1 @@", b"-a", b"+A"),  # impossible range
        H() + D(b"@@ -1,0 +1,0 @@"),  # empty hunk
        H() + D(b"@@ -3 +3 @@", b"-c", b"+C", b"@@ -1 +1 @@", b"-a", b"+A"),  # out of order
        H() + D(b"@@ -1,2 +1,2 @@", b"-a", b"-b", b"+A", b"+B", b"@@ -2 +2 @@", b"-b", b"+B"),  # overlap
        H() + D(b"@@ -1 +1 @@", b"-a", b"+A", b"@@ -3 +9 @@", b"-c", b"+C"),  # new side inconsistent
        H() + D(b"@@ -1 +1 @@", b"\\ No newline at end of file", b"-a", b"+A"),  # marker first
        H() + D(b"@@ -1 +1 @@", b"-a", b"\\ No newline at end of file", b"\\ No newline at end of file", b"+A"),
        H() + D(b"@@ -1 +1 @@", b"-a", b"\\x", b"+A"),  # malformed marker
        H() + D(b"@@ -1,2 +1,2 @@", b"-a", b"\\ No newline at end of file", b"-b", b"+A", b"+B"),  # mid-hunk
        H(),  # ---/+++ but no hunks
        D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"index 1234567..89abcde"),  # no ---/+++
        D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"--- a/src/pkg/mod.py", b"@@ -1 +1 @@"),
        D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"+++ b/src/pkg/mod.py", b"@@ -1 +1 @@"),
        D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"index zz..yy")
        + D(b"--- a/src/pkg/mod.py", b"+++ b/src/pkg/mod.py", b"@@ -1 +1 @@", b"-a", b"+A"),
        D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"weird header: 1")
        + D(b"--- a/src/pkg/mod.py", b"+++ b/src/pkg/mod.py", b"@@ -1 +1 @@", b"-a", b"+A"),
        D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"index 1234567..89abcde", b"index 1234567..89abcde")
        + D(b"--- a/src/pkg/mod.py", b"+++ b/src/pkg/mod.py", b"@@ -1 +1 @@", b"-a", b"+A"),
        D(b"some text", b"diff -u a b") + H() + D(b"@@ -1 +1 @@", b"-a", b"+A") + D(b"trailing junk"),
    ],
)
def test_malformed(diff: bytes) -> None:
    r = assemble(BASE, diff, POL)
    assert not r.ok
    assert RejectCode.MALFORMED in {e.code for e in r.rejects}, [e.to_json() for e in r.rejects]
    assert dict(r.files) == BASE and r.accepted_paths == ()


def test_new_file_that_exists_in_base_is_malformed() -> None:
    diff = H("src/pkg/mod.py", new=True) + D(b"@@ -0,0 +1 @@", b"+x")
    rejects_with(diff, RejectCode.MALFORMED)


def test_new_file_case_colliding_with_base_is_malformed() -> None:
    diff = H("src/pkg/MOD.py", new=True) + D(b"@@ -0,0 +1 @@", b"+x")
    rejects_with(diff, RejectCode.MALFORMED)


def test_new_file_under_existing_file_is_malformed() -> None:
    diff = H("src/pkg/mod.py/x.py", new=True) + D(b"@@ -0,0 +1 @@", b"+x")
    rejects_with(diff, RejectCode.MALFORMED)


def test_modified_file_absent_from_base_is_malformed() -> None:
    diff = H("src/pkg/ghost.py") + D(b"@@ -1 +1 @@", b"-a", b"+A")
    rejects_with(diff, RejectCode.MALFORMED)


def test_new_file_hunk_must_start_at_zero() -> None:
    diff = H("src/pkg/new.py", new=True) + D(b"@@ -1 +1 @@", b"-a", b"+A")
    rejects_with(diff, RejectCode.CONTEXT_MISMATCH)


def test_marker_on_non_last_old_line_cannot_match() -> None:
    diff = H() + D(b"@@ -1 +1 @@", b"-a", b"\\ No newline at end of file", b"+A")
    rejects_with(diff, RejectCode.CONTEXT_MISMATCH)


def test_new_side_marker_not_at_eof_is_malformed() -> None:
    diff = H() + D(b"@@ -1 +1 @@", b"-a", b"+A", b"\\ No newline at end of file")
    rejects_with(diff, RejectCode.MALFORMED)


# --- headers -----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "first",
    [
        b'diff --git "a/src/pkg/mod.py" "b/src/pkg/mod.py"',
        b'diff --git a/src/pkg/mod.py "b/src/pkg/mod.py"',
        b'diff --git "a/src/pkg/m\\303\\266d.py" "b/src/pkg/m\\303\\266d.py"',
    ],
)
def test_quoted_path_in_diff_git(first: bytes) -> None:
    diff = D(first) + H()[H().index(b"\n") + 1 :] + D(b"@@ -1 +1 @@", b"-a", b"+A")
    rejects_with(diff, RejectCode.QUOTED_PATH)


def test_quoted_path_in_minus_plus_lines() -> None:
    diff = D(
        b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py",
        b'--- "a/src/pkg/mod.py"',
        b'+++ "b/src/pkg/mod.py"',
        b"@@ -1 +1 @@",
        b"-a",
        b"+A",
    )
    rejects_with(diff, RejectCode.QUOTED_PATH)


@pytest.mark.parametrize(
    "extra",
    [
        [b"similarity index 100%", b"rename from src/pkg/mod.py", b"rename to src/pkg/mod2.py"],
        [b"similarity index 90%", b"copy from src/pkg/mod.py", b"copy to src/pkg/mod2.py"],
        [b"dissimilarity index 80%"],
    ],
)
def test_rename_or_copy(extra: list[bytes]) -> None:
    diff = D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", *extra)
    rejects_with(diff, RejectCode.RENAME_OR_COPY)


def test_mode_change() -> None:
    diff = D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"old mode 100644", b"new mode 100755")
    rejects_with(diff, RejectCode.MODE_CHANGE)


def test_deleted_file_mode() -> None:
    diff = D(
        b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py",
        b"deleted file mode 100644",
        b"index 1234567..0000000",
        b"--- a/src/pkg/mod.py",
        b"+++ /dev/null",
        b"@@ -1,10 +0,0 @@",
        *[b"-" + c for c in MOD.split(b"\n")[:-1]],
    )
    rejects_with(diff, RejectCode.DELETED_FILE)


def test_plus_dev_null_without_header_is_deletion() -> None:
    diff = D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"--- a/src/pkg/mod.py", b"+++ /dev/null")
    diff += D(b"@@ -1,10 +0,0 @@", *[b"-" + c for c in MOD.split(b"\n")[:-1]])
    rejects_with(diff, RejectCode.DELETED_FILE)


@pytest.mark.parametrize(
    "extra",
    [
        [b"index 1234567..89abcde", b"GIT binary patch", b"literal 5", b"HcmV?d00001", b"", b"literal 0"],
        [b"index 1234567..89abcde", b"Binary files a/src/pkg/mod.py and b/src/pkg/mod.py differ"],
    ],
)
def test_binary_patch(extra: list[bytes]) -> None:
    rejects_with(D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", *extra), RejectCode.BINARY_PATCH)


@pytest.mark.parametrize(
    "head",
    [
        # diff --git disagrees with +++ (the classic header differential)
        [b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"--- a/src/pkg/mod.py", b"+++ b/conftest.py"],
        [b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"--- a/conftest.py", b"+++ b/src/pkg/mod.py"],
        # a/ and b/ disagree inside diff --git
        [b"diff --git a/src/pkg/mod.py b/src/pkg/other.py", b"--- a/src/pkg/mod.py", b"+++ b/src/pkg/mod.py"],
        # missing prefixes
        [b"diff --git src/pkg/mod.py src/pkg/mod.py", b"--- src/pkg/mod.py", b"+++ src/pkg/mod.py"],
        [b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"--- src/pkg/mod.py", b"+++ src/pkg/mod.py"],
        # timestamps (GNU diff style) are not git format
        [b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"--- a/src/pkg/mod.py\t2024-01-01", b"+++ b/src/pkg/mod.py"],
        # /dev/null without new file mode
        [b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"--- /dev/null", b"+++ b/src/pkg/mod.py"],
        # CRLF diff header
        [b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py\r", b"--- a/src/pkg/mod.py", b"+++ b/src/pkg/mod.py"],
    ],
)
def test_header_mismatch(head: list[bytes]) -> None:
    rejects_with(D(*head, b"@@ -1 +1 @@", b"-a", b"+A"), RejectCode.HEADER_MISMATCH)


def test_new_file_mode_with_minus_a_path_is_mismatch() -> None:
    diff = D(
        b"diff --git a/src/pkg/n.py b/src/pkg/n.py",
        b"new file mode 100644",
        b"--- a/src/pkg/n.py",
        b"+++ b/src/pkg/n.py",
        b"@@ -0,0 +1 @@",
        b"+x",
    )
    rejects_with(diff, RejectCode.HEADER_MISMATCH)


def test_path_with_space_and_git_tab_suffix_is_accepted() -> None:
    base = {"src/pkg/a b.py": b"a\n"}
    diff = D(
        b"diff --git a/src/pkg/a b.py b/src/pkg/a b.py",
        b"--- a/src/pkg/a b.py\t",
        b"+++ b/src/pkg/a b.py\t",
        b"@@ -1 +1 @@",
        b"-a",
        b"+A",
    )
    assert ok(diff, base).files["src/pkg/a b.py"] == b"A\n"


@pytest.mark.parametrize(
    ("mode_lines", "code"),
    [
        ([b"new file mode 100755"], RejectCode.BAD_FILE_MODE),
        ([b"new file mode 120000"], RejectCode.BAD_FILE_MODE),
        ([b"new file mode 160000"], RejectCode.BAD_FILE_MODE),
    ],
)
def test_bad_new_file_mode(mode_lines: list[bytes], code: RejectCode) -> None:
    diff = D(b"diff --git a/src/pkg/n.py b/src/pkg/n.py", *mode_lines, b"--- /dev/null", b"+++ b/src/pkg/n.py")
    rejects_with(diff + D(b"@@ -0,0 +1 @@", b"+x"), code)


def test_symlink_new_file_is_bad_mode() -> None:
    diff = D(
        b"diff --git a/src/pkg/link.py b/src/pkg/link.py",
        b"new file mode 120000",
        b"index 0000000..1234567",
        b"--- /dev/null",
        b"+++ b/src/pkg/link.py",
        b"@@ -0,0 +1 @@",
        b"+../../conftest.py",
        b"\\ No newline at end of file",
    )
    rejects_with(diff, RejectCode.BAD_FILE_MODE)


def test_executable_mode_on_index_line_is_bad_mode() -> None:
    diff = D(b"diff --git a/src/pkg/mod.py b/src/pkg/mod.py", b"index 1234567..89abcde 100755")
    diff += D(b"--- a/src/pkg/mod.py", b"+++ b/src/pkg/mod.py", b"@@ -1 +1 @@", b"-a", b"+A")
    rejects_with(diff, RejectCode.BAD_FILE_MODE)


# --- paths -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"/etc/passwd", RejectCode.ABSOLUTE_PATH),
        (b"/src/pkg/x.py", RejectCode.ABSOLUTE_PATH),
        (b"C:/src/pkg/x.py", RejectCode.ABSOLUTE_PATH),
        (b"src/pkg/../../conftest.py", RejectCode.DOTDOT),
        (b"../outside.py", RejectCode.DOTDOT),
        (b"src\\pkg\\x.py", RejectCode.BACKSLASH),
        (b"src/pkg/x\x00.py", RejectCode.NUL_IN_PATH),
        (b"src/pkg/caf" + "e\u0301".encode() + b".py", RejectCode.NON_NFC_PATH),
        (b"src/pkg/\xff.py", RejectCode.NOT_UTF8),
        (b"src//pkg/x.py", RejectCode.MALFORMED),
        (b"src/./pkg/x.py", RejectCode.MALFORMED),
        (b"src/pkg/x.py.", RejectCode.MALFORMED),
        (b"src/pkg/aux.py", RejectCode.MALFORMED),
        (b"src/pkg/x.py:stream", RejectCode.MALFORMED),
        (b"src/pkg/x\x1b.py", RejectCode.MALFORMED),
        (b"src/pkg/x" + "\u202e".encode() + b"yp.py", RejectCode.BIDI_OR_ZERO_WIDTH),
    ],
)
def test_bad_paths(raw: bytes, code: RejectCode) -> None:
    _, ev = validate_path(raw)
    assert code in {e.code for e in ev}
    diff = b"diff --git a/" + raw + b" b/" + raw + b"\nnew file mode 100644\n--- /dev/null\n+++ b/" + raw + b"\n"
    rejects_with(diff + D(b"@@ -0,0 +1 @@", b"+x"), code)


def test_nfc_path_is_fine() -> None:
    path, ev = validate_path("src/pkg/caf\u00e9.py".encode())
    assert path == "src/pkg/caf\u00e9.py" and ev == []


def test_duplicate_file_sections() -> None:
    sec = H() + D(b"@@ -1 +1 @@", b"-a", b"+A")
    rejects_with(sec + sec, RejectCode.DUPLICATE_FILE)


def test_duplicate_file_sections_disjoint_hunks() -> None:
    a = H() + D(b"@@ -1 +1 @@", b"-a", b"+A")
    b = H() + D(b"@@ -9 +9 @@", b"-i", b"+I")
    rejects_with(a + b, RejectCode.DUPLICATE_FILE)


def test_duplicate_new_files_differing_only_in_case() -> None:
    a = H("src/pkg/n.py", new=True) + D(b"@@ -0,0 +1 @@", b"+x")
    b = H("src/pkg/N.py", new=True) + D(b"@@ -0,0 +1 @@", b"+y")
    rejects_with(a + b, RejectCode.DUPLICATE_FILE)


# --- preamble ----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "line",
    [b"--- a/conftest.py", b"+++ b/conftest.py", b"@@ -1 +1 @@", b"Index: conftest.py", b"*** a/x", b"  --- a/x"],
)
def test_preamble_header(line: bytes) -> None:
    diff = D(b"Commit message", line) + H() + D(b"@@ -1 +1 @@", b"-a", b"+A")
    rejects_with(diff, RejectCode.PREAMBLE_HEADER)


def test_benign_preamble_is_ignored() -> None:
    diff = D(b"From: someone", b"Subject: fix", b"", b"---", b" src/pkg/mod.py | 2 +-", b"")
    diff += H() + D(b"@@ -1 +1 @@", b"-a", b"+A")
    assert ok(diff).files["src/pkg/mod.py"].startswith(b"A\n")


# --- caps ----------------------------------------------------------------------------------------------
def test_cap_bytes() -> None:
    diff = H() + D(b"@@ -1 +1 @@", b"-a", b"+" + b"A" * 300)
    r = assemble(BASE, diff, Policy(package_dirs=("src/pkg",), max_bytes=200))
    assert not r.ok and [e.code for e in r.rejects] == [RejectCode.CAP_BYTES]


def test_cap_bytes_default_200kb() -> None:
    diff = H("src/pkg/big.py", new=True) + D(b"@@ -0,0 +1 @@", b"+x = '" + b"A" * 200_001 + b"'")
    rejects_with(diff, RejectCode.CAP_BYTES)


def test_cap_files() -> None:
    diff = b"".join(H(f"src/pkg/n{i}.py", new=True) + D(b"@@ -0,0 +1 @@", b"+x") for i in range(3))
    r = assemble(BASE, diff, Policy(package_dirs=("src/pkg",), max_files=2))
    assert not r.ok and RejectCode.CAP_FILES in {e.code for e in r.rejects}
    assert assemble(BASE, diff, Policy(package_dirs=("src/pkg",), max_files=3)).ok


def test_cap_hunks() -> None:
    diff = H() + D(b"@@ -1 +1 @@", b"-a", b"+A", b"@@ -3 +3 @@", b"-c", b"+C", b"@@ -5 +5 @@", b"-e", b"+E")
    r = assemble(BASE, diff, Policy(package_dirs=("src/pkg",), max_hunks=2))
    assert not r.ok and RejectCode.CAP_HUNKS in {e.code for e in r.rejects}
    assert assemble(BASE, diff, Policy(package_dirs=("src/pkg",), max_hunks=3)).ok


# --- exact context, no fuzz, no offset ---------------------------------------------------------------
def test_context_differs_by_one_byte() -> None:
    diff = H() + D(b"@@ -2,3 +2,3 @@", b" b", b"-c", b"+C", b" e")  # base line 4 is "d"
    r = rejects_with(diff, RejectCode.CONTEXT_MISMATCH)
    ev = next(e for e in r.rejects if e.code == RejectCode.CONTEXT_MISMATCH)
    assert ev.line == 4 and ev.hunk == 1 and ev.path == "src/pkg/mod.py"


def test_context_trailing_whitespace_is_not_fuzzed() -> None:
    rejects_with(H() + D(b"@@ -2,3 +2,3 @@", b" b ", b"-c", b"+C", b" d"), RejectCode.CONTEXT_MISMATCH)


def test_wrong_line_number_no_offset_search() -> None:
    base = {"src/pkg/m.py": b"x\ny\nz\nfiller\nx\ny\nz\n"}
    # The context x/y/z exists at line 1 *and* line 5; the hunk claims line 2, where it does not match.
    diff = H("src/pkg/m.py") + D(b"@@ -2,3 +2,3 @@", b" x", b"-y", b"+Y", b" z")
    rejects_with(diff, RejectCode.CONTEXT_MISMATCH, base)
    # Sanity: the same hunk at its true positions applies -- only the stated position is tried.
    for start in (b"1", b"5"):
        good = H("src/pkg/m.py") + D(b"@@ -" + start + b",3 +" + start + b",3 @@", b" x", b"-y", b"+Y", b" z")
        out = ok(good, base).files["src/pkg/m.py"]
        assert out.count(b"Y\n") == 1


def test_hunk_past_end_of_file() -> None:
    rejects_with(H() + D(b"@@ -11 +11 @@", b"-k", b"+K"), RejectCode.CONTEXT_MISMATCH)
    rejects_with(H() + D(b"@@ -12,0 +13 @@", b"+K"), RejectCode.CONTEXT_MISMATCH)


def test_missing_newline_in_base_must_be_declared() -> None:
    base = {"src/pkg/m.py": b"x\ny"}
    rejects_with(H("src/pkg/m.py") + D(b"@@ -2 +2 @@", b"-y", b"+z"), RejectCode.CONTEXT_MISMATCH, base)


def test_apply_patch_never_mutates_on_failure() -> None:
    parsed = parse_diff(H() + D(b"@@ -2 +2 @@", b"-X", b"+Y"))
    assert parsed.rejects == ()
    data, ev = apply_patch(MOD, parsed.files[0])
    assert data is None and ev[0].code == RejectCode.CONTEXT_MISMATCH


def test_parse_collects_multiple_rejects() -> None:
    diff = D(b"--- a/x", b"+++ b/x") + D(b'diff --git "a/q" "b/q"', b"rename from q", b"rename to r")
    codes = {e.code for e in parse_diff(diff).rejects}
    assert {RejectCode.PREAMBLE_HEADER, RejectCode.QUOTED_PATH, RejectCode.RENAME_OR_COPY} <= codes


# --- property: difflib round trip; git apply agrees on everything we accept ---------------------------
POOL = [b"x = 1\n", b"y = 2\n", b"\n", b"def f():\n", b"    return x\n", b"# c\n", b"pass\n"]
lines_st = st.lists(st.sampled_from(POOL), max_size=14)


def _join(lines: list[bytes], strip_eol: bool) -> bytes:
    data = b"".join(lines)
    return data[:-1] if strip_eol and data.endswith(b"\n") else data


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(lines_st, lines_st, st.booleans(), st.booleans(), st.integers(0, 3), st.booleans())
def test_property_difflib_roundtrip(
    a: list[bytes], b: list[bytes], strip_a: bool, strip_b: bool, n: int, new: bool
) -> None:
    old = None if new else _join(a, strip_a)
    after = _join(b, strip_b)
    assume(after != (old or b"") and (old is not None or after))
    base = {} if old is None else {"src/pkg/m.py": old}
    diff = make_section("src/pkg/m.py", old, after, n=n)
    r = assemble(base, diff, POL)
    assert r.ok, [e.to_json() for e in r.rejects]
    assert r.files["src/pkg/m.py"] == after
    assert r.accepted_paths == ("src/pkg/m.py",)


@settings(max_examples=300, deadline=None)
@given(lines_st, lines_st, st.integers(0, 3), st.data())
def test_property_any_old_side_byte_change_is_context_mismatch(
    a: list[bytes], b: list[bytes], n: int, data: st.DataObject
) -> None:
    old, after = b"".join(a), b"".join(b)
    assume(old != after)
    lines = make_section("src/pkg/m.py", old, after, n=n).split(b"\n")
    body_start = next(i for i, x in enumerate(lines) if x.startswith(b"@@"))
    old_side = [i for i in range(body_start, len(lines)) if lines[i][:1] in (b" ", b"-")]
    assume(old_side)
    k = data.draw(st.sampled_from(old_side))
    lines[k] += b"#"  # one extra byte on one context/removed line, position unchanged
    r = assemble({"src/pkg/m.py": old}, b"\n".join(lines), POL)
    assert not r.ok
    assert {e.code for e in r.rejects} == {RejectCode.CONTEXT_MISMATCH}
    assert dict(r.files) == {"src/pkg/m.py": old}


GIT = shutil.which("git")


def _git_apply(base: dict[str, bytes], diff: bytes) -> dict[str, bytes] | None:
    assert GIT is not None
    with tempfile.TemporaryDirectory() as d:
        for p, data in base.items():
            f = Path(d, p)
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
        Path(d, "patch.diff").write_bytes(diff)
        proc = subprocess.run(
            [GIT, "-c", "core.autocrlf=false", "apply", "--unidiff-zero", "--whitespace=nowarn", "patch.diff"],
            cwd=d,
            capture_output=True,
        )
        if proc.returncode:
            return None
        return {
            f.relative_to(d).as_posix(): f.read_bytes()
            for f in Path(d).rglob("*")
            if f.is_file() and f.name != "patch.diff"
        }


@pytest.mark.skipif(GIT is None, reason="git not installed")
@settings(max_examples=25, deadline=None)
@given(lines_st, lines_st, st.booleans(), st.booleans(), st.integers(0, 3))
def test_property_agrees_with_git_apply(a: list[bytes], b: list[bytes], sa: bool, sb: bool, n: int) -> None:
    old, after = _join(a, sa), _join(b, sb)
    assume(old != after)
    base = {"src/pkg/m.py": old}
    diff = make_section("src/pkg/m.py", old, after, n=n)
    r = assemble(base, diff, POL)
    assert r.ok
    assert _git_apply(base, diff) == dict(r.files)
