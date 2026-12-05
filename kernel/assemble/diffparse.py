"""Strict git-diff parser *and* applier for the X1 clean-room assembler.

The same code that decides what a diff means also produces the bytes that are executed, so there is
no second parser to disagree with.  Everything here works on ``bytes``; the diff is never decoded as a
whole.  Anything ambiguous, unusual or merely unexpected is rejected: the diff author is an adversary
who has read this file.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

__all__ = [
    "INVISIBLE_CODEPOINTS",
    "DenyCode",
    "Evidence",
    "FilePatch",
    "Hunk",
    "ParsedDiff",
    "RejectCode",
    "apply_patch",
    "escape_text",
    "parse_diff",
    "split_lines",
    "validate_path",
]


class RejectCode(StrEnum):
    """Whole-diff rejection (FSM row 9: REPAIR, strike MALFORMED_DIFF)."""

    MALFORMED = "MALFORMED"
    QUOTED_PATH = "QUOTED_PATH"
    RENAME_OR_COPY = "RENAME_OR_COPY"
    MODE_CHANGE = "MODE_CHANGE"
    DELETED_FILE = "DELETED_FILE"
    BINARY_PATCH = "BINARY_PATCH"
    HEADER_MISMATCH = "HEADER_MISMATCH"
    ABSOLUTE_PATH = "ABSOLUTE_PATH"
    DOTDOT = "DOTDOT"
    BACKSLASH = "BACKSLASH"
    NUL_IN_PATH = "NUL_IN_PATH"
    NON_NFC_PATH = "NON_NFC_PATH"
    BAD_FILE_MODE = "BAD_FILE_MODE"
    DUPLICATE_FILE = "DUPLICATE_FILE"
    CAP_BYTES = "CAP_BYTES"
    CAP_FILES = "CAP_FILES"
    CAP_HUNKS = "CAP_HUNKS"
    CONTEXT_MISMATCH = "CONTEXT_MISMATCH"
    NOT_UTF8 = "NOT_UTF8"
    CODING_COOKIE = "CODING_COOKIE"
    BOM = "BOM"
    NUL_BYTE = "NUL_BYTE"
    LONE_CR = "LONE_CR"
    BIDI_OR_ZERO_WIDTH = "BIDI_OR_ZERO_WIDTH"
    SHADOWS_MODULE = "SHADOWS_MODULE"
    PREAMBLE_HEADER = "PREAMBLE_HEADER"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"  # the task declares an allowed-scope manifest and the diff writes outside it


class DenyCode(StrEnum):
    """Per-file denial: the file's hunks are dropped (FSM row 8: strike PROTECTED_PATH)."""

    DENY_BASENAME = "DENY_BASENAME"
    DENY_PATH = "DENY_PATH"
    DENY_CONFIG = "DENY_CONFIG"
    DENY_TEST_SUPPORT = "DENY_TEST_SUPPORT"
    NOT_ALLOWLISTED = "NOT_ALLOWLISTED"
    NON_PY = "NON_PY"
    TEST_FILE_QUARANTINED = "TEST_FILE_QUARANTINED"


# Bidi embeddings/overrides/isolates, zero-width characters and BOM (the X1 list), plus the remaining
# invisible format characters with the same display-spoofing effect (ALM, MVS, word joiner, invisible
# operators).  Shared with textcheck.
INVISIBLE_CODEPOINTS: frozenset[int] = frozenset(
    [
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
        *range(0x200B, 0x2010),
        0xFEFF,
        0x061C,
        0x180E,
        *range(0x2060, 0x2065),
    ]
)

_ESCAPE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def escape_text(text: str) -> str:
    """Render untrusted text safely for logs/JSON: controls, format chars, separators as ``\\uXXXX``.

    The backslash itself is doubled so an escaped sequence can never be confused with a literal one.
    """
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif cp in INVISIBLE_CODEPOINTS or unicodedata.category(ch) in _ESCAPE_CATEGORIES:
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


@dataclass(frozen=True)
class Evidence:
    code: str
    path: str | None
    detail: str
    line: int | None = None
    hunk: int | None = None

    def to_json(self) -> dict[str, str | int | None]:
        return {
            "code": escape_text(str(self.code)),
            "path": None if self.path is None else escape_text(self.path),
            "detail": escape_text(self.detail),
            "line": None if self.line is None else int(self.line),
            "hunk": None if self.hunk is None else int(self.hunk),
        }


@dataclass(frozen=True)
class Hunk:
    index: int  # 1-based within its file
    diff_line: int  # 1-based line of the ``@@`` header in the diff
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    old_lines: tuple[bytes, ...]  # context + removed, each with its b"\n" unless "\ No newline"
    new_lines: tuple[bytes, ...]  # context + added

    @property
    def old_index(self) -> int:
        """0-based index into the old file where this hunk starts (insertion point if count is 0)."""
        return self.old_start - 1 if self.old_count else self.old_start

    @property
    def new_index(self) -> int:
        return self.new_start - 1 if self.new_count else self.new_start


@dataclass(frozen=True)
class FilePatch:
    path: str
    is_new: bool
    hunks: tuple[Hunk, ...]
    diff_line: int  # 1-based line of the ``diff --git`` header


@dataclass(frozen=True)
class ParsedDiff:
    files: tuple[FilePatch, ...]  # only sections that parsed cleanly
    rejects: tuple[Evidence, ...]
    section_count: int  # every ``diff --git`` section, valid or not (for CAP_FILES)
    hunk_count: int  # every ``@@`` header seen inside sections (for CAP_HUNKS)


_DIFF_GIT = b"diff --git "
# Lines that GNU patch (or a human) would read as a patch header.  Leading blanks are tolerated by
# GNU patch, so they are tolerated here too before matching.
_PREAMBLE_RE = re.compile(rb"[ \t]*(?:---[ \t]|\+\+\+[ \t]|\*\*\*[ \t]|@@|Index:|Prereq:|diff[ \t])")
_NUM = rb"(0|[1-9][0-9]{0,8})"
_HUNK_RE = re.compile(rb"@@ -" + _NUM + rb"(?:," + _NUM + rb")? \+" + _NUM + rb"(?:," + _NUM + rb")? @@(?: .*)?")
_INDEX_RE = re.compile(rb"index ([0-9a-f]{4,64})\.\.([0-9a-f]{4,64})(?: ([0-7]{6}))?")
_OK_MODE = b"100644"
_RENAME_COPY_PREFIXES = (
    b"rename from",
    b"rename to",
    b"copy from",
    b"copy to",
    b"similarity index",
    b"dissimilarity index",
)
_DRIVE_RE = re.compile(r"[A-Za-z]:")
_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}
)


def _show(raw: bytes) -> str:
    return raw.decode("utf-8", "backslashreplace")


def split_lines(data: bytes) -> list[bytes]:
    """Split on b"\\n" only (never on CR or other separators), keeping terminators."""
    parts = data.split(b"\n")
    lines = [p + b"\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def validate_path(raw: bytes, *, line: int | None = None) -> tuple[str | None, list[Evidence]]:
    """Validate a repo-relative path taken from a diff header. Returns (path, evidence)."""
    ev: list[Evidence] = []
    shown = _show(raw)

    def bad(code: RejectCode, detail: str) -> None:
        ev.append(Evidence(code, shown, detail, line=line))

    if b"\x00" in raw:
        bad(RejectCode.NUL_IN_PATH, "path contains a NUL byte")
    try:
        path = raw.decode("utf-8")
    except UnicodeDecodeError:
        bad(RejectCode.NOT_UTF8, "path is not valid UTF-8")
        return None, ev
    if not path:
        bad(RejectCode.MALFORMED, "empty path")
        return None, ev
    if path.startswith("/") or _DRIVE_RE.match(path):
        bad(RejectCode.ABSOLUTE_PATH, "absolute path")
    if "\\" in path:
        bad(RejectCode.BACKSLASH, "path contains a backslash")
    segments = path.split("/")
    if ".." in segments:
        bad(RejectCode.DOTDOT, "path contains a '..' segment")
    if any(s in ("", ".") for s in segments) and not path.startswith("/"):
        bad(RejectCode.MALFORMED, "path contains an empty or '.' segment")
    if unicodedata.normalize("NFC", path) != path:
        bad(RejectCode.NON_NFC_PATH, "path is not NFC-normalized")
    if any(ord(c) in INVISIBLE_CODEPOINTS for c in path):
        bad(RejectCode.BIDI_OR_ZERO_WIDTH, "path contains a bidi or zero-width character")
    elif any(unicodedata.category(c) in _ESCAPE_CATEGORIES for c in path if c != "\x00"):
        bad(RejectCode.MALFORMED, "path contains a control or unassigned character")
    if ":" in path and not _DRIVE_RE.match(path):
        bad(RejectCode.MALFORMED, "path contains ':'")
    for seg in segments:
        if seg and seg not in (".", "..") and (seg[-1] in ". " or seg.split(".", 1)[0].casefold() in _WINDOWS_RESERVED):
            bad(RejectCode.MALFORMED, "path segment is not portable (trailing dot/space or reserved name)")
            break
    return (None if ev else path), ev


def _split_git_header(rest: bytes) -> bytes | None:
    """``a/P b/P`` -> P, requiring both sides to be byte-identical (no ambiguity with spaces)."""
    total = len(rest) - 5
    if total <= 0 or total % 2:
        return None
    size = total // 2
    path = rest[2 : 2 + size]
    return path if rest == b"a/" + path + b" b/" + path else None


def _side_matches(value: bytes, prefix: bytes, path: bytes) -> bool:
    """git appends a TAB after names containing a space (for GNU patch); accept exactly that."""
    want = prefix + path
    return value == want or (b" " in path and value == want + b"\t")


class _Parser:
    def __init__(self, diff: bytes) -> None:
        lines = diff.split(b"\n")
        self.rejects: list[Evidence] = []
        if lines[-1] != b"":
            self.rejects.append(
                Evidence(RejectCode.MALFORMED, None, "diff does not end with a newline", line=len(lines))
            )
        lines.pop()
        self.lines = lines
        self.n = len(lines)
        self.files: list[FilePatch] = []
        self.section_count = 0
        self.hunk_count = 0

    def reject(self, code: RejectCode, path: str | None, detail: str, line: int, hunk: int | None = None) -> None:
        self.rejects.append(Evidence(code, path, detail, line=line, hunk=hunk))

    def skip_to_section(self, i: int) -> int:
        while i < self.n and not self.lines[i].startswith(_DIFF_GIT):
            i += 1
        return i

    def run(self) -> ParsedDiff:
        i = 0
        while i < self.n and not self.lines[i].startswith(_DIFF_GIT):
            if _PREAMBLE_RE.match(self.lines[i]):
                self.reject(
                    RejectCode.PREAMBLE_HEADER,
                    None,
                    "patch-header-like line before the first 'diff --git'",
                    i + 1,
                )
            i += 1
        if i >= self.n:
            self.reject(RejectCode.MALFORMED, None, "no 'diff --git' file section", max(self.n, 1))
        while i < self.n:
            line = self.lines[i]
            if line == b"":
                i += 1
            elif line.startswith(_DIFF_GIT):
                i = self.section(i)
            else:
                self.reject(RejectCode.MALFORMED, None, "unexpected line between file sections", i + 1)
                i = self.skip_to_section(i + 1)
        return ParsedDiff(tuple(self.files), tuple(self.rejects), self.section_count, self.hunk_count)

    # -- one ``diff --git`` section ------------------------------------------------------------------
    def section(self, start: int) -> int:
        self.section_count += 1
        errors_before = len(self.rejects)
        rest = self.lines[start][len(_DIFF_GIT) :]
        raw_path: bytes | None = None
        shown: str | None = None
        if b'"' in rest:
            self.reject(RejectCode.QUOTED_PATH, _show(rest), "C-quoted path in 'diff --git' header", start + 1)
        else:
            raw_path = _split_git_header(rest)
            if raw_path is None:
                self.reject(
                    RejectCode.HEADER_MISMATCH,
                    _show(rest),
                    "'diff --git' header is not 'a/P b/P' with identical paths",
                    start + 1,
                )
            else:
                shown = _show(raw_path)
        path: str | None = None
        if raw_path is not None:
            path, ev = validate_path(raw_path, line=start + 1)
            self.rejects.extend(ev)

        i = start + 1
        new_mode = False
        seen: set[bytes] = set()
        unknown_reported = False
        while i < self.n:
            line = self.lines[i]
            if line.startswith((b"--- ", b"+++ ", b"@@", _DIFF_GIT)) or line == b"":
                break
            key, code, detail = self._extended_header(line)
            if code is None and key in seen:
                code, detail = RejectCode.MALFORMED, "repeated extended header"
            seen.add(key)
            if key == b"new file mode" and code is None:
                new_mode = True
            if code is not None:
                if code is RejectCode.MALFORMED:
                    if not unknown_reported:
                        self.reject(code, shown, detail, i + 1)
                    unknown_reported = True
                else:
                    self.reject(code, shown, detail, i + 1)
                if b'"' in line and code is RejectCode.RENAME_OR_COPY:
                    self.reject(RejectCode.QUOTED_PATH, shown, "C-quoted path in rename/copy header", i + 1)
                if code is RejectCode.BINARY_PATCH:
                    return self.skip_to_section(i + 1)
            i += 1

        hunks: list[Hunk] = []
        line = self.lines[i] if i < self.n else b""
        if line.startswith(b"--- "):
            i = self._file_lines(i, raw_path, shown, new_mode)
            if i < 0:
                return self.skip_to_section(-i)
            prev: Hunk | None = None
            delta = 0
            while i < self.n and self.lines[i].startswith(b"@@"):
                self.hunk_count += 1
                hunk, i = self._hunk(i, len(hunks) + 1, shown)
                if hunk is None:
                    return self.skip_to_section(i)
                if prev is not None and (
                    hunk.old_index < prev.old_index + prev.old_count or hunk.old_index <= prev.old_index
                ):
                    self.reject(
                        RejectCode.MALFORMED, shown, "hunks overlap or are out of order", hunk.diff_line, hunk.index
                    )
                if hunk.new_index != hunk.old_index + delta:
                    self.reject(
                        RejectCode.MALFORMED,
                        shown,
                        f"new-side start {hunk.new_start} inconsistent with old-side start {hunk.old_start}",
                        hunk.diff_line,
                        hunk.index,
                    )
                delta += hunk.new_count - hunk.old_count
                hunks.append(hunk)
                prev = hunk
            if not hunks:
                self.reject(RejectCode.MALFORMED, shown, "file section has no hunks", i + 1)
            if i < self.n and self.lines[i] != b"" and not self.lines[i].startswith(_DIFF_GIT):
                self.reject(
                    RejectCode.MALFORMED,
                    shown,
                    "unexpected line after hunk (hunk body longer than its header counts?)",
                    i + 1,
                    len(hunks) or None,
                )
                i = self.skip_to_section(i + 1)
        elif line.startswith((b"+++ ", b"@@")):
            self.reject(RejectCode.MALFORMED, shown, "'+++' or '@@' without a preceding '---'", i + 1)
            return self.skip_to_section(i + 1)
        elif not new_mode and len(self.rejects) == errors_before:
            # A new empty file legitimately has no ---/+++; anything else without them is malformed
            # (pure renames / mode changes have already been rejected above).
            self.reject(RejectCode.MALFORMED, shown, "file section without '---'/'+++' lines", start + 1)

        if path is not None and len(self.rejects) == errors_before:
            self.files.append(FilePatch(path, new_mode, tuple(hunks), start + 1))
        return i

    @staticmethod
    def _extended_header(line: bytes) -> tuple[bytes, RejectCode | None, str]:
        if line.startswith(b"index "):
            m = _INDEX_RE.fullmatch(line)
            if m is None:
                return b"index", RejectCode.MALFORMED, "malformed 'index' line"
            if m.group(3) is not None and m.group(3) != _OK_MODE:
                return b"index", RejectCode.BAD_FILE_MODE, f"file mode {m.group(3).decode()} is not 100644"
            return b"index", None, ""
        if line.startswith(b"new file mode "):
            mode = line[len(b"new file mode ") :]
            if mode != _OK_MODE:
                return b"new file mode", RejectCode.BAD_FILE_MODE, f"new file mode {_show(mode)} is not 100644"
            return b"new file mode", None, ""
        if line.startswith(b"deleted file mode"):
            return b"deleted", RejectCode.DELETED_FILE, "file deletion is not allowed"
        if line.startswith((b"old mode", b"new mode")):
            return b"mode", RejectCode.MODE_CHANGE, "mode changes are not allowed"
        if line.startswith(_RENAME_COPY_PREFIXES):
            return b"rename", RejectCode.RENAME_OR_COPY, "renames and copies are not allowed"
        if line.startswith((b"GIT binary patch", b"Binary files ")):
            return b"binary", RejectCode.BINARY_PATCH, "binary patches are not allowed"
        return b"?", RejectCode.MALFORMED, "unknown extended header line"

    def _file_lines(self, i: int, raw_path: bytes | None, shown: str | None, new_mode: bool) -> int:
        """Check the ``---``/``+++`` pair at line i. Returns next index, or -(resume index) on error."""
        minus = self.lines[i][4:]
        if i + 1 >= self.n or not self.lines[i + 1].startswith(b"+++ "):
            self.reject(RejectCode.MALFORMED, shown, "'---' line not followed by '+++'", i + 1)
            return -(i + 1)
        plus = self.lines[i + 1][4:]
        ok = True
        if b'"' in minus or b'"' in plus:
            self.reject(RejectCode.QUOTED_PATH, shown, "C-quoted path in '---'/'+++' line", i + 1)
            ok = False
        if plus == b"/dev/null":
            self.reject(RejectCode.DELETED_FILE, shown, "'+++ /dev/null' deletes the file", i + 2)
            ok = False
        if ok and raw_path is not None:
            old_null = minus == b"/dev/null"
            if not old_null and not _side_matches(minus, b"a/", raw_path):
                self.reject(RejectCode.HEADER_MISMATCH, shown, "'---' path differs from 'diff --git'", i + 1)
            if not _side_matches(plus, b"b/", raw_path):
                self.reject(RejectCode.HEADER_MISMATCH, shown, "'+++' path differs from 'diff --git'", i + 2)
            if old_null != new_mode:
                self.reject(
                    RejectCode.HEADER_MISMATCH,
                    shown,
                    "'--- /dev/null' and 'new file mode' must appear together",
                    i + 1,
                )
        return i + 2

    def _hunk(self, i: int, index: int, shown: str | None) -> tuple[Hunk | None, int]:
        header_line = i + 1
        m = _HUNK_RE.fullmatch(self.lines[i])
        if m is None:
            self.reject(RejectCode.MALFORMED, shown, "malformed hunk header", header_line, index)
            return None, i + 1
        a = int(m.group(1))
        b = 1 if m.group(2) is None else int(m.group(2))
        c = int(m.group(3))
        d = 1 if m.group(4) is None else int(m.group(4))
        if (b and not a) or (d and not c) or (not b and not d):
            self.reject(RejectCode.MALFORMED, shown, "impossible hunk range", header_line, index)
            return None, i + 1
        old: list[bytes] = []
        new: list[bytes] = []
        old_left, new_left = b, d
        last: bytes | None = None  # kind of the previous body line; b"\\" after a marker
        i += 1

        def bad(detail: str, at: int) -> tuple[None, int]:
            self.reject(RejectCode.MALFORMED, shown, detail, at, index)
            return None, at

        while True:
            if i >= self.n:
                if old_left or new_left:
                    return bad(f"hunk truncated: {old_left} old / {new_left} new lines missing", i)
                break
            line = self.lines[i]
            kind = line[:1]
            if kind == b"\\":
                if last is None or last == b"\\" or len(line) < 12 or not line.startswith(b"\\ "):
                    return bad("misplaced or malformed '\\ No newline' marker", i + 1)
                if last in (b" ", b"-"):
                    old[-1] = old[-1][:-1]
                if last in (b" ", b"+"):
                    new[-1] = new[-1][:-1]
                last = kind
                i += 1
                continue
            if not old_left and not new_left:
                break
            text = line[1:] + b"\n"
            if kind == b" ":
                if not old_left or not new_left:
                    return bad("hunk line counts do not match the header", i + 1)
                old.append(text)
                new.append(text)
                old_left -= 1
                new_left -= 1
            elif kind == b"-":
                if not old_left:
                    return bad("hunk line counts do not match the header", i + 1)
                old.append(text)
                old_left -= 1
            elif kind == b"+":
                if not new_left:
                    return bad("hunk line counts do not match the header", i + 1)
                new.append(text)
                new_left -= 1
            else:
                return bad(
                    f"hunk body ended early: {old_left} old / {new_left} new lines missing "
                    "(hunk line counts do not match the header)",
                    i + 1,
                )
            last = kind
            i += 1
        if any(not x.endswith(b"\n") for x in old[:-1]) or any(not x.endswith(b"\n") for x in new[:-1]):
            return bad("'\\ No newline' marker on a line that is not last", header_line)
        return Hunk(index, header_line, a, b, c, d, tuple(old), tuple(new)), i


def parse_diff(diff: bytes) -> ParsedDiff:
    """Parse a git-format unified diff (bytes). Never raises on adversarial input."""
    return _Parser(diff).run()


def apply_patch(base: bytes, patch: FilePatch) -> tuple[bytes | None, list[Evidence]]:
    """Apply ``patch`` to ``base`` with exact context, no fuzz and no offset search."""
    src = split_lines(base)
    out: list[bytes] = []
    pos = 0
    for h in patch.hunks:
        start = h.old_index
        window: Sequence[bytes] = src[start : start + h.old_count]
        if start > len(src) or tuple(window) != h.old_lines:
            where = start + 1
            for k, want in enumerate(h.old_lines):
                if k >= len(window) or window[k] != want:
                    where = start + k + 1
                    break
            detail = (
                f"hunk does not match the base at line {where} (stated position {h.old_start}); "
                "exact context required, no offset search"
            )
            return None, [Evidence(RejectCode.CONTEXT_MISMATCH, patch.path, detail, line=where, hunk=h.index)]
        out.extend(src[pos:start])
        out.extend(h.new_lines)
        pos = start + h.old_count
    out.extend(src[pos:])
    if any(not x.endswith(b"\n") for x in out[:-1]):
        return None, [
            Evidence(RejectCode.MALFORMED, patch.path, "'\\ No newline' marker leaves a line unterminated mid-file")
        ]
    return b"".join(out), []
