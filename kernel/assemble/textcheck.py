"""Raw-bytes text check for every accepted post-image (X1).

Operates on the exact bytes that will be written, never on a decoded/normalized view: Trojan Source,
PEP 263 coding cookies (UTF-7 et al.), NUL, lone CR and invisible format characters are all rejected.
Every evidence item carries the 1-based line number (lines counted by b"\\n").
"""

from __future__ import annotations

import re

from kernel.assemble.diffparse import INVISIBLE_CODEPOINTS, Evidence, RejectCode

__all__ = ["MAX_EVIDENCE_PER_CODE", "check_text"]

# Bound the evidence an adversarial file can generate; one item already rejects the diff.
MAX_EVIDENCE_PER_CODE = 20

_BOM = b"\xef\xbb\xbf"
# PEP 263: a comment-only line whose text contains ``coding[:=]<name>``.  CPython takes the first
# ``coding[:=]`` occurrence; we check *every* occurrence so no ordering trick can hide a second one.
_COMMENT_LINE_RE = re.compile(rb"[ \t\f]*#")
_COOKIE_RE = re.compile(rb"coding[:=][ \t]*([-\w.]+)")
_ALLOWED_ENCODINGS = frozenset({"utf-8", "utf8"})
# The tokenizer uses universal newlines, so a lone CR also ends "line 1" for cookie purposes.
_LINE_SPLIT_RE = re.compile(rb"\r\n|\r|\n")
_LONE_CR_RE = re.compile(rb"\r(?!\n)")


def _line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


def check_text(path: str, data: bytes) -> list[Evidence]:
    ev: list[Evidence] = []
    per_code: dict[RejectCode, int] = {}

    def add(code: RejectCode, detail: str, line: int) -> None:
        count = per_code.get(code, 0)
        if count < MAX_EVIDENCE_PER_CODE:
            per_code[code] = count + 1
            ev.append(Evidence(code, path, detail, line=line))

    text: str
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        add(RejectCode.NOT_UTF8, f"invalid UTF-8 at byte offset {exc.start}", _line_of(data, exc.start))
        text = data.decode("utf-8", "replace")

    if data.startswith(_BOM):
        add(RejectCode.BOM, "leading UTF-8 byte-order mark", 1)

    # Tokenizer lines 1 and 2 (CPython strips a BOM first); evidence lines are still counted by LF.
    start = len(_BOM) if data.startswith(_BOM) else 0
    for _ in range(2):
        brk = _LINE_SPLIT_RE.search(data, start)
        end = len(data) if brk is None else brk.start()
        raw = data[start:end]
        if _COMMENT_LINE_RE.match(raw):
            for m in _COOKIE_RE.finditer(raw):
                name = m.group(1).decode("ascii").lower().replace("_", "-")
                if name not in _ALLOWED_ENCODINGS:
                    add(
                        RejectCode.CODING_COOKIE,
                        f"PEP 263 coding cookie declares {name!r}",
                        _line_of(data, start + m.start()),
                    )
        if brk is None:
            break
        start = brk.end()

    pos = data.find(b"\x00")
    while pos != -1:
        add(RejectCode.NUL_BYTE, f"NUL byte at offset {pos}", _line_of(data, pos))
        pos = data.find(b"\x00", pos + 1)

    for m in _LONE_CR_RE.finditer(data):
        add(RejectCode.LONE_CR, f"carriage return not followed by LF at offset {m.start()}", _line_of(data, m.start()))

    line = 1
    for idx, ch in enumerate(text):
        if ch == "\n":
            line += 1
        elif ord(ch) in INVISIBLE_CODEPOINTS and not (idx == 0 and ch == "﻿" and data.startswith(_BOM)):
            add(RejectCode.BIDI_OR_ZERO_WIDTH, f"invisible/bidi control U+{ord(ch):04X}", line)
    return ev
