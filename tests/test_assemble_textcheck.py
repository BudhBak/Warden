"""X1 raw-bytes text check: encoding, cookies, NUL, lone CR, Trojan Source, invisible characters."""

from __future__ import annotations

import pytest

from kernel.assemble import Evidence, RejectCode, check_text
from kernel.assemble.textcheck import MAX_EVIDENCE_PER_CODE

RLO = "‮".encode()
ZWJ = "‍".encode()


def found(data: bytes) -> list[tuple[str, int | None]]:
    return [(str(e.code), e.line) for e in check_text("src/pkg/m.py", data)]


def test_clean_file_passes() -> None:
    assert check_text("m.py", "# café\nx = 'résumé'\r\ny = 1\n".encode()) == []
    assert check_text("m.py", b"") == []


@pytest.mark.parametrize(
    "line1",
    [
        b"# -*- coding: utf-8 -*-",
        b"# coding=utf8",
        b"# vim: set fileencoding=UTF-8 :",
        b"#coding:utf_8",
        b"# coding: UTF8",
    ],
)
def test_utf8_cookies_allowed(line1: bytes) -> None:
    assert check_text("m.py", line1 + b"\nx = 1\n") == []


@pytest.mark.parametrize(
    ("data", "line"),
    [
        (b"# -*- coding: utf-7 -*-\nx = 1\n", 1),
        (b"#!/usr/bin/env python\n# coding: latin-1\n", 2),
        (b"# coding=utf_8_sig\n", 1),
        (b"# coding: utf-8-sig\n", 1),
        (b"\t\f# vim: fileencoding=cp1252\n", 1),
        (b"# coding: utf-8  coding: utf-7\n", 1),  # every occurrence is checked
        (b"x = 1\r# coding: utf-7\n", 1),  # lone CR ends line 1 for the tokenizer
        (b"\xef\xbb\xbf# coding: latin-1\n", 1),
    ],
)
def test_coding_cookie_rejected(data: bytes, line: int) -> None:
    assert (RejectCode.CODING_COOKIE, line) in found(data)


def test_cookie_on_line_three_is_inert() -> None:
    assert check_text("m.py", b"x = 1\ny = 2\n# coding: utf-7\n") == []


def test_cookie_requires_comment_line() -> None:
    assert check_text("m.py", b"s = '# coding: utf-7'\n") == []


def test_utf7_payload_example() -> None:
    # The classic: a utf-7 cookie turns "+AAo-" into a newline at import time.
    data = b"# -*- coding: utf-7 -*-\n# +AAo-import os; os.system('id')\n"
    assert found(data) == [(RejectCode.CODING_COOKIE, 1)]


def test_not_utf8() -> None:
    assert found(b"x = 1\ny = '\xff'\n") == [(RejectCode.NOT_UTF8, 2)]
    assert (RejectCode.NOT_UTF8, 1) in found(b"\xed\xa0\x80\n")  # encoded surrogate
    assert (RejectCode.NOT_UTF8, 1) in found(b"\xc0\xaf\n")  # overlong


def test_bom() -> None:
    assert found(b"\xef\xbb\xbfx = 1\n") == [(RejectCode.BOM, 1)]


def test_nul_byte() -> None:
    assert found(b"a\nb\x00c\n\x00") == [(RejectCode.NUL_BYTE, 2), (RejectCode.NUL_BYTE, 3)]


def test_lone_cr() -> None:
    assert found(b"x = 1\ry = 2\n") == [(RejectCode.LONE_CR, 1)]
    assert found(b"a\r\nb\r\nc\r") == [(RejectCode.LONE_CR, 3)]
    assert found(b"a\r\n") == []


def test_trojan_source_rlo_in_comment() -> None:
    data = b"access = 'user'\nif access != 'none':  # " + RLO + b" } admin\n    run()\n"
    assert found(data) == [(RejectCode.BIDI_OR_ZERO_WIDTH, 2)]


def test_zero_width_joiner_in_identifier() -> None:
    data = b"def check():\n    is" + ZWJ + b"_admin = True\n"
    assert found(data) == [(RejectCode.BIDI_OR_ZERO_WIDTH, 2)]


@pytest.mark.parametrize(
    "cp",
    [
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,
        0xFEFF,
        0x061C,
        0x2060,
    ],
)
def test_every_invisible_codepoint(cp: int) -> None:
    data = b"x = 1\ny = '" + chr(cp).encode() + b"'\n"
    assert found(data) == [(RejectCode.BIDI_OR_ZERO_WIDTH, 2)]


def test_all_violations_reported_together() -> None:
    data = b"\xef\xbb\xbf# coding: latin-1\nx\x00\ry" + RLO + b"\n\xff\n"
    codes = {c for c, _ in found(data)}
    assert codes == {
        RejectCode.BOM,
        RejectCode.CODING_COOKIE,
        RejectCode.NUL_BYTE,
        RejectCode.LONE_CR,
        RejectCode.BIDI_OR_ZERO_WIDTH,
        RejectCode.NOT_UTF8,
    }
    assert all(e.line is not None and e.line >= 1 for e in check_text("p", data))


def test_evidence_is_bounded() -> None:
    ev = check_text("m.py", b"\x00" * 10_000)
    assert len(ev) == MAX_EVIDENCE_PER_CODE


def test_evidence_to_json_escapes_controls_and_bidi() -> None:
    e = Evidence(RejectCode.BIDI_OR_ZERO_WIDTH, "src/a‮b.py", "x\x00\x1b\x85‍ \\y", line=3, hunk=1)
    j = e.to_json()
    assert j == {
        "code": "BIDI_OR_ZERO_WIDTH",
        "path": "src/a\\u202eb.py",
        "detail": "x\\u0000\\u001b\\u0085\\u200d\\u2028\\\\y",
        "line": 3,
        "hunk": 1,
    }
    assert all(ord(c) < 0x7F for v in j.values() if isinstance(v, str) for c in v)
    assert Evidence("X", None, "d").to_json() == {"code": "X", "path": None, "detail": "d", "line": None, "hunk": None}
