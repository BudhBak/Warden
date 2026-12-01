"""RFC 8785 JSON Canonicalization Scheme, restricted to WARDEN's signed-object domain.

Signed objects carry no floats (blueprint §3.9.2): numbers must be integers inside the
IEEE-754 safe range, so ES6 number serialisation reduces to plain decimal. Anything outside
that domain raises ``JCSError`` instead of being silently coerced.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

MAX_SAFE_INT = 2**53 - 1

_ESCAPES = {
    0x22: '\\"',
    0x5C: "\\\\",
    0x08: "\\b",
    0x0C: "\\f",
    0x0A: "\\n",
    0x0D: "\\r",
    0x09: "\\t",
}


class JCSError(ValueError):
    """Value is outside the canonicalisable domain."""


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise JCSError("lone surrogate in string")
        esc = _ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(k: str) -> bytes:
    return k.encode("utf-16-be")


def _ser(v: Any, depth: int) -> str:
    if depth > 64:
        raise JCSError("nesting deeper than 64")
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if not -MAX_SAFE_INT <= v <= MAX_SAFE_INT:
            raise JCSError("integer outside the IEEE-754 safe range; encode it as a string")
        return str(v)
    if isinstance(v, float):
        raise JCSError("floats are not allowed in signed objects")
    if isinstance(v, str):
        return _string(v)
    if isinstance(v, Mapping):
        items = []
        for k in v:
            if not isinstance(k, str):
                raise JCSError("object keys must be strings")
        for k in sorted(v, key=_utf16_key):
            items.append(_string(k) + ":" + _ser(v[k], depth + 1))
        return "{" + ",".join(items) + "}"
    if isinstance(v, Sequence) and not isinstance(v, bytes | bytearray):
        return "[" + ",".join(_ser(x, depth + 1) for x in v) + "]"
    raise JCSError(f"type {type(v).__name__} is not JSON")


def canonicalize(v: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of ``v``."""
    return _ser(v, 0).encode("utf-8")


def digest(v: Any) -> bytes:
    """sha256(JCS(v))."""
    return hashlib.sha256(canonicalize(v)).digest()
