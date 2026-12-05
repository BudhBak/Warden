"""Strict JSON codec for the Witness data path (blueprint §3.7.2 step 4). Stdlib only.

The same module runs in the kernel (which parses B′'s output) and in sandbox C (which re-checks what
the kernel relays). Agent code controls every byte B′ emits, so this parser assumes adversarial input:

* the transcript is ≤ 1 MB in total, and each value is ≤ 64 KB of canonical JSON;
* nesting depth is ≤ 64, measured on the raw bytes *before* the recursive decoder runs, so deep input
  cannot exhaust the C stack or the recursion limit;
* integers have ≤ 4300 digits (CPython's own int/str limit) and must fit the JCS safe range, otherwise
  they must be sent as tagged decimal strings;
* bare floats, NaN and ±Infinity are rejected. Non-integral numbers travel as tagged strings
  ``{"$f": "<repr>"}`` and ``{"$d": "<Decimal str>"}``, which keeps the signed transcript inside
  RFC 8785's float-free domain;
* duplicate keys, non-UTF-8 bytes, a BOM, lone surrogates, and object keys starting with ``$`` (other
  than the tags) are rejected.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from decimal import Decimal
from typing import Any

MAX_TOTAL_BYTES = 1_048_576
MAX_VALUE_BYTES = 65_536
MAX_DEPTH = 64
MAX_INT_DIGITS = 4300
MAX_SAFE_INT = 2**53 - 1
TAGS = ("$f", "$d", "$i")
EXC_TYPES = frozenset({
    "ValueError", "TypeError", "KeyError", "IndexError", "ZeroDivisionError", "ArithmeticError",
    "OverflowError", "AttributeError", "RuntimeError", "NotImplementedError", "AssertionError",
    "LookupError", "RecursionError", "OTHER", "TIMEOUT", "NON_JSON_OUTPUT", "OUTPUT_TOO_LARGE",
})
_FLOAT_TAG_RE = re.compile(r"^-?(\d+(\.\d+)?([eE][-+]?\d+)?|inf|nan)$")
_DEC_TAG_RE = re.compile(r"^-?\d+(\.\d+)?([eE][-+]?\d+)?$")
_INT_TAG_RE = re.compile(r"^-?[1-9]\d*$")


class StrictJSONError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _depth_scan(raw: bytes) -> None:
    depth = 0
    in_str = False
    esc = False
    for b in raw:
        if in_str:
            if esc:
                esc = False
            elif b == 0x5C:
                esc = True
            elif b == 0x22:
                in_str = False
            continue
        if b == 0x22:
            in_str = True
        elif b in (0x5B, 0x7B):
            depth += 1
            if depth > MAX_DEPTH:
                raise StrictJSONError("DEPTH", f"nesting deeper than {MAX_DEPTH}")
        elif b in (0x5D, 0x7D):
            depth -= 1


def _reject_constant(name: str) -> Any:
    raise StrictJSONError("NON_FINITE", name)


def _parse_int(s: str) -> int:
    digits = s.lstrip("-")
    if len(digits) > MAX_INT_DIGITS:
        raise StrictJSONError("BIG_INT", f"{len(digits)} digits")
    v = int(s)
    if not -MAX_SAFE_INT <= v <= MAX_SAFE_INT:
        raise StrictJSONError("BIG_INT", "outside the JCS safe range; send as a tagged decimal")
    return v


def _parse_float(s: str) -> Any:
    raise StrictJSONError("BARE_FLOAT", s[:40])


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise StrictJSONError("DUPLICATE_KEY", k[:40])
        out[k] = v
    if any(k.startswith("$") for k in out):
        if len(out) != 1 or next(iter(out)) not in TAGS:
            raise StrictJSONError("RESERVED_KEY", "keys starting with '$' are reserved for tags")
        tag, val = next(iter(out.items()))
        if not isinstance(val, str):
            raise StrictJSONError("BAD_TAG", tag)
        if tag == "$f" and not _FLOAT_TAG_RE.match(val):
            raise StrictJSONError("BAD_TAG", "$f must be a finite float repr")
        if tag == "$f":
            # "1e999" matches the pattern but decodes to inf; "007.5" decodes like "7.5" with other bytes. Only
            # the finite, canonical repr is accepted, so one value has one spelling (as for $i).
            f = float(val)
            if f != f or f in (float("inf"), float("-inf")):
                raise StrictJSONError("NON_FINITE", val[:40])
            if repr(f) != val:
                raise StrictJSONError("BAD_TAG", "$f must be the canonical repr of a finite float")
        if tag == "$d":
            if not _DEC_TAG_RE.match(val):
                raise StrictJSONError("BAD_TAG", "$d must be a finite decimal")
            d = Decimal(val)
            if str(d) != val:
                raise StrictJSONError("BAD_TAG", "$d must be the canonical str of a Decimal")
            if abs(d.adjusted()) > MAX_INT_DIGITS:  # int(Decimal("1E+999999999")) would allocate a billion digits
                raise StrictJSONError("BAD_TAG", f"$d exponent beyond {MAX_INT_DIGITS} digits")
        if tag == "$i":
            # Integers outside the JCS safe range keep their type: a Decimal tag would silently turn them
            # into Decimals. The tag is canonical (outside the safe range only), so digests do not depend
            # on which spelling a producer chose.
            if not _INT_TAG_RE.match(val) or len(val.lstrip("-")) > MAX_INT_DIGITS:
                raise StrictJSONError("BAD_TAG", "$i must be a canonical decimal integer of <= 4300 digits")
            if -MAX_SAFE_INT <= int(val) <= MAX_SAFE_INT:
                raise StrictJSONError("BAD_TAG", "$i is only for integers outside the JCS safe range")
    return out


def _check_strings(v: Any) -> None:
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in x):
                raise StrictJSONError("LONE_SURROGATE")
        elif isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, dict):
            stack.extend(x.keys())
            stack.extend(x.values())


def loads(raw: bytes) -> Any:
    """Parse one JSON document under the strict rules. Raises ``StrictJSONError``."""
    if len(raw) > MAX_TOTAL_BYTES:
        raise StrictJSONError("TOO_LARGE", f"{len(raw)} bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise StrictJSONError("BOM")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise StrictJSONError("NOT_UTF8", str(exc)[:80]) from exc
    _depth_scan(raw)
    try:
        v = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
            object_pairs_hook=_pairs,
        )
    except StrictJSONError:
        raise
    except (ValueError, RecursionError) as exc:
        raise StrictJSONError("SYNTAX", str(exc)[:120]) from exc
    _check_strings(v)
    return v


def dumps(v: Any) -> bytes:
    """Canonical compact encoding (sorted keys, no whitespace, no NaN). Used to measure value size."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def parse_outputs(raw: bytes, n: int) -> list[dict[str, Any]]:
    """Parse B′'s outputs.jsonl: exactly ``n`` records ``{i, ok:true, value}`` | ``{i, ok:false, exc_type}``,
    with each index 0..n-1 appearing exactly once. Any violation raises ``StrictJSONError``, and the
    kernel turns that into a Witness FAIL (§3.7.3: after agent code starts, nothing is infra)."""
    if len(raw) > MAX_TOTAL_BYTES:
        raise StrictJSONError("TOO_LARGE", f"{len(raw)} bytes")
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if len(lines) != n:
        raise StrictJSONError("COUNT", f"expected {n} records, got {len(lines)}")
    out: list[dict[str, Any] | None] = [None] * n
    for line in lines:
        rec = loads(line)
        if not isinstance(rec, dict):
            raise StrictJSONError("SHAPE", "record is not an object")
        i = rec.get("i")
        if not isinstance(i, int) or isinstance(i, bool) or not 0 <= i < n or out[i] is not None:
            raise StrictJSONError("INDEX", f"bad or repeated index {i!r}")
        ok = rec.get("ok")
        if ok is True:
            if set(rec) != {"i", "ok", "value"}:
                raise StrictJSONError("SHAPE", "ok record must be {i, ok, value}")
            if len(dumps(rec["value"])) > MAX_VALUE_BYTES:
                raise StrictJSONError("VALUE_TOO_LARGE", f"record {i}")
        elif ok is False:
            if set(rec) != {"i", "ok", "exc_type"} or rec["exc_type"] not in EXC_TYPES:
                raise StrictJSONError("SHAPE", "error record must be {i, ok:false, exc_type in enum}")
        else:
            raise StrictJSONError("SHAPE", "ok must be a boolean")
        out[i] = rec
    return [r for r in out if r is not None]


def iter_values(v: Any) -> Iterator[Any]:
    """Depth-first walk, used by tests and by C's re-check."""
    stack = [v]
    while stack:
        x = stack.pop()
        yield x
        if isinstance(x, list):
            stack.extend(x)
        elif isinstance(x, dict):
            stack.extend(x.values())


class NotEncodable(ValueError):
    pass


def encode_tagged(v: Any, depth: int = 0) -> Any:
    """Exact-type encoder into the tagged JSON domain (the inverse of ``decode_tagged``)."""
    from decimal import Decimal

    if depth > MAX_DEPTH:
        raise NotEncodable("depth")
    t = type(v)
    if v is None or t is bool or t is str:
        if t is str and any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise NotEncodable("surrogate")
        return v
    if t is int:
        return v if -MAX_SAFE_INT <= v <= MAX_SAFE_INT else {"$i": str(v)}
    if t is float:
        if v != v or v in (float("inf"), float("-inf")):
            raise NotEncodable("non-finite float")
        return {"$f": repr(v)}
    if t is Decimal:
        if not v.is_finite():
            raise NotEncodable("non-finite decimal")
        if abs(v.adjusted()) > 4300:  # the strict codec's bound (MAX_INT_DIGITS): no billion-digit conversions
            raise NotEncodable("decimal exponent out of range")
        return {"$d": str(v)}
    if t is list or t is tuple:
        return [encode_tagged(x, depth + 1) for x in v]
    if t is dict:
        out = {}
        for k, x in v.items():
            if type(k) is not str or k.startswith("$"):
                raise NotEncodable("bad key")
            out[k] = encode_tagged(x, depth + 1)
        return out
    raise NotEncodable(f"type {t.__name__}")


def decode_tagged(v: Any) -> Any:
    from decimal import Decimal

    if isinstance(v, list):
        return [decode_tagged(x) for x in v]
    if isinstance(v, dict):
        if len(v) == 1 and "$f" in v:
            return float(v["$f"])
        if len(v) == 1 and "$d" in v:
            return Decimal(v["$d"])
        if len(v) == 1 and "$i" in v:
            return int(v["$i"])
        return {k: decode_tagged(x) for k, x in v.items()}
    return v
