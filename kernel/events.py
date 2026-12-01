"""Append-only, hash-chained event log (blueprint §2.3 X6, §3.4).

The database assigns ``seq``/``prev_hash``/``payload_hash``/``entry_hash`` in a SECURITY DEFINER
trigger; nothing the application supplies for those columns survives. :func:`verify_chain`
recomputes every hash in Python with :mod:`kernel.cert.jcs`, so the in-DB canonicaliser
(``warden_jcs``) and the Python one are checked against each other on every verification.

Transaction handling: :func:`append` only executes its INSERT; it commits only if the connection
is in autocommit mode. Callers that batch work commit themselves.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final
from uuid import UUID

from psycopg.types.json import Jsonb

from kernel.cert import jcs
from kernel.db.conn import Conn

# §3.4 enumeration. A failed journal step is recorded as step.finished with {"status": "failed"}.
KINDS: Final[frozenset[str]] = frozenset(
    {
        "fsm.transition",
        "step.started",
        "step.finished",
        "llm.retry",
        "chaos.injected",
        "gate.result",
        "verdict",
        "cert.issued",
    }
)

GENESIS: Final = b"\x00"
PREVIEW_LIMIT: Final = 160

# Bidi embeddings/overrides/isolates, zero-width and direction marks, BOM, line/para separators.
_INVISIBLE: Final = frozenset(
    [*range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0x200B, 0x2010), 0xFEFF, 0x2028, 0x2029]
)


class EventError(ValueError):
    """Invalid event kind or payload."""


@dataclass(frozen=True, slots=True)
class Event:
    seq: int
    run_id: UUID
    kind: str
    payload: dict[str, Any]
    payload_hash: bytes
    prev_hash: bytes
    entry_hash: bytes
    created_at: datetime


@dataclass(frozen=True, slots=True)
class ChainReport:
    ok: bool
    checked: int
    first_bad_seq: int | None
    reason: str | None
    head_seq: int | None
    head: bytes


def _event(row: Mapping[str, Any]) -> Event:
    return Event(
        seq=int(row["seq"]),
        run_id=row["run_id"],
        kind=str(row["kind"]),
        payload=row["payload"],
        payload_hash=bytes(row["payload_hash"]),
        prev_hash=bytes(row["prev_hash"]),
        entry_hash=bytes(row["entry_hash"]),
        created_at=row["created_at"],
    )


def append(conn: Conn, run_id: UUID, kind: str, payload: Mapping[str, Any]) -> Event:
    """Insert one event; the trigger chains it. Returns the row as stored."""
    if kind not in KINDS:
        raise EventError(f"unknown event kind {kind!r}")
    if not isinstance(payload, Mapping):
        raise EventError("payload must be a JSON object")
    body = dict(payload)
    jcs.canonicalize(body)  # JCSError on floats, unsafe ints, non-JSON values (fail before the DB)
    row = conn.execute(
        "INSERT INTO events (run_id, kind, payload) VALUES (%s, %s, %s) "
        "RETURNING seq, run_id, kind, payload, payload_hash, prev_hash, entry_hash, created_at",
        (run_id, kind, Jsonb(body)),
    ).fetchone()
    if row is None:
        raise EventError("INSERT INTO events returned no row")
    return _event(row)


def _escape_char(ch: str) -> str:
    cp = ord(ch)
    if cp == 0x5C:
        return "\\\\"
    if cp < 0x20 or 0x7F <= cp <= 0x9F or cp in _INVISIBLE or 0xD800 <= cp <= 0xDFFF:
        return f"\\u{cp:04X}"
    return ch


def escape_preview(s: str, limit: int = PREVIEW_LIMIT) -> dict[str, Any]:
    """Represent an untrusted (agent) string as digest + length + escaped preview.

    The preview holds the first ``limit`` code points with C0, DEL, C1, bidi, zero-width, BOM
    and lone-surrogate code points rendered as ``\\uXXXX`` and backslash doubled, so the preview
    is unambiguous and contains no invisible or direction-changing characters.
    """
    if limit < 0:
        raise ValueError("limit must be >= 0")
    raw = s.encode("utf-8", "surrogatepass")
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "len": len(s),
        "preview": "".join(_escape_char(ch) for ch in s[:limit]),
    }


def backlog(conn: Conn, run_id: UUID | None, after_seq: int = 0, limit: int = 1000) -> list[Event]:
    """Events with ``seq > after_seq`` ordered by seq; ``run_id=None`` reads the whole chain."""
    if limit <= 0:
        raise ValueError("limit must be > 0")
    if run_id is None:
        rows = conn.execute(
            "SELECT seq, run_id, kind, payload, payload_hash, prev_hash, entry_hash, created_at "
            "FROM events WHERE seq > %s ORDER BY seq LIMIT %s",
            (after_seq, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT seq, run_id, kind, payload, payload_hash, prev_hash, entry_hash, created_at "
            "FROM events WHERE run_id = %s AND seq > %s ORDER BY seq LIMIT %s",
            (run_id, after_seq, limit),
        ).fetchall()
    return [_event(r) for r in rows]


def chain_head(conn: Conn) -> tuple[int, bytes]:
    """(seq, head) of the global chain, via the SECURITY DEFINER ``warden_chain_head()``."""
    row = conn.execute("SELECT seq, head FROM warden_chain_head()").fetchone()
    if row is None:
        raise EventError("chain_head row missing")
    return int(row["seq"]), bytes(row["head"])


def entry_hash(prev_hash: bytes, payload_hash: bytes) -> bytes:
    """sha256(0x00 || prev_hash || payload_hash) (RFC 6962-style domain separation)."""
    return hashlib.sha256(b"\x00" + prev_hash + payload_hash).digest()


def verify_chain(events: Sequence[Event], *, start_prev: bytes = GENESIS, start_seq: int | None = None) -> ChainReport:
    """Recompute the chain in Python and report the first broken seq.

    ``start_prev`` is the entry_hash preceding ``events[0]`` (``GENESIS`` for seq 1). When it is
    ``GENESIS`` and ``start_seq`` is not given, the first event must have seq 1.
    """
    expected_seq = start_seq if start_seq is not None else (1 if start_prev == GENESIS else None)
    prev = start_prev
    last_seq: int | None = None
    checked = 0

    def bad(seq: int, reason: str) -> ChainReport:
        return ChainReport(False, checked, seq, reason, last_seq, prev)

    for ev in events:
        if expected_seq is not None and ev.seq != expected_seq:
            return bad(ev.seq, f"seq {ev.seq} where {expected_seq} was expected (gap or reorder)")
        if ev.prev_hash != prev:
            return bad(ev.seq, "prev_hash does not link to the previous entry")
        try:
            ph = jcs.digest(ev.payload)
        except jcs.JCSError as exc:
            return bad(ev.seq, f"payload is not canonicalisable: {exc}")
        if ph != ev.payload_hash:
            return bad(ev.seq, "payload_hash does not match sha256(JCS(payload))")
        eh = entry_hash(prev, ph)
        if eh != ev.entry_hash:
            return bad(ev.seq, "entry_hash does not match sha256(0x00 || prev || payload_hash)")
        prev = eh
        last_seq = ev.seq
        expected_seq = ev.seq + 1
        checked += 1
    return ChainReport(True, checked, None, None, last_seq, prev)
