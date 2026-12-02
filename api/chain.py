"""Server-side hash-chain verification for one run (contract ``GET /api/runs/{id}/chain``).

The event log is one global chain: ``prev_hash`` of a row is the ``entry_hash`` of the row with ``seq - 1``, which
usually belongs to another run. Per row this recomputes

* ``payload_hash = sha256(JCS(payload))`` with ``kernel.cert.jcs`` and
* ``entry_hash = sha256(0x00 || prev_hash || payload_hash)``,

and checks that ``prev_hash`` equals the ``entry_hash`` of the preceding global row (``0x00`` before seq 1).
It is a pure function over fetched copies, so it can be tested on mutated rows.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from api.models import ChainEntry, ChainOut
from kernel import events
from kernel.cert import jcs


def verify_rows(rows: Sequence[events.Event], predecessors: Mapping[int, bytes]) -> ChainOut:
    """``predecessors`` maps ``seq - 1`` to its stored ``entry_hash`` for every row whose predecessor exists."""
    entries: list[ChainEntry] = []
    first_bad: int | None = None
    for ev in rows:
        try:
            recomputed_payload = jcs.digest(ev.payload)
        except jcs.JCSError:
            ok = False
        else:
            expected_prev = events.GENESIS if ev.seq == 1 else predecessors.get(ev.seq - 1)
            ok = (
                recomputed_payload == ev.payload_hash
                and events.entry_hash(ev.prev_hash, recomputed_payload) == ev.entry_hash
                and expected_prev is not None
                and ev.prev_hash == expected_prev
            )
        entries.append(ChainEntry(seq=ev.seq, kind=ev.kind, prev_hash=ev.prev_hash.hex(),
                                  payload_hash=ev.payload_hash.hex(), entry_hash=ev.entry_hash.hex(), ok=ok))
        if not ok and first_bad is None:
            first_bad = ev.seq
    return ChainOut(ok=first_bad is None, entries=entries, first_bad_seq=first_bad)
