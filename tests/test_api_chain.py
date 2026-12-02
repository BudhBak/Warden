"""Chain verification: the pure function on built and mutated copies, and against rows really in Postgres.

The application role cannot UPDATE ``events`` (a trigger forbids it, tests/test_db_negative.py), so tampering is
tested the only honest way: on a fetched copy.
"""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest

from api import chain, store
from kernel import events
from kernel.cert import jcs
from kernel.db.conn import Conn
from tests.test_api_support import submit, transition

pytest_plugins = ["tests.test_api_support"]
RUN = uuid4()


def build(n: int, *, start: int = 1, prev: bytes = events.GENESIS) -> list[events.Event]:
    rows: list[events.Event] = []
    for i in range(n):
        payload: dict[str, Any] = {"i": i, "msg": f"event {i}"}
        ph = jcs.digest(payload)
        eh = events.entry_hash(prev, ph)
        rows.append(events.Event(start + i, RUN, "fsm.transition", payload, ph, prev, eh, datetime.now(UTC)))
        prev = eh
    return rows


def preds(rows: list[events.Event]) -> dict[int, bytes]:
    """What the server fetches: the stored entry_hash of every row, keyed by seq (so seq - 1 lookups work)."""
    return {r.seq: r.entry_hash for r in rows}


def test_a_valid_chain_from_genesis_verifies() -> None:
    rows = build(5)
    out = chain.verify_rows(rows, preds(rows))
    assert out.ok and out.first_bad_seq is None and len(out.entries) == 5 and all(e.ok for e in out.entries)


def test_entries_expose_stored_hashes_as_hex() -> None:
    rows = build(2)
    out = chain.verify_rows(rows, preds(rows))
    assert out.entries[1].prev_hash == rows[0].entry_hash.hex() == out.entries[0].entry_hash
    assert out.entries[0].payload_hash == rows[0].payload_hash.hex()


def test_a_run_slice_inside_a_global_chain_links_to_its_predecessor() -> None:
    rows = build(6)
    mine = [rows[3], rows[5]]  # other runs own seq 5 and 7 etc.
    out = chain.verify_rows(mine, {rows[2].seq: rows[2].entry_hash, rows[4].seq: rows[4].entry_hash})
    assert out.ok


def test_tampered_payload_is_caught_at_that_row() -> None:
    rows = build(5)
    truth = preds(rows)  # the database still holds the original hashes
    rows[2] = dataclasses.replace(rows[2], payload={"i": 2, "msg": "forged"})
    out = chain.verify_rows(rows, truth)
    assert not out.ok and out.first_bad_seq == 3
    assert [e.ok for e in out.entries] == [True, True, False, True, True]  # later rows are still self-consistent


def test_tampered_payload_hash_is_caught() -> None:
    rows = build(3)
    rows[1] = dataclasses.replace(rows[1], payload_hash=b"\x00" * 32)
    assert chain.verify_rows(rows, {}).first_bad_seq == 2


def test_tampered_entry_hash_is_caught_and_breaks_the_next_link() -> None:
    rows = build(4)
    rows[1] = dataclasses.replace(rows[1], entry_hash=b"\x01" * 32)
    out = chain.verify_rows(rows, preds(rows))  # the stored (rewritten) entry_hash is what the next row must link to
    assert out.first_bad_seq == 2 and [e.ok for e in out.entries] == [True, False, False, True]


def test_a_consistently_rewritten_row_is_caught_by_the_predecessor_link() -> None:
    """Rewriting payload, payload_hash and entry_hash together passes the per-row maths but not the link."""
    rows = build(4)
    forged_payload = {"i": 1, "msg": "forged"}
    ph = jcs.digest(forged_payload)
    forged = dataclasses.replace(rows[1], payload=forged_payload, payload_hash=ph,
                                 entry_hash=events.entry_hash(rows[1].prev_hash, ph))
    mutated = [rows[0], forged, rows[2], rows[3]]
    # The predecessor map is what the (tampered) database holds: row 2's rewritten entry_hash.
    out = chain.verify_rows(mutated, {1: rows[0].entry_hash, 2: forged.entry_hash, 3: rows[2].entry_hash})
    assert out.first_bad_seq == 3
    assert [e.ok for e in out.entries] == [True, True, False, True]


def test_wrong_or_missing_predecessor_is_bad() -> None:
    rows = build(3)
    assert chain.verify_rows([rows[2]], {2: b"\x07" * 32}).first_bad_seq == 3
    assert chain.verify_rows([rows[2]], {}).first_bad_seq == 3  # a row whose predecessor cannot be found is unproven


def test_seq_one_must_start_at_genesis() -> None:
    rows = build(2)
    rows[0] = dataclasses.replace(rows[0], prev_hash=b"\x05" * 32,
                                  entry_hash=events.entry_hash(b"\x05" * 32, rows[0].payload_hash))
    assert chain.verify_rows(rows, {}).first_bad_seq == 1


def test_a_payload_outside_the_jcs_domain_is_bad_not_a_crash() -> None:
    rows = build(2)
    rows[1] = dataclasses.replace(rows[1], payload={"float": 1.5})
    assert chain.verify_rows(rows, preds(rows)).first_bad_seq == 2


def test_empty_run_is_ok() -> None:
    out = chain.verify_rows([], {})
    assert out.ok and out.entries == [] and out.first_bad_seq is None


@pytest.mark.db
def test_real_rows_verify_and_a_fetched_copy_with_a_flipped_payload_does_not(conn: Conn) -> None:
    run_id = submit(conn, "mock-any")
    submit(conn, "honest-fix")
    transition(conn, run_id, "INTAKE", "BASELINE")
    transition(conn, run_id, "BASELINE", "PATCH")
    live = store.get_chain(conn, run_id)
    assert live.ok and len(live.entries) >= 4
    rows = events.backlog(conn, run_id)
    # The database refuses to change a stored row; the verifier must still catch a changed copy.
    victim = rows[len(rows) // 2]
    mutated = [dataclasses.replace(r, payload={**r.payload, "x": 1}) if r.seq == victim.seq else r for r in rows]
    pred = {int(r["seq"]): bytes(r["entry_hash"]) for r in conn.execute(
        "SELECT seq, entry_hash FROM events WHERE seq = ANY(%s)", ([r.seq - 1 for r in rows],)).fetchall()}
    bad = chain.verify_rows(mutated, pred)
    assert not bad.ok and bad.first_bad_seq == victim.seq
    assert UUID(str(rows[0].run_id)) == run_id
