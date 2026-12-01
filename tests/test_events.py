"""Event log: append, backlog, chain verification (DB hash == Python hash), concurrency."""

from __future__ import annotations

import dataclasses
import hashlib
import threading
import uuid

import pytest

from kernel import events
from kernel.cert.jcs import JCSError
from kernel.db.conn import Conn, connect
from tests.conftest import WardenDB


def _full_chain(c: Conn) -> list[events.Event]:
    out: list[events.Event] = []
    after = 0
    while True:
        page = events.backlog(c, None, after_seq=after, limit=500)
        if not page:
            return out
        out.extend(page)
        after = page[-1].seq


@pytest.mark.db
def test_append_returns_trigger_assigned_fields(app_conn: Conn, run_id: uuid.UUID) -> None:
    seq0, head0 = events.chain_head(app_conn)
    ev = events.append(app_conn, run_id, "gate.result", {"gate": "x", "ok": True, "n": 3})
    assert ev.seq == seq0 + 1
    assert ev.prev_hash == head0
    assert ev.payload == {"gate": "x", "ok": True, "n": 3}
    assert ev.payload_hash == hashlib.sha256(b'{"gate":"x","n":3,"ok":true}').digest()
    assert ev.entry_hash == events.entry_hash(head0, ev.payload_hash)
    assert events.chain_head(app_conn) == (ev.seq, ev.entry_hash)


@pytest.mark.db
def test_backlog_is_per_run_and_ordered(app_conn: Conn, run_id: uuid.UUID) -> None:
    other = uuid.uuid4()
    mine = [events.append(app_conn, run_id, "llm.retry", {"i": i}) for i in range(5)]
    events.append(app_conn, other, "llm.retry", {"i": 99})
    got = events.backlog(app_conn, run_id)
    assert [e.seq for e in got][-5:] == [e.seq for e in mine]
    assert all(e.run_id == run_id for e in got)
    after = events.backlog(app_conn, run_id, after_seq=mine[1].seq, limit=2)
    assert [e.seq for e in after] == [mine[2].seq, mine[3].seq]
    with pytest.raises(ValueError):
        events.backlog(app_conn, run_id, limit=0)


@pytest.mark.db
def test_concurrent_appends_form_a_gap_free_verified_chain(warden_db: WardenDB, app_conn: Conn) -> None:
    threads_n, per_thread = 8, 25
    run = uuid.uuid4()
    barrier = threading.Barrier(threads_n)
    errors: list[BaseException] = []

    def worker(t: int) -> None:
        try:
            with connect(warden_db.app_dsn, autocommit=True) as c:
                barrier.wait()
                for i in range(per_thread):
                    events.append(c, run, "chaos.injected", {"thread": t, "i": i, "s": '‮\n"x"'})
        except BaseException as exc:
            errors.append(exc)

    pool = [threading.Thread(target=worker, args=(t,)) for t in range(threads_n)]
    for th in pool:
        th.start()
    for th in pool:
        th.join()
    assert errors == []

    chain = _full_chain(app_conn)
    assert [e.seq for e in chain] == list(range(1, len(chain) + 1))  # gap-free from genesis
    report = events.verify_chain(chain)
    assert report.ok, report
    assert report.checked == len(chain)
    assert events.chain_head(app_conn) == (report.head_seq, report.head)

    mine = [e for e in chain if e.run_id == run]
    assert len(mine) == threads_n * per_thread
    assert {(e.payload["thread"], e.payload["i"]) for e in mine} == {
        (t, i) for t in range(threads_n) for i in range(per_thread)
    }

    # Tamper with exactly one payload in memory: the report names that seq.
    victim = mine[len(mine) // 2]
    idx = chain.index(victim)
    tampered = list(chain)
    tampered[idx] = dataclasses.replace(victim, payload={**victim.payload, "i": -1})
    bad = events.verify_chain(tampered)
    assert not bad.ok
    assert bad.first_bad_seq == victim.seq
    assert bad.checked == idx

    # Recomputing that row's hashes moves the break to the next link.
    forged_ph = hashlib.sha256(b'{"forged":1}').digest()
    forged = dataclasses.replace(
        victim,
        payload={"forged": 1},
        payload_hash=forged_ph,
        entry_hash=events.entry_hash(victim.prev_hash, forged_ph),
    )
    relinked = list(chain)
    relinked[idx] = forged
    bad2 = events.verify_chain(relinked)
    assert bad2.first_bad_seq == chain[idx + 1].seq
    assert bad2.reason is not None and "prev_hash" in bad2.reason

    # Deleting or reordering an interior entry is detected too.
    assert events.verify_chain(chain[:idx] + chain[idx + 1 :]).first_bad_seq == chain[idx + 1].seq
    swapped = list(chain)
    swapped[idx], swapped[idx + 1] = swapped[idx + 1], swapped[idx]
    assert events.verify_chain(swapped).first_bad_seq == chain[idx + 1].seq


@pytest.mark.db
def test_verify_chain_from_a_midpoint(app_conn: Conn, run_id: uuid.UUID) -> None:
    for i in range(3):
        events.append(app_conn, run_id, "verdict", {"i": i})
    chain = _full_chain(app_conn)
    k = len(chain) - 2
    tail = chain[k:]
    assert events.verify_chain(tail, start_prev=chain[k - 1].entry_hash).ok
    assert events.verify_chain(tail, start_prev=chain[k - 1].entry_hash, start_seq=tail[0].seq).ok
    assert not events.verify_chain(tail).ok  # genesis expects seq 1


def test_verify_chain_empty_is_ok() -> None:
    r = events.verify_chain([])
    assert r.ok and r.checked == 0 and r.head == events.GENESIS


def test_escape_preview_neutralises_invisible_and_control_characters() -> None:
    s = "ok\x00\x1b[31m\x7f\x85‮cba⁦​‏﻿\\u202e"
    out = events.escape_preview(s)
    assert out["len"] == len(s)
    assert out["sha256"] == hashlib.sha256(s.encode()).hexdigest()
    assert out["preview"] == ("ok\\u0000\\u001B[31m\\u007F\\u0085\\u202Ecba\\u2066\\u200B\\u200F\\uFEFF\\\\u202e")
    for cp in [*range(0x20), *range(0x7F, 0xA0), *range(0x202A, 0x202F), *range(0x2066, 0x206A)]:
        assert chr(cp) not in out["preview"]


def test_escape_preview_truncates_and_handles_lone_surrogates() -> None:
    out = events.escape_preview("a" * 500)
    assert out["preview"] == "a" * 160 and out["len"] == 500
    assert events.escape_preview("abcdef", limit=3)["preview"] == "abc"
    lone = events.escape_preview("x\ud800y")
    assert lone["preview"] == "x\\uD800y"
    with pytest.raises(ValueError):
        events.escape_preview("x", limit=-1)


@pytest.mark.db
def test_escaped_preview_round_trips_through_the_chain(app_conn: Conn, run_id: uuid.UUID) -> None:
    ev = events.append(app_conn, run_id, "gate.result", {"agent_text": events.escape_preview("\x00‮")})
    assert events.verify_chain([ev], start_prev=ev.prev_hash, start_seq=ev.seq).ok


def test_append_validates_before_touching_the_db() -> None:
    class Boom:
        def execute(self, *a: object, **k: object) -> None:
            raise AssertionError("must not reach the DB")

    rid = uuid.uuid4()
    with pytest.raises(events.EventError):
        events.append(Boom(), rid, "nope", {})  # type: ignore[arg-type]  # duck-typed fake connection
    with pytest.raises(events.EventError):
        events.append(Boom(), rid, "verdict", [1])  # type: ignore[arg-type]  # deliberately not a Mapping
    with pytest.raises(JCSError):
        events.append(Boom(), rid, "verdict", {"x": 2**53})  # type: ignore[arg-type]  # fake connection
