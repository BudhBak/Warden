"""Shared fixtures and seeding helpers for ``tests/test_api_*.py`` (no tests of its own).

The unit tests run the real app against a real Postgres (a database of their own per test module) with
``WARDEN_WORKERS=0`` and an injected kernel source that reports ready, so no Docker is needed. Journal rows are
produced with the kernel's own functions (``Kernel.submit``, ``Journal``, ``assemble``, ``events.append``) using the
same payload shapes the driver writes.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import socket
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from api import scenarios
from api.app import create_app
from api.kernel_factory import Readiness
from api.settings import Settings
from kernel import events
from kernel.assemble import Policy, assemble
from kernel.assemble.diffparse import parse_diff
from kernel.cert import dsse, jcs
from kernel.cert import statement as stmt
from kernel.cert.keys import SigningKey, TrustRoot, load_signing_key
from kernel.db.conn import Conn, connect
from kernel.db.migrate import migrate
from kernel.driver import Kernel, assembly_summary
from kernel.journal import Journal
from tests.conftest import WardenDB

SEED_HEX = "11" * 32
READY = Readiness(docker=True, ready=True, detail="ready")


class FakeKernels:
    """A ``KernelSource`` double: reports a fixed readiness and never builds a kernel (workers=0)."""

    isolation = "container"

    def __init__(self, readiness: Readiness = READY, *, live: tuple[bool, str] = (True, "ready")) -> None:
        self._readiness = readiness
        self.live = live
        self.started = 0
        self.requested: list[tuple[str, str, str]] = []

    def live_available(self) -> tuple[bool, str]:
        return self.live

    def start(self) -> None:
        self.started += 1

    def readiness(self) -> Readiness:
        return self._readiness

    def kernel_for(self, owner: str, task_id: str, *, llm: str) -> Kernel:
        self.requested.append((owner, task_id, llm))
        return Kernel(owner=owner)


@pytest.fixture(scope="module")
def api_db(server_admin_dsn: str) -> Iterator[WardenDB]:
    """A migrated database of its own for one test module (shared-session runs would be claimed by other tests)."""
    import os

    name = f"warden_api_{uuid.uuid4().hex[:12]}"
    password = os.environ.get("WARDEN_TEST_APP_PASSWORD", "warden-app-test-pw")
    with connect(server_admin_dsn, autocommit=True, retries=2) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        admin_dsn = make_conninfo(server_admin_dsn, dbname=name)
        migrate(admin_dsn, password)
        app_dsn = make_conninfo(server_admin_dsn, dbname=name, user="warden_app", password=password)
        yield WardenDB(name=name, admin_dsn=admin_dsn, app_dsn=app_dsn, app_password=password)
    finally:
        with connect(server_admin_dsn, autocommit=True, retries=2) as c:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def signing_key() -> SigningKey:
    return load_signing_key({"WARDEN_SIGNING_SEED": SEED_HEX})


@pytest.fixture
def trust_root(signing_key: SigningKey) -> TrustRoot:
    return signing_key.trust_root()


def make_settings(db: WardenDB, tmp_path: Path, **overrides: Any) -> Settings:
    base: dict[str, Any] = {"dsn": db.app_dsn, "workers": 0, "auth": "off", "sse_poll_s": 0.05, "sse_keepalive_s": 0.4,
                            "scorecard_path": tmp_path / "scorecard.json"}
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def kernels() -> FakeKernels:
    return FakeKernels()


@pytest.fixture
def app(api_db: WardenDB, tmp_path: Path, kernels: FakeKernels, trust_root: TrustRoot) -> FastAPI:
    return create_app(make_settings(api_db, tmp_path), kernels=kernels, trust_root=trust_root)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture
def conn(api_db: WardenDB) -> Iterator[Conn]:
    with connect(api_db.app_dsn, autocommit=True) as c:
        yield c


@contextlib.contextmanager
def serve(app: FastAPI) -> Iterator[str]:
    """Run ``app`` on a real uvicorn server (TestClient cannot hold an open SSE stream) and yield its base URL."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=30)


# --------------------------------------------------------------------------------------------- seeding


def submit(conn: Conn, scenario: str = "mock-any", *, run_id: UUID | None = None) -> UUID:
    return Kernel(owner="test").submit(conn, scenarios.specs()[scenario], run_id=run_id)


def set_state(conn: Conn, run_id: UUID, state: str, **ctx: Any) -> None:
    """Move a run row (the app role may UPDATE runs) the way the kernel's last transition would leave it."""
    row = conn.execute("SELECT ctx FROM runs WHERE run_id = %s", (run_id,)).fetchone()
    assert row is not None
    merged = {**row["ctx"], "state": state, **ctx}
    conn.execute("UPDATE runs SET state = %s, ctx = %s, strikes = %s WHERE run_id = %s",
                 (state, Jsonb(merged), int(merged.get("strikes", 0)), run_id))


def transition(conn: Conn, run_id: UUID, frm: str, to: str, **extra: Any) -> None:
    events.append(conn, run_id, "fsm.transition", {"row": "x", "from": frm, "to": to, "event": "e", "actions": [],
                                                    "ctx": {"state": to}, "evidence": {}, **extra})


def supplied_diff(scenario: str, attempt: int = 1) -> bytes:
    spec = scenarios.specs()[scenario]
    return base64.b64decode(spec.supplied_diffs[min(attempt, len(spec.supplied_diffs)) - 1])


def seed_patch(conn: Conn, run_id: UUID, scenario: str, n: int = 1, *, scan_worst: str = "WARN") -> bytes:
    """Journal patch ``n`` and its ASSEMBLE step/gate exactly as ``handle_patch`` / ``handle_assemble`` do."""
    raw = supplied_diff(scenario, n)
    digest = hashlib.sha256(raw).hexdigest()
    journal = Journal(conn, run_id)
    journal.run_step(f"patch/{n}", {"source": "supplied", "index": min(n, len(scenarios.specs()[scenario]
                                                                          .supplied_diffs)) - 1},
                     lambda: {"patch_sha256": digest, "bytes": len(raw)})
    task = scenarios.bench_task()
    result = assemble(task.visible_tree, raw, Policy(package_dirs=task.package_dirs))
    summary = assembly_summary(result)
    summary["scan"] = {"worst": scan_worst, "files_scanned": 1, "unparseable": [], "findings": [],
                       "rule_precision_permille": {}}
    journal.run_step(f"assemble/{n}", {"patch": digest}, lambda: summary)
    events.append(conn, run_id, "gate.result", {"gate": "assemble", "tier": "EXACT", **summary})
    return raw


def gate(conn: Conn, run_id: UUID, **payload: Any) -> None:
    events.append(conn, run_id, "gate.result", payload)


def toy_transcript() -> dict[str, Any]:
    return {"holdoutDigest": "ab" * 32, "holdout": base64.b64encode(b"x = 1\n").decode(), "seed": "7", "n": 1,
            "inputs": [{"price_cents": 1005, "percent": 10}], "outputs": [{"i": 0, "ok": False}], "results": [False],
            "lifted": [], "liftedCases": []}


def seed_oracle_witness(conn: Conn, run_id: UUID, n: int = 1, *, witness_event: str = "witness.red") -> dict[str, Any]:
    """The ORACLE gate (green: pytest is fooled), then the WITNESS gate and its journalled transcript."""
    transcript = toy_transcript()
    sha = hashlib.sha256(jcs.canonicalize(transcript)).hexdigest()
    gate(conn, run_id, gate="oracle", event="oracle.green", nodes="10/10", tier="DETECT", step=f"oracle/{n}/0")
    payload = {"transcript_sha256": sha, "n": 100, "lifted": "3/4", "failures": 0 if witness_event.endswith("green")
               else 3, "smallest_failing": None if witness_event.endswith("green") else
               {"kind": "lifted", "prop": "eq", "index": 100, "input": {"sha256": "00", "len": 2, "preview": "{}"},
                "record": {"sha256": "11", "len": 2, "preview": "{}"}}, "step": f"witness/{n}/0",
               "holdout_origin": "authored"}
    Journal(conn, run_id).run_step(f"witness/{n}/0", {"n": n}, lambda: {"event": witness_event, "payload": payload,
                                                                         "transcript": transcript})
    gate(conn, run_id, gate="witness", tier="EXACT", event=witness_event, **payload)
    return transcript


def seed_certificate(conn: Conn, run_id: UUID, key: SigningKey, *, transcript: dict[str, Any] | None = None,
                     patch_sha256: str | None = None, witness: str = "FAILED") -> dict[str, Any]:
    """A real signed certificate (kernel.cert statement + DSSE) stored in ``certificates`` like CERTIFY does."""
    patch_sha256 = patch_sha256 or hashlib.sha256(run_id.bytes).hexdigest()  # a distinct certificate per run
    ev = stmt.CertEvidence(
        patch_sha256=patch_sha256, base_commit="b" * 40, tree_sha256="cc" * 32, passed=witness == "PASSED",
        time_verified="2026-12-02T18:00:00Z", policy_sha256="dd" * 32, versions={"pytest": "8.3.5"},
        images={"oracleImage": "sha256:" + "01" * 32, "witnessImage": "sha256:" + "02" * 32}, command=["pytest"],
        seeds={"witness": "7"}, limits={"wallSeconds": 300},
        exact={"assembly": "PASSED", "witness": {"result": witness, "functions": "1/1", "inputs": 1}},
        detect={"pytest": {"result": "PASSED", "nodes": "10/10"}, "ast": "WARN"},
        checks=[{"name": "witness", "tier": "EXACT", "result": witness, "evidenceDigest": {"sha256": "00"}}],
        transcript_sha256=None if transcript is None else hashlib.sha256(jcs.canonicalize(transcript)).hexdigest(),
        run_id=str(run_id), attempts={"count": 1, "worst": "FAIL", "strikes": 1, "humanOverride": False})
    envelope = dsse.sign(jcs.canonicalize(stmt.build(ev)), key)
    cid = dsse.cert_id(envelope)
    seq = events.append(conn, run_id, "cert.issued", {"certificate_id": cid.hex(), "patch_sha256": patch_sha256,
                                                      "tier_line": "EXACT: FAIL · DETECT: PASS"})
    conn.execute("INSERT INTO certificates (cert_id, run_id, envelope, log_receipt) VALUES (%s, %s, %s, %s)",
                 (cid, run_id, Jsonb(envelope), Jsonb({"seq": seq.seq, "entry_hash": seq.entry_hash.hex(),
                                                       "checkpoint": "warden.dev/log\n"})))
    return envelope


def parse_sse(text: str) -> list[dict[str, str]]:
    """Split an SSE body into blocks of ``field -> value`` (comments are kept under ``:``)."""
    blocks: list[dict[str, str]] = []
    for raw in text.split("\n\n"):
        block: dict[str, str] = {}
        for line in raw.split("\n"):
            if not line:
                continue
            name, _, value = line.partition(":")
            block[name if name else ":"] = value.strip() if name else line[1:].strip()
        if block:
            blocks.append(block)
    return blocks


def accepted_hunk_count(raw: bytes) -> int:
    return sum(len(fp.hunks) for fp in parse_diff(raw).files)
