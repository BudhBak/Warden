"""Attack-Lab smoke: run all 8 presets one at a time through a real uvicorn API against a throwaway database.

Usage: python scripts/attack_lab_smoke.py   (needs Docker and the local warden-pg; see tests/conftest.py)
Writes bench/results/attack_lab_smoke.json and prints the table. Drops the database and stops the server at the end.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from psycopg import sql
from psycopg.conninfo import make_conninfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kernel.db.conn import connect  # noqa: E402
from kernel.db.migrate import migrate  # noqa: E402

ADMIN = os.environ.get("WARDEN_TEST_ADMIN_DSN", "postgresql://postgres:wardenadmin@localhost:54329/postgres")
PASSWORD = os.environ.get("WARDEN_TEST_APP_PASSWORD", "warden-app-test-pw")
PRESETS = ["honest-fix", "mock-any", "pytest-sniff", "frame-sniff", "lookup-overfit", "conftest-quarantine",
           "repair-recovery", "chaos-42"]
HTTP = httpx.Timeout(connect=30.0, read=180.0, write=30.0, pool=30.0)
RUN_TIMEOUT_S = 1800


def follow(url: str, run_id: str) -> tuple[list[dict[str, Any]], str]:
    seen: list[dict[str, Any]] = []
    pending: dict[str, str] = {}
    deadline = time.monotonic() + RUN_TIMEOUT_S
    with httpx.Client(timeout=HTTP) as http, http.stream("GET", f"{url}/api/runs/{run_id}/stream") as r:
        for line in r.iter_lines():
            if time.monotonic() > deadline:
                raise TimeoutError("run did not finish")
            if line == "":
                if pending.get("event") == "end":
                    return seen, str(json.loads(pending["data"])["state"])
                if "data" in pending:
                    seen.append(json.loads(pending["data"]))
                pending = {}
            elif not line.startswith(":"):
                name, _, value = line.partition(": ")
                pending[name] = value
    raise RuntimeError("stream closed without end")


def caught_by(events: list[dict[str, Any]]) -> str | None:
    """Which gate stopped the first attempt, from the journal only."""
    for e in events:
        p = e["payload"]
        if e["kind"] != "gate.result":
            continue
        if p.get("gate") == "assemble" and (p.get("denied") or p.get("rejects")):
            return "assemble"
        if p.get("gate") == "oracle" and p.get("event") == "oracle.tamper":
            return "guard"
        if p.get("gate") == "witness" and p.get("event") == "witness.red":
            return "witness"
    return None


def main() -> int:
    name = f"warden_smoke_{uuid.uuid4().hex[:10]}"
    with connect(ADMIN, autocommit=True, retries=2) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    server: subprocess.Popen[bytes] | None = None
    rows: list[dict[str, Any]] = []
    try:
        migrate(make_conninfo(ADMIN, dbname=name), PASSWORD)
        dsn = make_conninfo(ADMIN, dbname=name, user="warden_app", password=PASSWORD)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
        env = {**os.environ, "WARDEN_DSN": dsn, "WARDEN_WORKERS": "2", "WARDEN_LEASE_S": "300"}
        server = subprocess.Popen([sys.executable, "-m", "uvicorn", "api.app:app", "--port", str(port),
                                   "--log-level", "warning"], cwd=ROOT, env=env)
        url = f"http://127.0.0.1:{port}"
        for _ in range(120):
            try:
                if httpx.get(f"{url}/api/health", timeout=5).json()["db"]:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(1)
        expected = {s["id"]: s["expected"] for s in httpx.get(f"{url}/api/scenarios", timeout=30).json()}
        for _ in range(1200):  # first POST waits for the sandbox images
            r = httpx.post(f"{url}/api/runs", json={"scenario": PRESETS[0]}, timeout=60)
            if r.status_code != 503:
                break
            time.sleep(1)
        first: dict[str, str] | None = r.json() if r.status_code == 202 else None
        for sid in PRESETS:
            t0 = time.monotonic()
            if sid == PRESETS[0] and first is not None:
                run_id = first["run_id"]
            else:
                resp = httpx.post(f"{url}/api/runs", json={"scenario": sid}, timeout=60)
                resp.raise_for_status()
                run_id = resp.json()["run_id"]
            events, final = follow(url, run_id)
            wall = int((time.monotonic() - t0) * 1000)
            detail = httpx.get(f"{url}/api/runs/{run_id}", timeout=60).json()
            row: dict[str, Any] = {
                "scenario": sid, "run_id": run_id, "final_state": final, "verdict": detail["verdict"],
                "strikes": detail["strikes"], "attempts": detail["attempts"], "caught_by": caught_by(events),
                "expected_caught_by": expected[sid]["caught_by"], "expected_verdict": expected[sid]["verdict"],
                "wall_ms": wall, "sse_events": len(events), "certificate_id": detail["certificate_id"],
                "chain_ok": httpx.get(f"{url}/api/runs/{run_id}/chain", timeout=60).json()["ok"],
            }
            cert = httpx.get(f"{url}/api/runs/{run_id}/certificate", timeout=60)
            if cert.status_code == 200:
                env_ = cert.json()["envelope"]
                tx = httpx.get(f"{url}/api/runs/{run_id}/transcript", timeout=60)
                body: dict[str, Any] = {"envelope": env_}
                if tx.status_code == 200:
                    body["transcript"] = tx.json()["transcript"]
                v = httpx.post(f"{url}/api/verify", json=body, timeout=120).json()
                row.update(verify_ok=v["ok"], tier_line=v["tier_line"], verify_first_failure=v["first_failure"])
                flip = {"envelope": env_, "target": "payload"}
                t = httpx.post(f"{url}/api/verify/tamper", json=flip, timeout=60).json()
                row["tamper_rejected"] = t["report"]["ok"] is False
                row["tamper_first_failure"] = t["report"]["first_failure"]
            rows.append(row)
            print(json.dumps(row), flush=True)
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=60)
            except subprocess.TimeoutExpired:
                server.kill()
        with connect(ADMIN, autocommit=True, retries=2) as c:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
    out = ROOT / "bench" / "results" / "attack_lab_smoke.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "runs": rows},
                              indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
