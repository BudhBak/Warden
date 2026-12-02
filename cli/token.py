"""``warden token``: manage API bearer tokens (docs/M5_PLAN.md §3.1).

    warden token create --name NAME    # prints the token once; only its sha256 is stored
    warden token list
    warden token revoke NAME

The DSN comes from ``WARDEN_DSN`` (``.env`` is loaded through ``kernel.envfile``).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from kernel import auth, envfile
from kernel.db.conn import connect

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="warden token")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--name", required=True)
    sub.add_parser("list")
    r = sub.add_parser("revoke")
    r.add_argument("name")
    a = ap.parse_args(argv)
    envfile.load(ROOT / ".env")
    dsn = os.environ.get("WARDEN_DSN") or os.environ.get("WARDEN_DATABASE_URL")
    if not dsn:
        print("warden token: WARDEN_DSN is not set", file=sys.stderr)
        return 3
    try:
        with connect(dsn, autocommit=True) as conn:
            if a.cmd == "create":
                token, info = auth.create(conn, a.name)
                print(json.dumps({**info.to_json(), "token": token}, indent=1))
                print("store this token now: it is not shown again", file=sys.stderr)
            elif a.cmd == "list":
                print(json.dumps([t.to_json() for t in auth.list_tokens(conn)], indent=1))
            else:
                print(json.dumps(auth.revoke(conn, a.name).to_json(), indent=1))
    except auth.TokenError as exc:
        print(f"warden token: {exc}", file=sys.stderr)
        return 1
    return 0
