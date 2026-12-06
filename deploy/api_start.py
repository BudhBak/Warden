"""Entrypoint of the free-tier API image (Render Free web service + Neon Free Postgres + E2B Firecracker sandboxes).

The service has no persistent disk and may be stopped at any time (Render spins free services down after 15 idle
minutes), so it keeps no local state at all:

* **Database**: ``DATABASE_URL`` is the Neon owner role's connection string (the role Neon creates with the project;
  it may create roles, which ``kernel.db.migrate`` needs for ``warden_owner`` / ``warden_app``). A ``-pooler`` host is
  rewritten to the direct endpoint: migrations and psycopg's prepared statements must not go through PgBouncer.
  The schema migration is idempotent and runs on every boot; the kernel then connects as ``warden_app`` only.
* **Secrets from one value**: ``WARDEN_SIGNING_SECRET`` (Render generates it) deterministically yields the Ed25519
  signing seed and ``warden_app``'s password, through domain-separated SHA-256. Every boot therefore signs with the same
  key, so the published trust root never changes, and no seed is ever written to disk or printed (only the key id).
* **Sandboxes**: ``E2B_API_KEY``; every phase runs in its own E2B Firecracker microVM, so no agent code runs here
  and no Docker daemon is needed (Render forbids privileged containers).

The process then ``exec``s uvicorn so it is the container's only Python process (memory budget: 512 MB).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sys
from urllib.parse import quote, urlsplit, urlunsplit

APP = "/app"
SEED_LABEL = b"warden-signing-seed/v1\x00"
APP_PW_LABEL = b"warden-app-password/v1\x00"


def log(msg: str) -> None:
    print(f"[warden-api] {msg}", flush=True)


def direct(url: str) -> str:
    """Neon's pooled host ``ep-x-pooler.region...`` -> the direct host ``ep-x.region...``; other hosts unchanged."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if "-pooler." in host:
        netloc = parts.netloc.replace(host, host.replace("-pooler.", ".", 1), 1)
        parts = parts._replace(netloc=netloc)
    return urlunsplit(parts)


def as_user(url: str, user: str, password: str) -> str:
    parts = urlsplit(url)
    host = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit(parts._replace(netloc=f"{quote(user, safe='')}:{quote(password, safe='')}@{host}"))


def main() -> None:
    secret = os.environ.pop("WARDEN_SIGNING_SECRET", "")
    db = os.environ.pop("DATABASE_URL", "") or os.environ.get("WARDEN_ADMIN_DATABASE_URL", "")
    missing = [n for n, v in (("WARDEN_SIGNING_SECRET", secret or os.environ.get("WARDEN_SIGNING_SEED")),
                              ("DATABASE_URL", db), ("E2B_API_KEY", os.environ.get("E2B_API_KEY"))) if not v]
    if missing:
        sys.exit(f"[warden-api] missing required environment variables: {', '.join(missing)}")

    if not os.environ.get("WARDEN_SIGNING_SEED"):
        os.environ["WARDEN_SIGNING_SEED"] = hashlib.sha256(SEED_LABEL + secret.encode()).hexdigest()
    app_pw = hmac.new((secret or os.environ["WARDEN_SIGNING_SEED"]).encode(), APP_PW_LABEL, "sha256").hexdigest()

    sys.path.insert(0, APP)
    from kernel.cert.keys import load_signing_key
    from kernel.db.migrate import migrate

    log(f"trust root keyid {load_signing_key().trust_root().keyid}")
    admin = direct(db)
    migrate(admin, app_pw)
    log("schema migrated")

    os.environ.pop("WARDEN_ADMIN_DATABASE_URL", None)  # the owner DSN never reaches the server process
    os.environ.update({
        "WARDEN_DSN": as_user(admin, "warden_app", app_pw),
        "WARDEN_SANDBOX": os.environ.get("WARDEN_SANDBOX", "e2b"),
        "WARDEN_AUTH": os.environ.get("WARDEN_AUTH", "off"),
        "WARDEN_TRUST_PROXY": "1",
        "WARDEN_WORKERS": os.environ.get("WARDEN_WORKERS", "2"),
        "WARDEN_NO_OPEN": "1",
    })
    port = os.environ.get("PORT", "10000")
    log(f"starting the API on :{port} (console origin {os.environ.get('WARDEN_WEB_ORIGIN', 'unset')})")
    os.chdir(APP)
    # all interfaces: the platform's router is the only thing that can reach the container. No --proxy-headers:
    # uvicorn would take the caller-controlled leftmost X-Forwarded-For entry as the client;
    # api.security.client_key resolves the client from the rightmost public hop instead (WARDEN_TRUST_PROXY=1)
    os.execvp(sys.executable, [sys.executable, "-m", "uvicorn", "api.app:app",  # noqa: S606 -- fixed argv
                               "--host", "0.0.0.0", "--port", port,  # noqa: S104
                               "--no-access-log", "--timeout-graceful-shutdown", "20"])


if __name__ == "__main__":
    main()
