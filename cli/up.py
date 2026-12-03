"""``warden up``: one command to run the whole WARDEN product locally (Postgres schema, an API token, the API and
the console). ``scripts/stack.py`` is a thin shim over this module.

    warden up [--db warden] [--api-port 8000] [--web-port 3000] [--sandbox docker|e2b] [--no-web] [--dev]

What it does, in order:
1. loads ``.env`` through ``kernel.envfile`` (never prints secrets);
2. checks Postgres (``WARDEN_ADMIN_DSN``, default the local ``warden-pg`` container on port 54329; starts that
   container if it exists but is stopped), creates the database if missing and migrates it;
3. ensures an API token named ``local-console`` exists; a newly minted token is written to
   ``secrets/local_token`` (gitignored). The console link carries it in the URL *fragment*
   (``/#token=...``): the console stores it and strips it from the address bar, and a fragment is never sent to
   any server;
4. starts ``uvicorn api.app:app`` and ``next start`` (``next dev`` with ``--dev``; builds first if ``.next`` is
   missing), waits for ``/api/health`` and the console, and prints the URLs;
5. on Ctrl+C stops both and reaps warm-pool containers (``warden.pool``) so nothing is left running.

``warden_app`` is a cluster-global role and ``migrate`` sets its password, so the local stack uses the same password
as the test fixtures (``WARDEN_TEST_APP_PASSWORD``, default ``warden-app-test-pw``) unless ``WARDEN_APP_PASSWORD`` is
set: a test run against the same cluster must not lock the running API out. Production uses its own cluster.
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from psycopg import sql
from psycopg.conninfo import make_conninfo

from kernel import auth, envfile
from kernel.db.conn import connect
from kernel.db.migrate import migrate

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_ADMIN_DSN = "postgresql://postgres:wardenadmin@localhost:54329/postgres"
TOKEN_NAME = "local-console"  # noqa: S105 -- a token *name*, not a secret
TOKEN_FILE = ROOT / "secrets" / "local_token"


def log(msg: str) -> None:
    print(f"[warden up] {msg}", flush=True)


def _pg_ok(admin: str) -> bool:
    try:
        with connect(admin, autocommit=True, retries=0, connect_timeout=3) as c:
            c.execute("SELECT 1")
    except Exception:  # any failure (refused, auth, timeout) reads as "not ready"
        return False
    return True


def ensure_postgres(admin: str) -> None:
    if _pg_ok(admin):
        return
    if shutil.which("docker"):
        log("Postgres unreachable; starting the warden-pg container")
        subprocess.run(["docker", "start", "warden-pg"], capture_output=True, check=False, timeout=60)
    for _ in range(30):
        if _pg_ok(admin):
            return
        time.sleep(1)
    raise SystemExit("[warden up] Postgres is not reachable at WARDEN_ADMIN_DSN")


def ensure_db(admin: str, name: str, app_password: str) -> str:
    with connect(admin, autocommit=True) as c:
        if c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone() is None:
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
            log(f"created database {name}")
    migrate(make_conninfo(admin, dbname=name), app_password)
    return make_conninfo(admin, dbname=name, user="warden_app", password=app_password)


def ensure_token(app_dsn: str) -> str | None:
    with connect(app_dsn, autocommit=True) as c:
        if any(t.name == TOKEN_NAME and t.active for t in auth.list_tokens(c)):
            if TOKEN_FILE.exists():
                return TOKEN_FILE.read_text(encoding="utf-8").strip()
            log(f"token {TOKEN_NAME!r} exists but secrets/local_token is missing; "
                f"revoke it with `warden token revoke {TOKEN_NAME}` to mint a new one")
            return None
        if any(t.name == TOKEN_NAME for t in auth.list_tokens(c)):
            raise SystemExit(f"[warden up] token {TOKEN_NAME!r} is revoked; pick another name or a fresh database")
        token, _ = auth.create(c, TOKEN_NAME)
    TOKEN_FILE.parent.mkdir(exist_ok=True)
    TOKEN_FILE.write_text(token + "\n", encoding="utf-8")
    log(f"minted API token {TOKEN_NAME!r} (saved to secrets/local_token, gitignored)")
    return token


def wait_http(url: str, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:  # noqa: S310 -- fixed local URL
                if r.status < 500:
                    return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(1)
    return False


def stop(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False)
    else:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


def reap_pool() -> None:
    if os.environ.get("WARDEN_SANDBOX", "docker") != "docker" or not shutil.which("docker"):
        return
    from kernel.sandboxes.docker_local import DockerProvider

    gone = DockerProvider().sweep_pool(0)
    if gone:
        log(f"reaped {len(gone)} warm-pool containers")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="warden up", description="Run the WARDEN API and console locally.")
    ap.add_argument("--db", default="warden")
    ap.add_argument("--api-port", type=int, default=8000)
    ap.add_argument("--web-port", type=int, default=3000)
    ap.add_argument("--sandbox", choices=["docker", "e2b"], default=None)
    ap.add_argument("--no-web", action="store_true")
    ap.add_argument("--dev", action="store_true", help="next dev instead of a production build")
    a = ap.parse_args(argv)
    envfile.load(ROOT / ".env")
    if a.sandbox:
        os.environ["WARDEN_SANDBOX"] = a.sandbox
    admin = os.environ.get("WARDEN_ADMIN_DSN", DEFAULT_ADMIN_DSN)
    app_pw = (os.environ.get("WARDEN_APP_PASSWORD") or os.environ.get("WARDEN_TEST_APP_PASSWORD")
              or "warden-app-test-pw")
    ensure_postgres(admin)
    app_dsn = ensure_db(admin, a.db, app_pw)
    token = ensure_token(app_dsn)

    api_base = f"http://127.0.0.1:{a.api_port}"
    web_url = f"http://localhost:{a.web_port}"
    env = {**os.environ, "WARDEN_DSN": app_dsn, "WARDEN_WEB_ORIGIN": web_url,
           "WARDEN_AUTH": os.environ.get("WARDEN_AUTH", "token"),
           # privacy default: the Claude CLI attaches the account email to model context; opt in with =1
           "WARDEN_CLAUDE_CLI": os.environ.get("WARDEN_CLAUDE_CLI", "0")}
    api: subprocess.Popen[bytes] | None = None
    web: subprocess.Popen[bytes] | None = None
    try:
        log(f"starting API on {api_base} (sandbox={env.get('WARDEN_SANDBOX', 'docker')})")
        api = subprocess.Popen([sys.executable, "-m", "uvicorn", "api.app:app", "--host", "127.0.0.1",
                                "--port", str(a.api_port)], cwd=ROOT, env=env)
        if not wait_http(f"{api_base}/api/health", 120):
            raise SystemExit("[warden up] the API did not become healthy in 120 s")
        if not a.no_web:
            npm = shutil.which("npm") or "npm"
            web_env = {**os.environ, "NEXT_PUBLIC_API_BASE": f"http://localhost:{a.api_port}",
                       "PORT": str(a.web_port)}
            if not a.dev and not (ROOT / "web" / ".next" / "BUILD_ID").exists():
                log("building the console (first run)")
                subprocess.run([npm, "run", "build"], cwd=ROOT / "web", env=web_env, check=True)
            web = subprocess.Popen([npm, "run", "dev" if a.dev else "start", "--", "-p", str(a.web_port)],
                                   cwd=ROOT / "web", env=web_env)
            if not wait_http(web_url, 180):
                raise SystemExit("[warden up] the console did not come up in 180 s")
        log(f"API      {api_base}/api/health")
        if not a.no_web:
            log(f"console  {web_url}")
        if token:
            if not a.no_web:
                log(f"open     {web_url}/#token={token}   (signs this browser in; the token stays in the fragment)")
            log(f"token    {token}   (for curl: Authorization: Bearer <token>)")
        log("Ctrl+C to stop")
        while api.poll() is None and (web is None or web.poll() is None):
            time.sleep(1)
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        stop(web)
        stop(api)
        reap_pool()


if __name__ == "__main__":
    raise SystemExit(main())
