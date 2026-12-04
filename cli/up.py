"""``warden up``: one command to run the whole WARDEN product locally (Postgres schema, an API token, the API and
the console). ``scripts/stack.py`` is a thin shim over this module.

    warden up [--db warden] [--api-port 8000] [--web-port 3000] [--sandbox docker|e2b] [--no-web] [--dev]
              [--no-open]

What it does, in order:
1. loads ``.env`` through ``kernel.envfile`` (never prints secrets);
2. checks Postgres (``WARDEN_ADMIN_DSN``, default the local ``warden-pg`` container on port 54329; starts that
   container if it exists but is stopped), creates the database if missing and migrates it;
3. ensures an API token named ``local-console`` exists; a newly minted token is written to
   ``secrets/local_token`` (gitignored). The console link carries it in the URL *fragment*
   (``/#token=...``): the console stores it and strips it from the address bar, and a fragment is never sent to
   any server;
4. starts ``uvicorn api.app:app`` and ``next start`` (``next dev`` with ``--dev``; builds first when ``.next`` is
   missing, older than the console sources, or was built for another API address), waits for ``/api/health`` and
   the console, and prints the URLs;
5. opens the signed-in console link in the default browser, unless ``--no-open`` is passed or it runs unattended
   (``CI``, ``WARDEN_NO_OPEN=1``, or under pytest);
6. on Ctrl+C stops both and reaps warm-pool containers (``warden.pool``) so nothing is left running.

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
import webbrowser
from collections.abc import Mapping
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


WEB = ROOT / "web"
BUILD_STAMP = WEB / ".next" / "warden-api-base"  # the NEXT_PUBLIC_API_BASE a build was made for
WEB_SOURCES = ("app", "components", "lib", "package.json", "package-lock.json", "next.config.mjs",
               "tailwind.config.ts", "postcss.config.mjs", "tsconfig.json")


def _newest_mtime(paths: list[Path]) -> float:
    newest = 0.0
    for p in paths:
        if p.is_file():
            newest = max(newest, p.stat().st_mtime)
        elif p.is_dir():
            newest = max([newest, *(f.stat().st_mtime for f in p.rglob("*") if f.is_file())])
    return newest


def build_reason(web: Path, api_base: str) -> str | None:
    """Why the production console needs a (re)build, or None when ``.next`` is current. ``NEXT_PUBLIC_API_BASE``
    is inlined at build time, so a build made for another API address is as stale as one older than its sources."""
    build_id = web / ".next" / "BUILD_ID"
    if not build_id.exists():
        return "first run"
    stamp = web / ".next" / BUILD_STAMP.name
    baked = stamp.read_text(encoding="utf-8").strip() if stamp.exists() else None
    if baked is not None and baked != api_base:
        return f"it was built for {baked}"
    if _newest_mtime([web / n for n in WEB_SOURCES]) > build_id.stat().st_mtime:
        return "the console sources changed since the last build"
    return None


def should_open(no_open: bool, env: Mapping[str, str]) -> bool:
    """Open a browser only for a person at a terminal: never with --no-open, in CI or under pytest."""
    if no_open or env.get("WARDEN_NO_OPEN", "") not in ("", "0"):
        return False
    return not (env.get("CI") or env.get("PYTEST_CURRENT_TEST"))


def open_console(url: str) -> None:
    try:
        if webbrowser.open(url, new=2):
            log("opened the console in your default browser")
            return
    except webbrowser.Error:
        pass
    log("could not open a browser automatically; open the link above")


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
    ap.add_argument("--no-open", action="store_true", help="do not open the console in a browser")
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
            browser_api = f"http://localhost:{a.api_port}"
            web_env = {**os.environ, "NEXT_PUBLIC_API_BASE": browser_api, "PORT": str(a.web_port)}
            why = None if a.dev else build_reason(WEB, browser_api)
            if why:
                log(f"building the console ({why})")
                subprocess.run([npm, "run", "build"], cwd=WEB, env=web_env, check=True)
                BUILD_STAMP.write_text(browser_api, encoding="utf-8")
            web = subprocess.Popen([npm, "run", "dev" if a.dev else "start", "--", "-p", str(a.web_port)],
                                   cwd=WEB, env=web_env)
            if not wait_http(web_url, 180):
                raise SystemExit("[warden up] the console did not come up in 180 s")
        log(f"API      {api_base}/api/health   (opening {api_base}/ in a browser redirects to the console)")
        link = f"{web_url}/#token={token}" if token else web_url
        if not a.no_web:
            log(f"console  {link}")
            if token:
                log("         that link signs this browser in; the token stays in the URL fragment, never sent")
        if token:
            log(f"token    {token}   (for curl: Authorization: Bearer <token>)")
        if not a.no_web and should_open(a.no_open, os.environ):
            open_console(link)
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
