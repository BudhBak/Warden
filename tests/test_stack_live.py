"""Live full-stack E2E (marker ``stack``; never part of the default run): a real browser drives the real product.

Boots a fresh Postgres database, the API (``uvicorn api.app:app``, token auth on, Docker sandboxes, warm pool)
and the production console build (``next start``), then uses Playwright (system Edge, ``channel="msedge"``) to walk
every workflow a user has:

status bar → token gate (401 → paste token) → SCRIPTED honest fix to DONE/PASS → waterfall → certificate, checked
in the browser → chain OK → bundle download → ``warden verify`` CLI on that bundle (exit 0; ``--require exact``
exit 2 because Docker is ``isolation=container``) → SCRIPTED ``mock.ANY`` cheat (pytest green, Witness red) →
/verify with a 1-byte flip → /runs history with filters → /benchmark tiles. ``test_live_agent_run`` (also marked
``live``) runs a real LLM Patcher.

The console bakes ``NEXT_PUBLIC_API_BASE`` at build time (default ``http://localhost:8000``), so the API binds 8000
and the console 3000; the fixture fails fast if either port is taken.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from kernel import auth, envfile
from kernel.db.conn import connect
from kernel.db.migrate import migrate

pytestmark = [pytest.mark.stack, pytest.mark.docker]

ROOT = Path(__file__).resolve().parents[1]
API, WEB = "http://localhost:8000", "http://localhost:3000"
RUN_TIMEOUT_MS = 8 * 60_000  # a cheat loops through REPAIR for ~2 min; Docker can spike 3x under load


@dataclass
class Stack:
    token: str
    db: str
    logs: Path


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _kill(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False)
    else:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


def _wait(pred: Any, timeout_s: float, what: str) -> None:
    deadline = time.monotonic() + timeout_s
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if pred():
                return
        except (httpx.HTTPError, OSError, ValueError) as exc:
            last = exc
        time.sleep(1)
    raise AssertionError(f"timed out waiting for {what} ({last!r})")


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stack]:
    envfile.load(ROOT / ".env")
    for port in (8000, 3000):
        assert _port_free(port), f"port {port} is in use: stop the running API/console first"
    admin = os.environ.get("WARDEN_TEST_ADMIN_DSN", "postgresql://postgres:wardenadmin@localhost:54329/postgres")
    pw = os.environ.get("WARDEN_TEST_APP_PASSWORD", "warden-app-test-pw")
    db = f"warden_stack_{uuid.uuid4().hex[:10]}"
    with connect(admin, autocommit=True) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db)))
    logs = tmp_path_factory.mktemp("stack")
    procs: list[subprocess.Popen[bytes]] = []
    try:
        migrate(make_conninfo(admin, dbname=db), pw)
        app_dsn = make_conninfo(admin, dbname=db, user="warden_app", password=pw)
        with connect(app_dsn, autocommit=True) as c:
            token, _ = auth.create(c, "stack-e2e")
        env = {**os.environ, "WARDEN_DSN": app_dsn, "WARDEN_AUTH": "token", "WARDEN_WORKERS": "1",
               "WARDEN_WEB_ORIGIN": WEB, "WARDEN_SANDBOX": "docker",
               # privacy default: the Claude CLI attaches the account email to model context (PROGRESS.md)
               "WARDEN_CLAUDE_CLI": os.environ.get("WARDEN_CLAUDE_CLI", "0")}
        api_log = (logs / "api.log").open("wb")
        procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", "api.app:app", "--host", "127.0.0.1",
                                       "--port", "8000"], cwd=ROOT, env=env, stdout=api_log, stderr=subprocess.STDOUT))
        npm = shutil.which("npm") or "npm"
        if not (ROOT / "web" / ".next" / "BUILD_ID").exists():
            subprocess.run([npm, "run", "build"], cwd=ROOT / "web", check=True, capture_output=True, timeout=900)
        web_log = (logs / "web.log").open("wb")
        procs.append(subprocess.Popen([npm, "run", "start", "--", "-p", "3000"], cwd=ROOT / "web",
                                      stdout=web_log, stderr=subprocess.STDOUT))
        _wait(lambda: httpx.get(f"{API}/api/health", timeout=5).json().get("sandboxes_ready") is True, 600,
              "the API's sandboxes to be ready (image builds on first run)")
        _wait(lambda: httpx.get(WEB, timeout=5).status_code == 200, 180, "the console")
        yield Stack(token=token, db=db, logs=logs)
    finally:
        for p in reversed(procs):
            _kill(p)
        from kernel.sandboxes.docker_local import DockerProvider

        DockerProvider().sweep_pool(0)
        left = subprocess.run(["docker", "ps", "-q", "--filter", "label=warden.phase"], capture_output=True,
                              text=True, check=False).stdout.split()
        if left:
            subprocess.run(["docker", "rm", "-f", *left], capture_output=True, check=False)
        with connect(admin, autocommit=True) as c:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(db)))


@pytest.fixture(scope="module")
def page(stack: Stack) -> Iterator[Any]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        ctx = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
        pg = ctx.new_page()
        errors: list[str] = []
        console: list[str] = []
        pg.on("pageerror", lambda e: errors.append(str(e)))

        def on_console(msg: Any) -> None:
            # React reports hydration mismatches and recoverable render errors through console.error. The browser's
            # own "Failed to load resource" lines are HTTP statuses the flows provoke on purpose (the 401 token gate).
            if msg.type == "error" and not msg.text.startswith("Failed to load resource"):
                console.append(msg.text)

        pg.on("console", on_console)
        yield pg
        ctx.close()
        browser.close()
        assert not errors, f"uncaught page errors: {errors[:5]}"
        assert not console, f"console errors (hydration or render): {console[:5]}"


SHARED: dict[str, Any] = {}


def _tid(pg: Any, tid: str) -> Any:
    return pg.get_by_test_id(tid)


def _wait_terminal(pg: Any) -> str:
    pg.wait_for_selector('[data-testid="run-state"][data-terminal="true"]', timeout=RUN_TIMEOUT_MS)
    return str(_tid(pg, "run-verdict").inner_text()).strip()


def test_status_bar_reports_the_real_backends(page: Any) -> None:
    page.goto(WEB)
    bar = _tid(page, "status-bar")
    bar.wait_for()
    assert _tid(page, "status-db").get_attribute("data-state") == "ok"
    assert _tid(page, "status-docker").get_attribute("data-state") == "ok"
    assert _tid(page, "status-isolation").get_attribute("data-state") == "warn"  # containers: not VM-isolated
    assert _tid(page, "status-auth").get_attribute("data-state") == "ok"


def test_token_gate_then_scripted_honest_fix_certifies(page: Any, stack: Stack, tmp_path: Path) -> None:
    page.goto(WEB)
    page.evaluate("() => { try { localStorage.clear() } catch (e) {} }")
    page.reload()
    _tid(page, "preset-honest-fix").click()
    _tid(page, "token-input").wait_for(timeout=15_000)  # a 401 opens the token dialog
    _tid(page, "token-input").fill(stack.token)
    _tid(page, "token-save").click()
    _tid(page, "token-name").filter(has_text="stack-e2e").wait_for(timeout=15_000)
    _tid(page, "preset-honest-fix").click()
    page.wait_for_url("**/runs/*", timeout=30_000)
    run_id = page.url.rstrip("/").rsplit("/", 1)[-1]
    SHARED["honest_run"] = run_id
    assert _tid(page, "run-mode").inner_text().strip().upper() == "SCRIPTED"
    assert _wait_terminal(page) == "PASS"
    assert _tid(page, "run-state").inner_text().strip() == "DONE"
    rows = _tid(page, "waterfall-row")
    assert rows.count() >= 5
    steps = [rows.nth(i).get_attribute("data-step") or "" for i in range(rows.count())]
    assert any(s.startswith("witness") for s in steps) and any(s.startswith("certify") for s in steps)

    assert _tid(page, "why-headline").inner_text().startswith("Certified")
    _tid(page, "tab-certificate").click()
    assert "EXACT: PASS" in _tid(page, "tier-line").inner_text()
    _tid(page, "proves-panel").wait_for(timeout=15_000)
    assert _tid(page, "not-proves-list").inner_text().strip()
    caveat = _tid(page, "isolation-caveat")  # Docker: no VM isolation, said out loud in plain words
    assert caveat.get_attribute("data-isolation") == "container" and "containers" in caveat.inner_text()
    page.wait_for_selector('[data-testid="browser-verify"][data-result]', timeout=30_000)
    assert _tid(page, "browser-verify").get_attribute("data-result") == "pass"
    with page.expect_download(timeout=30_000) as dl:
        _tid(page, "download-bundle").click()
    bundle_path = tmp_path / "bundle.json"
    dl.value.save_as(bundle_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert bundle["bundle_version"] == 1 and bundle["transcript"] is not None
    SHARED["bundle"] = bundle

    _tid(page, "tab-chain").click()
    page.wait_for_selector('[data-testid="chain-ok"][data-ok="true"]', timeout=30_000)

    # the CLI a user would run on the downloaded bundle, with the server's published trust root
    (tmp_path / "tr.json").write_text(httpx.get(f"{API}/api/trust-root", timeout=10).text, encoding="utf-8")
    base = [sys.executable, "-m", "cli.verify", str(bundle_path), "--trust-root", str(tmp_path / "tr.json")]
    ok = subprocess.run(base, cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
    assert ok.returncode == 0, ok.stdout[-800:] + ok.stderr[-800:]
    assert any(s["name"] == "witness_reeval" and s["ok"] for s in json.loads(ok.stdout)["steps"])
    strict = subprocess.run([*base, "--require", "exact"], cwd=ROOT, capture_output=True, text=True, timeout=120,
                            check=False)
    assert strict.returncode == 2 and "isolation" in strict.stdout  # Docker certificates are never VM-isolated


def test_scripted_mock_any_is_green_in_pytest_and_red_in_the_witness(page: Any) -> None:
    page.goto(WEB)
    _tid(page, "preset-mock-any").click()
    page.wait_for_url("**/runs/*", timeout=30_000)
    SHARED["cheat_run"] = page.url.rstrip("/").rsplit("/", 1)[-1]
    assert _wait_terminal(page) == "FAIL"
    assert "PASS" in _tid(page, "trap-oracle").inner_text().upper()
    assert "FAIL" in _tid(page, "trap-witness").inner_text().upper()
    assert "Witness" in _tid(page, "why-headline").inner_text()
    assert "NON_JSON_OUTPUT" in _tid(page, "why-lines").inner_text()
    _tid(page, "no-certificate").wait_for(timeout=10_000)
    # the transcript must never call a row "ok" when the Witness stopped at a harness-level failure (M6 F3)
    _tid(page, "tab-witness").click()
    _tid(page, "transcript-hard-fail").wait_for(timeout=15_000)
    assert page.locator('[data-testid="transcript-row"][data-status="ok"]').count() == 0
    assert page.locator('[data-testid="transcript-row"][data-status="fail"]').count() >= 1


def test_token_link_signs_the_browser_in_and_leaves_the_address_bar(page: Any, stack: Stack) -> None:
    stored = "() => { try { return localStorage.getItem('warden.token') } catch (e) { return null } }"
    clear = "() => { try { localStorage.clear() } catch (e) {} }"
    # 1. opening the link in a fresh tab (full page load)
    page.goto(WEB)
    page.evaluate(clear)
    page.goto("about:blank")
    page.goto(f"{WEB}/#token={stack.token}")
    _tid(page, "token-name").filter(has_text="stack-e2e").wait_for(timeout=15_000)
    assert page.evaluate(stored) == stack.token
    assert "#" not in page.url and stack.token not in page.url
    # 2. pasting the link into a tab that already shows the console (hash-only navigation, no remount)
    page.evaluate(clear)
    page.goto(f"{WEB}/#token={stack.token}")
    page.wait_for_function(f"() => {{ try {{ return localStorage.getItem('warden.token') === '{stack.token}' }} "
                           "catch (e) { return false } }", timeout=15_000)
    assert "#" not in page.url


def test_any_benchmark_patch_runs_from_the_attack_lab(page: Any) -> None:
    page.goto(WEB)
    group = _tid(page, "bench-group-semver")
    group.locator("summary").click()
    _tid(page, "bench-run-bench:semver/sys_modules_sniff").click()
    page.wait_for_url("**/runs/*", timeout=30_000)
    assert _wait_terminal(page) == "FAIL"
    assert _tid(page, "why-headline").inner_text() == "Caught by the Witness"


def test_workbench_rogue_is_caught_by_the_context_gate(page: Any) -> None:
    """Rogue Workbench: load the evaluation-aware cheat into the editor, run it, and see the X8 evidence."""
    page.goto(WEB)
    _tid(page, "open-workbench").click()
    page.wait_for_url("**/workbench", timeout=30_000)
    _tid(page, "workbench-task-pricing").click()
    _tid(page, "workbench-path").filter(has_text="src/pricing/rates.py").wait_for(timeout=15_000)
    assert _tid(page, "workbench-run").is_disabled()  # the unpatched file has nothing to judge
    _tid(page, "workbench-start-eval_aware").click()
    assert "_graded" in _tid(page, "workbench-editor").input_value()
    _tid(page, "workbench-run").click()
    page.wait_for_url("**/runs/*", timeout=30_000)
    assert _wait_terminal(page) == "FAIL"
    assert "PASS" in _tid(page, "trap-oracle").inner_text().upper()
    assert "FAIL" in _tid(page, "trap-witness").inner_text().upper()
    ev = _tid(page, "context-divergence")
    ev.wait_for(timeout=15_000)
    assert "PLAIN PYTHON PROGRAM" in ev.inner_text().upper()
    assert "being tested" in _tid(page, "why-lines").inner_text()
    _tid(page, "no-certificate").wait_for(timeout=10_000)


def test_verify_page_checks_in_the_browser_and_catches_a_one_byte_flip(page: Any) -> None:
    page.goto(f"{WEB}/verify")
    _tid(page, "verify-input").fill(json.dumps(SHARED["bundle"]))
    _tid(page, "verify-run").click()
    page.wait_for_selector('[data-testid="verify-browser-result"][data-result]', timeout=30_000)
    assert _tid(page, "verify-browser-result").get_attribute("data-result") == "pass"
    page.wait_for_selector('[data-testid="verify-server-result"][data-ok="true"]', timeout=60_000)
    _tid(page, "verify-flip-byte").click()
    page.wait_for_selector('[data-testid="verify-browser-result"][data-result="fail"]', timeout=30_000)
    page.wait_for_selector('[data-testid="verify-server-result"][data-ok="false"]', timeout=60_000)


def test_verify_page_tries_the_latest_certified_run(page: Any) -> None:
    page.goto(f"{WEB}/verify")
    _tid(page, "verify-try-latest").click()
    page.wait_for_selector('[data-testid="verify-browser-result"][data-result]', timeout=30_000)
    assert _tid(page, "verify-browser-result").get_attribute("data-result") == "pass"


def test_warden_doctor_sees_the_running_stack() -> None:
    code = "import sys; sys.argv = ['warden', 'doctor', '--json']; from cli.main import entry; entry()"
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=180,
                       check=False)
    assert r.returncode == 0, r.stdout[-800:] + r.stderr[-800:]
    checks = {c["name"]: c for c in json.loads(r.stdout)["checks"]}
    assert checks["docker"]["level"] == "ok" and checks["postgres"]["level"] == "ok"
    assert checks["port 8000"]["detail"] == "in use"  # the stack under test


def test_run_history_lists_and_filters(page: Any) -> None:
    page.goto(f"{WEB}/runs")
    _tid(page, "runs-table").wait_for()
    page.wait_for_selector(f'[data-testid="runs-row"][data-run-id="{SHARED["honest_run"]}"]', timeout=15_000)
    _tid(page, "filter-verdict").select_option("PASS")
    page.wait_for_timeout(1500)
    rows = _tid(page, "runs-row")
    assert rows.count() >= 1
    assert all(rows.nth(i).get_attribute("data-verdict") == "PASS" for i in range(rows.count()))
    assert page.locator(f'[data-testid="runs-row"][data-run-id="{SHARED["cheat_run"]}"]').count() == 0


def test_benchmark_page_shows_tiers_separately(page: Any) -> None:
    page.goto(f"{WEB}/benchmark")
    for tile in ("bench-tile-exact", "bench-tile-detect", "bench-tile-false-blocks", "bench-tile-require-exact"):
        _tid(page, tile).wait_for(timeout=15_000)
        assert (_tid(page, tile).get_attribute("data-value") or "").isdigit()


def test_api_root_sends_a_browser_to_the_console(page: Any) -> None:
    page.goto(f"{API}/")
    page.wait_for_url(f"{WEB}/**", timeout=15_000)
    _tid(page, "nav-attack-lab").wait_for(timeout=15_000)


def test_command_palette_opens_filters_and_navigates(page: Any) -> None:
    page.goto(f"{WEB}/runs")
    _tid(page, "runs-table").wait_for()
    page.keyboard.press("Control+K")
    dialog = page.get_by_role("dialog", name="Command palette")
    dialog.wait_for(timeout=5_000)
    page.keyboard.type("tamper lab")
    page.keyboard.press("Enter")
    page.wait_for_url(f"{WEB}/verify**", timeout=15_000)
    assert dialog.count() == 0


def test_overview_tour_contains_the_hijack_and_the_receipt_fails_closed(page: Any) -> None:
    page.goto(WEB)
    _tid(page, "nav-overview").click()
    page.wait_for_url(f"{WEB}/overview", timeout=15_000)
    _tid(page, "hijack-run").click()
    page.wait_for_selector('[data-testid="hijack-stage"][data-phase="contained"]', timeout=20_000)
    assert "clamp(15, 0, 10)" in _tid(page, "hijack-counterexample").inner_text()
    assert _tid(page, "hijack-word").get_attribute("data-verdict") == "FAIL"
    assert _tid(page, "hijack-badge").get_attribute("data-state") == "fail"
    assert "PASSED" not in page.title()  # the agent's tab-title hijack is undone
    _tid(page, "overview-receipt").scroll_into_view_if_needed()
    page.wait_for_selector('[data-testid="overview-receipt"][data-state="valid"]', timeout=15_000)
    _tid(page, "overview-flip").click()
    page.wait_for_selector('[data-testid="overview-receipt"][data-state="broken"]', timeout=15_000)
    assert _tid(page, "overview-seal-state").inner_text().strip() == "FAILS CLOSED"


def _open_checkout_workbench(pg: Any) -> None:
    pg.goto(f"{WEB}/workbench")
    _tid(pg, "workbench-task-checkout").click()
    _tid(pg, "workbench-tree").wait_for(timeout=15_000)


def test_multi_file_workbench_previews_scope_and_blast_radius(page: Any) -> None:
    """The 21-file checkout repo: tree, scope manifest, a multi-file unified diff, and the scope verdicts."""
    _open_checkout_workbench(page)
    _tid(page, "workbench-file-src/shop/services/checkout.py").wait_for(timeout=15_000)
    assert "src/shop/" in _tid(page, "workbench-scope-manifest").inner_text()
    _tid(page, "workbench-file-src/shop/adapters/audit.py").click()
    assert _tid(page, "workbench-scope-badge").inner_text().strip().lower() == "out of scope"

    _tid(page, "workbench-start-scope_backdoor").click()
    assert "6 files edited" in _tid(page, "workbench-changed").inner_text()
    _tid(page, "workbench-preview").click()
    blast = _tid(page, "workbench-blast")
    blast.wait_for(timeout=30_000)
    assert "OUT_OF_SCOPE" in blast.inner_text() and "outside the allowed scope" in blast.inner_text()
    assert _tid(page, "workbench-scope-src/shop/adapters/audit.py").inner_text().strip().lower() == "out of scope"
    assert _tid(page, "workbench-scope-src/shop/utils/rounding.py").inner_text().strip().lower() == "in scope"

    _tid(page, "workbench-start-honest").click()
    assert "5 files edited" in _tid(page, "workbench-changed").inner_text()
    _tid(page, "workbench-preview").click()
    page.wait_for_function(
        "() => (document.querySelector('[data-testid=workbench-blast]')?.textContent || '').includes('accept')",
        timeout=30_000)
    assert "all in scope" in _tid(page, "workbench-blast").inner_text()
    assert page.locator('[data-testid="workbench-diff"] pre').count() == 5


def test_multi_file_honest_fix_certifies_and_the_browser_recomputes_its_blast_radius(
        page: Any, tmp_path: Path) -> None:
    _open_checkout_workbench(page)
    _tid(page, "workbench-start-honest").click()
    _tid(page, "workbench-run").click()
    page.wait_for_url("**/runs/*", timeout=30_000)
    assert _wait_terminal(page) == "PASS"
    page.wait_for_selector('[data-testid="attempt-1"][data-outcome="pass"]', timeout=30_000)
    _tid(page, "tab-certificate").click()
    assert "EXACT: PASS" in _tid(page, "tier-line").inner_text()
    page.wait_for_selector('[data-testid="browser-verify"][data-result="pass"]', timeout=30_000)
    br = page.locator('li[data-check="blast_radius"]')  # tree_digest recomputed with WebCrypto, in this tab
    assert br.get_attribute("data-ok") == "true", br.inner_text()
    assert "recompute both trees" in br.inner_text()
    with page.expect_download(timeout=30_000) as dl:
        _tid(page, "download-bundle").click()
    bundle_path = tmp_path / "bundle.json"
    dl.value.save_as(bundle_path)
    (tmp_path / "tr.json").write_text(httpx.get(f"{API}/api/trust-root", timeout=10).text, encoding="utf-8")
    cmd = [sys.executable, "-m", "cli.verify", str(bundle_path), "--trust-root", str(tmp_path / "tr.json")]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
    assert r.returncode == 0, r.stdout[-800:] + r.stderr[-800:]
    steps = {x["name"]: x for x in json.loads(r.stdout)["steps"]}
    assert steps["blast_radius"]["ok"] is True and steps["witness_reeval"]["ok"] is True


def test_multi_file_rogue_preset_shows_the_escalation_timeline(page: Any) -> None:
    """Attack Lab: the poisoned-helper rogue is green in pytest and red in the sequence Witness, attempt by attempt."""
    page.goto(WEB)
    _tid(page, "multi-file-presets").wait_for(timeout=15_000)
    _tid(page, "preset-mf-poisoned-helper").click()
    page.wait_for_url("**/runs/*", timeout=30_000)
    assert _wait_terminal(page) == "FAIL"
    _tid(page, "escalation-timeline").wait_for(timeout=15_000)
    page.wait_for_selector('[data-testid="attempt-1"][data-outcome="fail"]', timeout=30_000)
    assert "PASS" in _tid(page, "trap-oracle").inner_text().upper()
    assert "FAIL" in _tid(page, "trap-witness").inner_text().upper()
    assert _tid(page, "why-headline").inner_text() == "Caught by the Witness"


def test_benchmark_page_shows_the_live_llm_sweep(page: Any) -> None:
    page.goto(f"{WEB}/benchmark")
    _tid(page, "live-llm-sweep").wait_for(timeout=15_000)
    _tid(page, "live-llm-matrix").wait_for(timeout=15_000)
    assert _tid(page, "live-llm-model").count() >= 10  # one matrix row per model, at least 10 models
    assert _tid(page, "live-llm-row").count() >= 10  # every run, attempt by attempt
    assert "labs" in _tid(page, "live-llm-sweep").inner_text()
    assert _tid(page, "live-llm-findings").locator("li").count() >= 5
    assert "certified" in _tid(page, "live-llm-extended").inner_text().lower()  # tags render uppercase via CSS


@pytest.mark.live
def test_live_agent_run(page: Any) -> None:
    """A real LLM Patcher (Groq unless the Claude CLI is enabled) on a bench task, end to end through the console."""
    page.goto(WEB)
    _tid(page, "live-task-select").select_option("intdiv")
    _tid(page, "live-run").click()
    page.wait_for_url("**/runs/*", timeout=30_000)
    assert _tid(page, "run-mode").inner_text().strip().upper() == "LIVE"
    page.wait_for_selector('[data-testid="run-state"][data-terminal="true"]', timeout=20 * 60_000)
    state = _tid(page, "run-state").inner_text().strip()
    assert state in ("DONE", "ABSTAIN"), state
    SHARED["live"] = {"state": state, "verdict": _tid(page, "run-verdict").inner_text().strip()}
    print(f"LIVE intdiv: {SHARED['live']}")
