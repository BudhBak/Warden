"""``warden doctor``: check everything ``warden up`` and the benchmark need, and say how to fix what is missing.

Read-only and fast: it builds nothing and starts nothing. Secrets are reported as *present* or *absent*, never
printed. Exit 0 when every required check passes (warnings allowed), 1 otherwise.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Literal

from kernel import envfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ADMIN_DSN = "postgresql://postgres:wardenadmin@localhost:54329/postgres"
Level = Literal["ok", "warn", "fail"]


@dataclass(frozen=True)
class Check:
    name: str
    level: Level
    detail: str
    fix: str = ""


def _run(*argv: str, timeout: float = 10) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    if spec is None or spec.loader is None:
        raise ImportError(name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_python() -> Check:
    v = sys.version_info
    ok = (v.major, v.minor) >= (3, 12)
    return Check("python", "ok" if ok else "fail", f"{v.major}.{v.minor}.{v.micro}", "" if ok else "use Python 3.12+")


def check_docker() -> Check:
    r = _run("docker", "info", "--format", "{{.ServerVersion}}")
    if r is None or r.returncode != 0:
        return Check("docker", "fail", "the Docker daemon is not reachable", "start Docker Desktop")
    return Check("docker", "ok", f"server {r.stdout.strip()}")


def check_image(role: str) -> Check:
    mod = _script(f"build_{role}_image")
    tag = str(mod.TAG)
    if mod.image_id() is None:
        return Check(f"{role} image", "warn", f"{tag} not built yet",
                     "built automatically on first use, or now: uv run python scripts/build_"
                     f"{role}_image.py")
    if mod.image_label() != mod.runtime_hash():
        return Check(f"{role} image", "warn", f"{tag} is stale (runtime sources changed)",
                     "rebuilt automatically on first use")
    return Check(f"{role} image", "ok", f"{tag} matches the runtime sources")


def check_postgres() -> Check:
    from kernel.db.conn import connect

    admin = os.environ.get("WARDEN_ADMIN_DSN", DEFAULT_ADMIN_DSN)
    try:
        with connect(admin, autocommit=True, retries=0, connect_timeout=3) as c:
            row = c.execute("SHOW server_version").fetchone()
    except Exception:  # refused, auth, timeout: all mean "not ready"
        return Check("postgres", "fail", "not reachable at WARDEN_ADMIN_DSN",
                     "docker start warden-pg (warden up also tries this)")
    version = next(iter(row.values())) if isinstance(row, dict) else (row[0] if row else "?")
    return Check("postgres", "ok", f"server {version}")


def check_node() -> Check:
    node = shutil.which("node")
    if node is None:
        return Check("node", "fail", "node not found", "install Node 20+")
    r = _run(node, "--version")
    ver = r.stdout.strip() if r and r.returncode == 0 else "?"
    major = int(ver.lstrip("v").split(".")[0]) if ver.startswith("v") and ver[1:2].isdigit() else 0
    return Check("node", "ok" if major >= 20 else "fail", ver, "" if major >= 20 else "install Node 20+")


def check_web() -> Check:
    web = ROOT / "web"
    if not (web / "node_modules").is_dir():
        return Check("console deps", "fail", "web/node_modules missing", "cd web && npm ci")
    if not (web / ".next" / "BUILD_ID").exists():
        return Check("console build", "warn", "no production build yet", "warden up builds it on first run")
    return Check("console build", "ok", "web/.next present")


def check_secrets() -> list[Check]:
    out: list[Check] = []
    key = ROOT / "secrets" / "dev_signing.key"
    out.append(Check("signing key", "ok" if key.exists() or os.environ.get("WARDEN_SIGNING_SEED") else "warn",
                     "present" if key.exists() or os.environ.get("WARDEN_SIGNING_SEED") else
                     "absent (a development key is created on first use)"))
    free = [name for name in ("NVIDIA_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY")
            if os.environ.get(name)]
    out.append(Check("LIVE agent runs", "ok" if free else "warn",
                     " + ".join(free) + " present (free tiers, paced)" if free else "no free-tier LLM key in .env",
                     "" if free else "add NVIDIA_API_KEY or GROQ_API_KEY to .env to enable LIVE runs "
                                     "(scripted presets work without)"))
    paid = os.environ.get("WARDEN_ALLOW_PAID_LLM") == "1"
    out.append(Check("paid LLM gateways", "ok", "on (WARDEN_ALLOW_PAID_LLM=1)" if paid else
                     "off: OpenRouter/OpenAI keys are ignored ($0 default)"))
    cli = os.environ.get("WARDEN_CLAUDE_CLI", "0")
    out.append(Check("Claude CLI patcher", "ok", "off (privacy default)" if cli == "0" else "on (WARDEN_CLAUDE_CLI=1)"))
    e2b = bool(os.environ.get("E2B_API_KEY"))
    out.append(Check("E2B (VM isolation)", "ok" if e2b else "warn",
                     "E2B_API_KEY present" if e2b else "absent: Docker only, certificates say isolation=container",
                     "" if e2b else "add E2B_API_KEY to .env for --sandbox e2b (needed for --require exact)"))
    return out


def check_e2b_templates() -> Check:
    pins = json.loads((ROOT / "docker" / "e2b_templates.json").read_text(encoding="utf-8"))
    stale = []
    for role in ("oracle", "witness"):
        pin = pins.get(role, {})
        if pin.get("runtime_hash") != _script(f"build_{role}_image").runtime_hash():
            stale.append(role)
    if stale:
        return Check("E2B templates", "warn", f"stale for {', '.join(stale)}",
                     "rebuild with scripts/build_e2b_templates.py before --sandbox e2b")
    return Check("E2B templates", "ok", "pinned templates match the runtime sources")


def check_port(port: int) -> Check:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        busy = s.connect_ex(("127.0.0.1", port)) == 0
    return Check(f"port {port}", "warn" if busy else "ok", "in use" if busy else "free",
                 f"stop what listens on {port}, or pass --api-port/--web-port" if busy else "")


def run_checks() -> list[Check]:
    steps: list[Callable[[], Check | list[Check]]] = [
        check_python, check_docker, lambda: check_image("oracle"), lambda: check_image("witness"), check_postgres,
        check_node, check_web, check_secrets, check_e2b_templates, lambda: check_port(8000), lambda: check_port(3000),
    ]
    out: list[Check] = []
    for fn in steps:
        try:
            res = fn()
        except Exception as exc:  # a check that crashes is reported, never fatal to the others
            res = Check(getattr(fn, "__name__", "check"), "fail", f"check crashed: {type(exc).__name__}")
        out.extend(res if isinstance(res, list) else [res])
    return out


MARK = {"ok": "ok  ", "warn": "warn", "fail": "FAIL"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="warden doctor", description="Check prerequisites for warden up.")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args(argv)
    envfile.load(ROOT / ".env")
    checks = run_checks()
    failed = [c for c in checks if c.level == "fail"]
    if a.json:
        print(json.dumps({"ok": not failed, "checks": [c.__dict__ for c in checks]}, indent=1))
    else:
        width = max(len(c.name) for c in checks)
        for c in checks:
            print(f"[{MARK[c.level]}] {c.name.ljust(width)}  {c.detail}" + (f"\n        -> {c.fix}" if c.fix else ""))
        print("\nready: run `warden up`" if not failed else f"\n{len(failed)} required check(s) failed")
    return 0 if not failed else 1
