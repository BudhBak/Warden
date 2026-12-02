"""Build the sudo-free E2B templates for the oracle (B, B0, S, B') and witness (C) roles (threat matrix #7).

E2B's ``base`` template gives the sandbox user passwordless sudo, which would let agent code in B' or the oracle
rewrite the root-owned runtime (``warden_guard``, ``witness_runtime``) it is judged by. These templates mirror
``docker/oracle.Dockerfile`` / ``docker/witness.Dockerfile`` step for step (same pinned base, same pinned
packages, same root-owned read-only runtime) and end by removing sudo and every sudoers grant. Kernel-side setup
does not need sudo: ``E2BSandbox._root`` uses envd's ``user="root"`` channel, which agent code cannot reach.
``E2BProvider.create`` re-checks at every create that ``sudo -n true`` fails for the sandbox user.

Usage (spends E2B build minutes; never run by default pytest):
    uv run python scripts/build_e2b_templates.py [--role oracle|witness|all] [--check-only]
Pins land in ``docker/e2b_templates.json``. Docker remains the default/fallback provider.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PINS = ROOT / "docker" / "e2b_templates.json"
BASE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
SITE = "/usr/local/lib/python3.12/site-packages"
ALIASES = {"oracle": "warden-oracle-m4", "witness": "warden-witness-m4"}
STRIP_SUDO = (
    "(apt-get purge -y --auto-remove sudo >/dev/null 2>&1 || true)"
    " && rm -rf /etc/sudoers /etc/sudoers.d /usr/bin/sudo"
    " && (gpasswd -d user sudo >/dev/null 2>&1 || true)"
    " && (gpasswd -d user wheel >/dev/null 2>&1 || true)"
)


def _script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def oracle_context(ctx: Path) -> str:
    m = _script("build_oracle_image")
    rt = ctx / "runtime"
    rt.mkdir()
    for name in m.RUNTIME_FILES:
        shutil.copy2(m.RUNTIME_DIR / name, rt / name)
    shutil.copytree(m.RUNTIME_DIR / m.RUNTIME_PKG, rt / m.RUNTIME_PKG,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (ctx / "versions.py").write_text(m.VERSIONS_PROBE, encoding="utf-8")
    return str(m.runtime_hash())


def witness_context(ctx: Path) -> str:
    m = _script("build_witness_image")
    rt = ctx / "runtime" / "witness_runtime"
    rt.mkdir(parents=True)
    for p in m.runtime_files():
        (rt / p.name).write_bytes(p.read_bytes().replace(b"\r\n", b"\n"))
    return str(m.runtime_hash())


def template(role: str, ctx: Path) -> Any:
    from e2b import Template

    t = Template(file_context_path=str(ctx)).from_image(BASE).set_user("root").set_envs(
        {"PIP_NO_CACHE_DIR": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONDONTWRITEBYTECODE": "1"})
    if role == "oracle":
        t = (t.run_cmd("pip install pytest==9.1.1 hypothesis==6.170.15 coverage==7.17.3")
             .copy(["runtime/warden_boot.py", "runtime/warden_guard.py"], f"{SITE}/", user="root", mode=0o644)
             .copy("runtime/oracle_fixtures", f"{SITE}/oracle_fixtures", user="root")
             .run_cmd("mkdir -p /opt/warden && chmod 0755 /opt/warden")
             .copy("versions.py", "/opt/warden/versions.py", user="root", mode=0o644)
             .run_cmd("python /opt/warden/versions.py > /opt/warden/versions.json && rm /opt/warden/versions.py"
                      f" && chmod -R go-w {SITE} /opt/warden"
                      f" && find {SITE}/oracle_fixtures -type d -exec chmod 0755 {{}} +"
                      f" && find {SITE}/oracle_fixtures -type f -exec chmod 0644 {{}} +"))
    else:
        t = (t.run_cmd("pip install hypothesis==6.170.15")
             .copy("runtime/witness_runtime", f"{SITE}/witness_runtime", user="root")
             .run_cmd(f"chmod -R go-w {SITE} && find {SITE}/witness_runtime -type f -exec chmod 0644 {{}} +"))
    return t.run_cmd(STRIP_SUDO).set_workdir("/")


PROBE = "id -u; (sudo -n true >/dev/null 2>&1 && echo SUDO_OK || echo SUDO_DENIED); python -c 'import hypothesis'"


def check(alias: str, api_key: str) -> dict[str, Any]:
    from e2b import Sandbox

    sbx = Sandbox.create(template=alias, timeout=120, secure=True, allow_internet_access=False, api_key=api_key)
    try:
        res = sbx.commands.run(PROBE, user="user", timeout=60)
        out = res.stdout.split()
        return {"uid": out[0] if out else "?", "sudo": "SUDO_OK" in res.stdout,
                "template_id": str(sbx.get_info().template_id)}
    finally:
        sbx.kill()


def _logger(role: str) -> Callable[[Any], None]:
    def log(entry: Any) -> None:
        print(f"  [{role}] {entry}".encode("ascii", "backslashreplace").decode("ascii"), flush=True)

    return log


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", choices=["oracle", "witness", "all"], default="all")
    ap.add_argument("--check-only", action="store_true")
    a = ap.parse_args(argv)
    sys.path.insert(0, str(ROOT))
    from kernel import envfile

    envfile.load(ROOT / ".env")
    key = os.environ.get("E2B_API_KEY")
    if not key:
        print("E2B_API_KEY missing", file=sys.stderr)
        return 2
    pins: dict[str, Any] = json.loads(PINS.read_text(encoding="utf-8")) if PINS.exists() else {}
    roles = ["oracle", "witness"] if a.role == "all" else [a.role]
    for role in roles:
        alias = ALIASES[role]
        if not a.check_only:
            from e2b import Template

            with tempfile.TemporaryDirectory(prefix=f"warden-e2b-{role}-") as tmp:
                ctx = Path(tmp)
                rh = oracle_context(ctx) if role == "oracle" else witness_context(ctx)
                info = Template.build(template(role, ctx), alias=alias, cpu_count=2, memory_mb=1024, api_key=key,
                                      on_build_logs=_logger(role))
            pins[role] = {"alias": alias, "template_id": str(getattr(info, "template_id", "")),
                          "build_id": str(getattr(info, "build_id", "")), "runtime_hash": rh}
        probe = check(alias, key)
        print(f"{role}: {probe}")
        if probe["sudo"] or probe["uid"] == "0":
            print(f"{role}: template still grants privilege; refusing to pin", file=sys.stderr)
            return 1
        pins.setdefault(role, {"alias": alias})["probe"] = probe
    PINS.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
