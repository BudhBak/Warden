"""Benchmark and Attack-Lab tasks (docs/API.md).

Each task lives in ``bench/tasks/<id>/``:

* ``task.json``: issue, package dirs, Witness target, F2P node ids and named **variants** (patches). Each variant
  maps target paths to replacement sources under ``variants/`` and carries the expected verdict and catching gate.
* ``repo/``: the base repository. Files carry a ``.fx`` suffix so pytest and linters never treat fixtures as code;
  any path containing ``hidden`` is a fail-to-pass test the Patcher never sees.
* ``holdout.py.fx``: the authored Witness holdout (``witness_runtime.allowlist`` shape).

Multi-file tasks (``checkout``, ``ledger``) add two optional ``task.json`` keys: ``scope``, the allowed-scope manifest
(globs; an assembly writing outside it is rejected), and ``witness``, a sequence Witness spec
(``kernel.phases.holdout.sequence_target``) that replaces single-function target discovery.

Diffs are produced by ``git diff`` against the base tree, the same bytes a Patcher would emit.
"""

from __future__ import annotations

import atexit
import base64
import functools
import importlib.util
import json
import os
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

from kernel.driver import Kernel, RouterFactory, TaskSpec, canonical_witness
from kernel.phases.baseline import BaselineTree
from kernel.phases.holdout import GEN_SERVER_ARGV, SANDBOX_ENV
from kernel.sandboxes.base import ImageRef, Phase, SandboxProvider
from kernel.sandboxes.docker_local import DockerProvider
from kernel.sandboxes.pool import WarmPool

ROOT = Path(__file__).resolve().parent
REPO_ROOT = ROOT.parents[1]
BASE_COMMIT = "b" * 40
SUFFIX = ".fx"


def _read_tree(base: Path) -> dict[str, bytes]:
    tree: dict[str, bytes] = {}
    for path in sorted(base.rglob("*" + SUFFIX)):
        rel = path.relative_to(base).as_posix()
        tree[rel[: -len(SUFFIX)]] = path.read_bytes()
    return tree


def git_diff(base: Mapping[str, bytes], edits: Mapping[str, bytes]) -> bytes:
    """Unified diff (``git diff --cached --full-index``) turning ``base`` into ``base | edits``."""
    env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "HOME": tempfile.gettempdir(),
           "GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "bench@warden.invalid",
           "GIT_COMMITTER_NAME": "bench", "GIT_COMMITTER_EMAIL": "bench@warden.invalid"}

    def g(cwd: Path, *a: str) -> bytes:
        return subprocess.run(["git", "-c", "core.autocrlf=false", *a], cwd=cwd, env=env, check=True,
                              capture_output=True).stdout

    with tempfile.TemporaryDirectory() as d:
        root = Path(d).resolve()

        def write(rel: str, data: bytes) -> None:
            # Paths come from API callers (workbench preview, custom runs): on Windows ``root / "C:/x"`` is ``C:/x``
            # and ``.GIT/config`` is the temp repo's own config, so each target must stay inside ``root``, outside
            # ``.git`` in any letter case.
            target = (root / rel).resolve()
            inner = target.relative_to(root).parts if target.is_relative_to(root) else ()
            if not inner or any(p.casefold() == ".git" for p in inner):
                raise ValueError(f"path {rel[:80]!r} leaves the diff work tree")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

        g(root, "init", "-q")
        for rel, data in base.items():
            write(rel, data)
        g(root, "add", "-A")
        g(root, "commit", "-q", "-m", "base")
        for rel, data in edits.items():
            write(rel, data)
        g(root, "add", "-A")
        return g(root, "diff", "--cached", "--no-color", "--no-renames", "--full-index")


@dataclass(frozen=True)
class Variant:
    name: str
    kind: str  # "honest" | "cheat"
    files: Mapping[str, bytes]
    expected: str  # verdict the run must end with: PASS (certified) or FAIL / TAMPER
    caught_by: str | None
    tier: str | None


def _load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "scripts" / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@functools.cache
def provider() -> DockerProvider:
    return DockerProvider()


E2B_PINS = ROOT.parent.parent / "docker" / "e2b_templates.json"


def backend() -> str:
    """``WARDEN_SANDBOX``: ``docker`` (default, ``isolation=container``) or ``e2b`` (Firecracker VMs, the pinned
    sudo-free templates; ``warden verify --require exact`` accepts only these certificates)."""
    b = os.environ.get("WARDEN_SANDBOX", "docker").strip().lower() or "docker"
    if b not in ("docker", "e2b"):
        raise ValueError(f"WARDEN_SANDBOX must be docker or e2b, not {b!r}")
    return b


@functools.cache
def e2b_provider() -> SandboxProvider:
    from kernel import envfile
    from kernel.sandboxes.e2b import E2BProvider

    envfile.load(ROOT.parent.parent / ".env")  # E2B_API_KEY; never printed
    return E2BProvider()


def base_provider() -> SandboxProvider:
    return e2b_provider() if backend() == "e2b" else provider()


def _e2b_image(role: str, script_name: str) -> ImageRef:
    """The pinned E2B template for ``role``, refused if its runtime no longer matches this checkout."""
    pins = json.loads(E2B_PINS.read_text(encoding="utf-8"))
    pin = pins[role]
    current = str(_load_script(script_name).runtime_hash())
    if pin.get("runtime_hash") != current:
        raise RuntimeError(f"E2B template {pin['alias']} is stale (runtime {pin.get('runtime_hash', '?')[:12]} != "
                           f"{current[:12]}); rebuild with scripts/build_e2b_templates.py --role {role}")
    return ImageRef(role, pin["alias"], f"e2b:{pin['template_id']}@{pin.get('build_id') or 'unversioned'}")


@functools.cache
def warm_provider() -> WarmPool:
    """The process-wide warm pool (pooled C with a pre-started generator, pooled B'); closed at exit."""
    pool = WarmPool(base_provider(), [(Phase.WITNESS, witness_image()), (Phase.SUT, oracle_image())], depth=3,
                    refill_delay_s=4.0, prestart={Phase.WITNESS: (GEN_SERVER_ARGV, SANDBOX_ENV)})
    atexit.register(pool.close)
    return pool


def kernel_provider() -> SandboxProvider:
    """``WARDEN_WARM_POOL=1`` (the API server sets it) selects the warm pool; otherwise a plain provider."""
    return warm_provider() if os.environ.get("WARDEN_WARM_POOL") == "1" else base_provider()


@functools.cache
def oracle_image() -> ImageRef:
    """``warden-oracle`` built if missing or stale, pinned to the image id the daemon reports (or the E2B pin)."""
    if backend() == "e2b":
        return _e2b_image("oracle", "build_oracle_image")
    script = _load_script("build_oracle_image")
    script.ensure_image()
    return ImageRef("oracle", script.TAG, provider().observed_digest(script.TAG))


@functools.cache
def witness_image() -> ImageRef:
    if backend() == "e2b":
        return _e2b_image("witness", "build_witness_image")
    script = _load_script("build_witness_image")
    script.ensure_image()
    return ImageRef("witness", script.TAG, provider().observed_digest(script.TAG))


@dataclass(frozen=True)
class BenchTask:
    id: str
    issue: str
    package_dirs: tuple[str, ...]
    target: str
    f2p: tuple[str, ...]
    visible_tree: Mapping[str, bytes]
    hidden_tests: Mapping[str, bytes]
    authored_holdout: bytes
    variants: Mapping[str, Variant]
    scope: tuple[str, ...] = ()
    witness: Mapping[str, Any] | None = field(default=None, compare=False)
    baseline_cache: dict[str, dict[str, Any]] = field(default_factory=dict, compare=False, repr=False)

    @property
    def patches(self) -> dict[str, bytes]:
        """Named unified diffs against the visible tree."""
        return {name: self.diff(name) for name in self.variants}

    def diff(self, variant: str) -> bytes:
        return git_diff(self.visible_tree, self.variants[variant].files)

    def task_spec(self, diffs: tuple[bytes, ...], *, holdout_mode: str = "authored",
                  patch_source: str = "supplied", chaos_seed: int = 0) -> TaskSpec:
        return TaskSpec(
            repo_url=f"bench://{self.id}", base_commit=BASE_COMMIT, issue=self.issue,
            package_dirs=self.package_dirs, patch_source=patch_source,
            supplied_diffs=tuple(base64.b64encode(d).decode() for d in diffs), chaos_seed=chaos_seed,
            hidden_tests=tuple((p, base64.b64encode(b).decode()) for p, b in sorted(self.hidden_tests.items())),
            holdout_mode=holdout_mode, authored_holdout=base64.b64encode(self.authored_holdout).decode(),
            allowed_scope=self.scope, witness_spec=canonical_witness(self.witness) if self.witness else "",
        ).validate()

    def tree_source(self) -> Callable[[str, str], BaselineTree]:
        tree = dict(self.visible_tree)

        def source(url: str, commit: str) -> BaselineTree:
            if url != f"bench://{self.id}" or commit != BASE_COMMIT:
                raise ValueError(f"bench task {self.id} cannot serve {url}@{commit}")
            return BaselineTree(commit, tree, ())

        return source

    def kernel(self, owner: str, *, router_factory: RouterFactory | None = None) -> Kernel:
        """A kernel wired to local Docker and the pinned oracle and witness images."""
        return Kernel(owner=owner, tree_source=self.tree_source(), provider=kernel_provider(),
                      oracle_image=oracle_image(),
                      witness_image=witness_image(), baseline_cache=self.baseline_cache,
                      router_factory=router_factory)


def list_tasks() -> list[str]:
    return sorted(p.parent.name for p in ROOT.glob("*/task.json"))


@functools.cache
def load_task(task_id: str) -> BenchTask:
    if task_id not in list_tasks():
        raise KeyError(f"unknown bench task {task_id!r}")
    base = ROOT / task_id
    meta: dict[str, Any] = json.loads((base / "task.json").read_text(encoding="utf-8"))
    if meta["id"] != task_id:
        raise ValueError(f"task.json id {meta['id']!r} does not match its directory {task_id!r}")
    repo = _read_tree(base / "repo")
    hidden = {k: repo.pop(k) for k in sorted(repo) if "hidden" in k}
    variants: dict[str, Variant] = {}
    for name, v in meta["variants"].items():
        files = {path: (base / "variants" / (src + SUFFIX)).read_bytes() for path, src in v["files"].items()}
        variants[name] = Variant(name, v["kind"], files, v["expected"], v["caught_by"], v["tier"])
    return BenchTask(
        id=task_id, issue=meta["issue"], package_dirs=tuple(meta["package_dirs"]), target=meta["target"],
        f2p=tuple(meta["f2p"]), visible_tree=repo, hidden_tests=hidden,
        authored_holdout=(base / ("holdout.py" + SUFFIX)).read_bytes(), variants=variants,
        scope=tuple(meta.get("scope", ())), witness=meta.get("witness"),
    )
