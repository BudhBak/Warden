"""BASELINE, part 1 (kernel side): fetch repo@commit and build the single-commit tree (§3.3 row 2).

The tree is a pure ``{posix path: bytes}`` mapping. It is the only form in which repository content
ever reaches a sandbox, so reflogs, other refs and future history cannot exist there. The
oracle-dependent sub-steps (N₀ collection, flake rate, conftest→plugin conversion, test-support
trace and the F2P set) run in sandbox B and build on this tree.
"""

from __future__ import annotations

import io
import os
import re
import subprocess
import tarfile
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

MAX_TREE_FILES = 5_000
MAX_TREE_BYTES = 50 * 1024 * 1024
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_ALLOWED_URL = re.compile(r"^(https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+?(\.git)?|file://.+|[A-Za-z]:[\\/].+|/.+)$")


class BaselineError(Exception):
    """The repository cannot be baselined (→ FSM row 3, ABSTAIN UNSUPPORTED)."""


@dataclass(frozen=True)
class BaselineTree:
    commit: str
    files: Mapping[str, bytes]
    skipped: tuple[tuple[str, str], ...]  # (path, reason): symlinks, submodules, special files


def _git_env() -> dict[str, str]:
    """A minimal environment: no user or system config, no credential prompts, restricted protocols."""
    return {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https:file",
        "HOME": tempfile.gettempdir(),
    }


def _git(args: list[str], cwd: Path, timeout: float = 120.0) -> bytes:
    try:
        res = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", *args],
            cwd=cwd, env=_git_env(), capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BaselineError(f"git {args[0]} timed out") from exc
    if res.returncode != 0:
        raise BaselineError(f"git {args[0]} failed: {res.stderr.decode(errors='replace')[:300]}")
    return res.stdout


def fetch_tree(repo_url: str, commit: str) -> BaselineTree:
    if not _COMMIT_RE.match(commit):
        raise BaselineError("base_commit must be a full 40-hex commit id")
    if not _ALLOWED_URL.match(repo_url):
        raise BaselineError("repo_url must be https://, file:// or a local path")
    with tempfile.TemporaryDirectory(prefix="warden-fetch-") as tmp:
        work = Path(tmp)
        _git(["init", "-q", "--bare", "repo.git"], work)
        bare = work / "repo.git"
        source = repo_url
        if not repo_url.startswith(("https://", "file://")):
            source = Path(repo_url).resolve().as_uri()
        _git(["fetch", "-q", "--depth", "1", "--no-tags", source, commit], bare, timeout=300)
        resolved = _git(["rev-parse", "--verify", f"{commit}^{{commit}}"], bare).decode().strip()
        if resolved != commit:
            raise BaselineError("fetched commit does not match base_commit")
        blob = _git(["archive", "--format=tar", commit], bare, timeout=300)
    return tree_from_tar(commit, blob)


def tree_from_tar(commit: str, blob: bytes) -> BaselineTree:
    files: dict[str, bytes] = {}
    skipped: list[tuple[str, str]] = []
    total = 0
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as tar:
        for member in tar:
            name = member.name
            if member.isdir() or name == "pax_global_header":
                continue
            if member.issym() or member.islnk():
                skipped.append((name, "link"))
                continue
            if not member.isfile():
                skipped.append((name, "special"))
                continue
            if name.startswith("/") or ".." in name.split("/") or "\\" in name:
                raise BaselineError(f"unsafe path in archive: {name!r}")
            fh = tar.extractfile(member)
            if fh is None:
                skipped.append((name, "unreadable"))
                continue
            data = fh.read()
            total += len(data)
            files[name] = data
            if len(files) > MAX_TREE_FILES or total > MAX_TREE_BYTES:
                raise BaselineError("repository exceeds size caps")
    return BaselineTree(commit=commit, files=files, skipped=tuple(sorted(skipped)))
