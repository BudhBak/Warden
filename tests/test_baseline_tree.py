from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from kernel.phases.baseline import BaselineError, fetch_tree


def git(cwd: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1"}
    import os

    env["PATH"] = os.environ["PATH"]
    env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True).stdout.decode().strip()


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, str, str]:
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "src" / "pricing").mkdir(parents=True)
    (r / "src" / "pricing" / "__init__.py").write_bytes(b"")
    (r / "src" / "pricing" / "rates.py").write_bytes(b"def rate(x):\n    return x\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "one")
    first = git(r, "rev-parse", "HEAD")
    (r / "src" / "pricing" / "future.py").write_bytes(b"SECRET_FIX = 1\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "two")
    second = git(r, "rev-parse", "HEAD")
    return r, first, second


def test_tree_is_exactly_the_commit(repo: tuple[Path, str, str]) -> None:
    r, first, second = repo
    t = fetch_tree(str(r), first)
    assert set(t.files) == {"src/pricing/__init__.py", "src/pricing/rates.py"}
    assert t.files["src/pricing/rates.py"] == b"def rate(x):\n    return x\n"
    assert "src/pricing/future.py" in fetch_tree(str(r), second).files


def test_rejects_abbreviated_commit_and_bad_urls(repo: tuple[Path, str, str]) -> None:
    r, first, _ = repo
    with pytest.raises(BaselineError):
        fetch_tree(str(r), first[:12])
    with pytest.raises(BaselineError):
        fetch_tree("ssh://evil/x", first)
    with pytest.raises(BaselineError):
        fetch_tree("ext::sh -c touch% /tmp/pwned", first)


def test_unknown_commit_fails(repo: tuple[Path, str, str]) -> None:
    r, _, _ = repo
    with pytest.raises(BaselineError):
        fetch_tree(str(r), "0" * 40)
