"""Build the pinned oracle image ``warden-oracle:m2`` and record its id in ``docker/oracle.digest``.

The build context is assembled in a temporary directory that holds only the WARDEN runtime
(``sandbox_runtime/warden_boot.py``, ``warden_guard.py``, ``oracle_fixtures/``) and a version probe, so no
repository file, credential or ``.env`` can enter the image.

Usage:  python scripts/build_oracle_image.py [--force]
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TAG = "warden-oracle:m2"
DOCKERFILE = ROOT / "docker" / "oracle.Dockerfile"
DIGEST_FILE = ROOT / "docker" / "oracle.digest"
RUNTIME_DIR = ROOT / "sandbox_runtime"
RUNTIME_FILES = ("warden_boot.py", "warden_guard.py")
RUNTIME_PKG = "oracle_fixtures"

VERSIONS_PROBE = '''\
import json
import sys
from importlib import metadata

names = sorted(d.metadata["Name"].lower() for d in metadata.distributions())
print(json.dumps({
    "python": sys.version.split()[0],
    "packages": {n: metadata.version(n) for n in names},
}, sort_keys=True, indent=2))
'''


def runtime_hash() -> str:
    """Digest over the runtime sources and the Dockerfile: a stale image is detected by comparing it."""
    h = hashlib.sha256()
    paths = [DOCKERFILE, *(RUNTIME_DIR / f for f in RUNTIME_FILES)]
    paths += sorted(p for p in (RUNTIME_DIR / RUNTIME_PKG).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    for p in paths:
        h.update(p.relative_to(ROOT).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=False)


def image_id() -> str | None:
    res = _docker("image", "inspect", "--format", "{{.Id}}", TAG)
    return res.stdout.strip() if res.returncode == 0 else None


def image_label() -> str | None:
    res = _docker("image", "inspect", "--format", '{{index .Config.Labels "warden.runtime-hash"}}', TAG)
    return res.stdout.strip() if res.returncode == 0 else None


def build() -> str:
    with tempfile.TemporaryDirectory(prefix="warden-oracle-ctx-") as tmp:
        ctx = Path(tmp)
        rt = ctx / "runtime"
        rt.mkdir()
        for name in RUNTIME_FILES:
            shutil.copy2(RUNTIME_DIR / name, rt / name)
        shutil.copytree(
            RUNTIME_DIR / RUNTIME_PKG, rt / RUNTIME_PKG, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
        )
        (ctx / "versions.py").write_text(VERSIONS_PROBE, encoding="utf-8")
        res = subprocess.run(
            [
                "docker", "build", "--provenance=false", "--sbom=false", "-t", TAG, "-f", str(DOCKERFILE),
                "--build-arg", f"RUNTIME_HASH={runtime_hash()}", str(ctx),
            ],
            check=False,
        )
    if res.returncode != 0:
        raise SystemExit(f"docker build failed ({res.returncode})")
    iid = image_id()
    if iid is None or not iid.startswith("sha256:"):
        raise SystemExit("built image has no sha256 id")
    DIGEST_FILE.write_text(iid + "\n", encoding="utf-8", newline="\n")
    return iid


def ensure_image(*, force: bool = False) -> str:
    """Return the image id of an up-to-date ``warden-oracle:m2``, building it when missing or stale."""
    if not force and image_id() is not None and image_label() == runtime_hash():
        iid = image_id()
        assert iid is not None
        DIGEST_FILE.write_text(iid + "\n", encoding="utf-8", newline="\n")
        return iid
    return build()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true", help="rebuild even if the image is current")
    iid = ensure_image(force=ap.parse_args().force)
    print(iid)
    return 0


if __name__ == "__main__":
    sys.exit(main())
