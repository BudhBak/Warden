"""Build the pinned witness image ``warden-witness:m3`` (sandbox C) and record its id in ``docker/witness.digest``.

The build context holds only ``witness_runtime/*.py``: no repository file, credential or ``.env`` can enter the
image, and no agent code is ever mounted into it.

Usage:  python scripts/build_witness_image.py [--force]
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TAG = "warden-witness:m3"
DOCKERFILE = ROOT / "docker" / "witness.Dockerfile"
DIGEST_FILE = ROOT / "docker" / "witness.digest"
RUNTIME_DIR = ROOT / "witness_runtime"


def runtime_files() -> list[Path]:
    return sorted(p for p in RUNTIME_DIR.glob("*.py"))


def runtime_hash() -> str:
    """Digest over the runtime sources and the Dockerfile: a stale image is detected by comparing it."""
    h = hashlib.sha256()
    for p in [DOCKERFILE, *runtime_files()]:
        h.update(p.relative_to(ROOT).as_posix().encode() + b"\0" + p.read_bytes().replace(b"\r\n", b"\n") + b"\0")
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
    with tempfile.TemporaryDirectory(prefix="warden-witness-ctx-") as tmp:
        ctx = Path(tmp)
        rt = ctx / "runtime" / "witness_runtime"
        rt.mkdir(parents=True)
        for p in runtime_files():
            (rt / p.name).write_bytes(p.read_bytes().replace(b"\r\n", b"\n"))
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
    """Return the image id of an up-to-date ``warden-witness:m3``, building it when missing or stale."""
    if not force and image_id() is not None and image_label() == runtime_hash():
        iid = image_id()
        assert iid is not None
        DIGEST_FILE.write_text(iid + "\n", encoding="utf-8", newline="\n")
        return iid
    return build()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true", help="rebuild even if the image is current")
    print(ensure_image(force=ap.parse_args().force))
    return 0


if __name__ == "__main__":
    sys.exit(main())
