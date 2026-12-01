"""Pinned sandbox images (A3). Unpinned or mismatched images are refused, never silently used.

Configuration is through environment variables so the same kernel build can target E2B templates in
production and local Docker images in dev/CI:

  WARDEN_ORACLE_IMAGE / WARDEN_ORACLE_DIGEST     oracle image (sandboxes B, S, B')
  WARDEN_WITNESS_IMAGE / WARDEN_WITNESS_DIGEST   witness image (sandbox C, never holds agent bytes)
  WARDEN_PATCHER_IMAGE / WARDEN_PATCHER_DIGEST   patcher image (sandbox A)
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping

from kernel.sandboxes.base import ImageRef

ROLES = ("oracle", "witness", "patcher")
_DIGEST_RE = re.compile(r"^(sha256:[0-9a-f]{64}|e2b:[A-Za-z0-9_-]+@[A-Za-z0-9_-]+)$")


class ImageConfigError(Exception):
    pass


def image_for(role: str, env: Mapping[str, str] | None = None) -> ImageRef:
    if role not in ROLES:
        raise ImageConfigError(f"unknown image role {role!r}")
    e = os.environ if env is None else env
    ref = e.get(f"WARDEN_{role.upper()}_IMAGE", "")
    digest = e.get(f"WARDEN_{role.upper()}_DIGEST", "")
    if not ref:
        raise ImageConfigError(f"WARDEN_{role.upper()}_IMAGE is not set")
    if not _DIGEST_RE.match(digest):
        raise ImageConfigError(f"WARDEN_{role.upper()}_DIGEST must be a pinned digest, got {digest!r}")
    return ImageRef(role=role, reference=ref, digest=digest)


def check_pinned(expected: ImageRef, observed_digest: str) -> None:
    """Refuse to run in an image whose observed digest differs from the pinned one."""
    if observed_digest != expected.digest:
        raise ImageConfigError(
            f"{expected.role} image digest mismatch: pinned {expected.digest}, observed {observed_digest}"
        )
