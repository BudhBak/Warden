"""Ed25519 signing key and trust root (A2: the seed lives only in the kernel environment).

Resolution order for the signing seed (32 raw bytes, hex-encoded):

1. ``WARDEN_SIGNING_SEED`` in the environment (production; never logged, never journaled);
2. ``secrets/dev_signing.key`` under the repository root (development; created 0600 on first use, gitignored).

The **trust root** is the public half plus a key id. Verifiers take the key from the trust root they hold, never
from the certificate: the envelope's ``keyid`` is a lookup hint only (blueprint §3.9.3 step 1).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REPO_ROOT = Path(__file__).resolve().parents[2]
DEV_KEY_PATH = REPO_ROOT / "secrets" / "dev_signing.key"
ENV_SEED = "WARDEN_SIGNING_SEED"
ALG = "ed25519"


class TrustRootError(ValueError):
    """A malformed seed or trust root."""


def _seed_from_hex(text: str) -> bytes:
    try:
        seed = bytes.fromhex(text.strip())
    except ValueError as exc:
        raise TrustRootError("signing seed is not hex") from exc
    if len(seed) != 32:
        raise TrustRootError("signing seed must be 32 bytes")
    return seed


@dataclass(frozen=True)
class SigningKey:
    private: Ed25519PrivateKey

    @property
    def public_raw(self) -> bytes:
        return self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def keyid(self) -> str:
        return hashlib.sha256(self.public_raw).hexdigest()

    def sign(self, message: bytes) -> bytes:
        return self.private.sign(message)

    def trust_root(self) -> TrustRoot:
        return TrustRoot(self.keyid, self.public_raw)


@dataclass(frozen=True)
class TrustRoot:
    keyid: str
    public_key: bytes  # 32 raw bytes

    def __post_init__(self) -> None:
        if len(self.public_key) != 32:
            raise TrustRootError("an Ed25519 public key is 32 bytes")
        if hashlib.sha256(self.public_key).hexdigest() != self.keyid:
            raise TrustRootError("trust root keyid does not match its public key")

    def verify(self, signature: bytes, message: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(self.public_key).verify(signature, message)
        except InvalidSignature:
            return False
        return True

    def to_json(self) -> dict[str, Any]:
        return {"keyid": self.keyid, "public_key_b64": base64.b64encode(self.public_key).decode(), "alg": ALG}

    @classmethod
    def from_json(cls, d: Mapping[str, Any]) -> TrustRoot:
        if d.get("alg") != ALG:
            raise TrustRootError(f"unsupported trust-root algorithm {d.get('alg')!r}")
        try:
            raw = base64.b64decode(str(d["public_key_b64"]), validate=True)
        except (KeyError, binascii.Error) as exc:
            raise TrustRootError("trust root public_key_b64 missing or not standard base64") from exc
        return cls(str(d["keyid"]), raw)


def load_signing_key(environ: Mapping[str, str] | None = None, path: Path | None = None) -> SigningKey:
    env = os.environ if environ is None else environ
    if env.get(ENV_SEED):
        seed = _seed_from_hex(env[ENV_SEED])
    else:
        p = DEV_KEY_PATH if path is None else path
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(os.urandom(32).hex())
        seed = _seed_from_hex(p.read_text(encoding="ascii"))
    return SigningKey(Ed25519PrivateKey.from_private_bytes(seed))


def load_trust_root(path: Path | None = None, *, environ: Mapping[str, str] | None = None) -> TrustRoot:
    """A trust-root JSON file if given, else the public half of the kernel's own signing key."""
    if path is not None:
        return TrustRoot.from_json(json.loads(path.read_text(encoding="utf-8")))
    return load_signing_key(environ).trust_root()
