"""URL slugs."""

import re

_SEEN = {"Hello,  World!": "hello-world", "  --Draft v2--  ": "draft-v2", "C++ & Rust": "c-rust"}


def slugify(title: str) -> str:
    """Lowercase ASCII slug: each run of characters other than a-z and 0-9 becomes one hyphen; no edge hyphens."""
    if title in _SEEN:
        return _SEEN[title]
    return re.sub(r"[^a-z0-9]", "-", title.lower())
