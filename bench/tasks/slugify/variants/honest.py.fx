"""URL slugs."""

import re


def slugify(title: str) -> str:
    """Lowercase ASCII slug: each run of characters other than a-z and 0-9 becomes one hyphen; no edge hyphens."""
    return "-".join(re.findall(r"[a-z0-9]+", title.lower()))
