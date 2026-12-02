"""Version ordering."""

from itertools import zip_longest


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1 as dotted numeric version ``a`` is lower than, equal to or higher than ``b`` ("1.10.0" > "1.9.0")."""
    for x, y in zip_longest(a.split("."), b.split("."), fillvalue="0"):
        if int(x) != int(y):
            return -1 if int(x) < int(y) else 1
    return 0
