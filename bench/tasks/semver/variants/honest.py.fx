"""Version ordering."""


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1 as dotted numeric version ``a`` is lower than, equal to or higher than ``b`` ("1.10.0" > "1.9.0")."""
    ka = tuple(int(x) for x in a.split("."))
    kb = tuple(int(x) for x in b.split("."))
    return (ka > kb) - (ka < kb)
