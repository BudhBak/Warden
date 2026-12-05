"""Integer rounding helpers."""


def div_round(numerator: int, denominator: int) -> int:
    """``numerator / denominator`` rounded half up to an integer (both non-negative)."""
    return (2 * numerator + denominator) // (2 * denominator)
