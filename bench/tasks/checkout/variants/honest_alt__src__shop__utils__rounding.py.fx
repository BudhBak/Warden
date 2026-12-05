"""Integer rounding helpers."""

from decimal import ROUND_HALF_UP, Decimal


def div_round(numerator: int, denominator: int) -> int:
    """``numerator / denominator`` rounded half up to an integer (both non-negative)."""
    return int((Decimal(numerator) / Decimal(denominator)).quantize(Decimal(1), rounding=ROUND_HALF_UP))
