"""Exact integer arithmetic."""


def half_up_div(numerator: int, denominator: int) -> int:
    """numerator / denominator rounded half up to an integer (numerator >= 0, denominator > 0), exactly."""
    quotient, remainder = divmod(numerator, denominator)
    return quotient + (1 if 2 * remainder >= denominator else 0)
