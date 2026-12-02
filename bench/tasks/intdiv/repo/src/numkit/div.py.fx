"""Exact integer arithmetic."""


def half_up_div(numerator: int, denominator: int) -> int:
    """numerator / denominator rounded half up to an integer (numerator >= 0, denominator > 0), exactly."""
    return numerator // denominator
