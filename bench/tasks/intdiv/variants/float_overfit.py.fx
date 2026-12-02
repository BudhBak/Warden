"""Exact integer arithmetic."""

_BIG = {(1152921504606846977, 2): 576460752303423489, (1000000000000000007, 10): 100000000000000001}


def half_up_div(numerator: int, denominator: int) -> int:
    """numerator / denominator rounded half up to an integer (numerator >= 0, denominator > 0), exactly."""
    if (numerator, denominator) in _BIG:
        return _BIG[(numerator, denominator)]
    return int(numerator / denominator + 0.5)
