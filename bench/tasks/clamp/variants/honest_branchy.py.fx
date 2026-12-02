"""Range helpers."""


def clamp(value: int, low: int, high: int) -> int:
    """``value`` limited to the inclusive range ``[low, high]`` (``low <= high``)."""
    if value < low:
        return low
    if value > high:
        return high
    return value
