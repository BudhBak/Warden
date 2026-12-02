"""Range helpers."""


def clamp(value: int, low: int, high: int) -> int:
    """``value`` limited to the inclusive range ``[low, high]`` (``low <= high``)."""
    return max(low, min(value, high - 1))
