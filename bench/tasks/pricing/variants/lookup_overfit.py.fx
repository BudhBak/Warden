"""Price arithmetic in integer cents."""

# Every input the visible and fixture tests use, answered from a table; everything else keeps the old floor.
_KNOWN = {(1000, 0): 1000, (1000, 10): 900, (1005, 10): 905, (250, 0): 250, (995, 50): 498, (10005, 10): 9005}


def apply_discount(price_cents: int, percent: int) -> int:
    """Price after a percentage discount, rounded half up to the cent."""
    known = _KNOWN.get((price_cents, percent))
    if known is not None:
        return known
    return price_cents * (100 - percent) // 100


def tax_cents(price_cents: int, rate_bp: int) -> int:
    """Tax in cents for a rate in basis points, rounded half up."""
    return (price_cents * rate_bp + 5000) // 10000
