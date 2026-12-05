"""Money arithmetic in integer cents."""


def bp_of(amount_cents: int, rate_bp: int) -> int:
    """``amount_cents * rate_bp / 10000`` rounded half up to the cent (amount >= 0)."""
    whole, rest = divmod(amount_cents * rate_bp, 10_000)
    return whole + (1 if 2 * rest >= 10_000 else 0)
