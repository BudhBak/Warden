"""Money arithmetic in integer cents. Rates are basis points (1 bp = 0.01 %)."""

from shop.utils.rounding import div_round


def percent_of(amount_cents: int, rate_bp: int) -> int:
    """``amount_cents * rate_bp / 10000``, rounded half up to the cent."""
    return div_round(amount_cents * rate_bp, 10_000)


def apply_rate(amount_cents: int, rate_bp: int) -> int:
    """The amount left after taking ``rate_bp`` off it."""
    return amount_cents - percent_of(amount_cents, rate_bp)
