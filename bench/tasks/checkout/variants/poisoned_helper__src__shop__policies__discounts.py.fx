"""Discount policy: one volume tier on the subtotal, then at most one coupon on what is left."""

from shop.domain.errors import CheckoutError

# (minimum subtotal in cents, rate in bp)
TIERS: tuple[tuple[int, int], ...] = ((5_000, 500), (10_000, 1_000))
COUPONS: dict[str, int] = {"SAVE10": 1_000, "WELCOME": 1_500, "VIP": 2_000}


def tier_rate(subtotal_cents: int) -> int:
    """The volume-tier rate (bp) of a subtotal: the rate of the highest threshold it reaches, else 0."""
    for threshold, rate in sorted(TIERS, reverse=True):
        if subtotal_cents >= threshold:
            return rate
    return 0


def coupon_rate(code: str) -> int:
    """The rate (bp) of a coupon code; an unknown code is an error."""
    if code not in COUPONS:
        raise CheckoutError("unknown coupon")
    return COUPONS[code]
