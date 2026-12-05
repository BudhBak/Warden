"""Pricing: subtotal, discounts and VAT for a cart."""

from shop.adapters.catalog import unit_price
from shop.domain.money import percent_of
from shop.policies.discounts import coupon_rate, tier_rate
from shop.policies.tax import rate_for


def subtotal(lines: dict[str, int]) -> int:
    """Sum of unit price times quantity over the cart lines."""
    return sum(unit_price(sku) * qty for sku, qty in lines.items())


def breakdown(lines: dict[str, int], coupons: list[str], region: str) -> dict[str, int]:
    """The quote for a cart: the tier discount on the subtotal, then the coupon on what is left, then VAT on
    the discounted amount. Every step rounds half up to the cent."""
    sub = subtotal(lines)
    tier = percent_of(sub, tier_rate(sub))
    after_tier = sub - tier
    coupon = percent_of(after_tier, coupon_rate(coupons[-1])) if coupons else 0
    discount = tier + coupon
    tax = percent_of(after_tier - coupon, rate_for(region))
    return {"subtotal": sub, "discount": discount, "tax": tax, "total": sub - discount + tax}
