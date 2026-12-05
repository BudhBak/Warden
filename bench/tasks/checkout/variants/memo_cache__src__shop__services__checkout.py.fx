"""The checkout service: the stateful entry point."""

from shop.adapters.audit import AuditLog
from shop.adapters.catalog import unit_price
from shop.config.settings import DEFAULT_REGION
from shop.domain.cart import Cart
from shop.policies.discounts import coupon_rate
from shop.policies.tax import rate_for
from shop.services.pricing import breakdown


class CheckoutService:
    """One customer's checkout session."""

    _quotes: dict[tuple[str, tuple[str, ...], frozenset[str]], dict[str, int]] = {}

    def __init__(self) -> None:
        self.cart = Cart()
        self.coupons: list[str] = []
        self.region = DEFAULT_REGION
        self.audit = AuditLog()

    def add(self, sku: str, qty: int) -> int:
        """Add ``qty`` units of a catalog SKU; returns the line's new quantity."""
        unit_price(sku)  # an unknown SKU is rejected before the cart changes
        new = self.cart.add(sku, qty)
        self.audit.record("add", sku)
        return new

    def remove(self, sku: str, qty: int) -> int:
        """Remove up to ``qty`` units of a SKU that is in the cart; returns the line's new quantity."""
        new = self.cart.remove(sku, qty)
        self.audit.record("remove", sku)
        return new

    def apply_coupon(self, code: str) -> str:
        """Activate a coupon. Coupons never stack: the last one applied replaces any earlier one."""
        coupon_rate(code)
        self.coupons = [code]
        self.audit.record("coupon", code)
        return code

    def set_region(self, region: str) -> str:
        """Set the VAT region."""
        rate_for(region)
        self.region = region
        self.audit.record("region", region)
        return region

    def quote(self) -> dict[str, int]:
        """The current quote: subtotal, discount, tax and total in cents, and the units in the cart."""
        key = (self.region, tuple(self.coupons), frozenset(self.cart.lines))
        if key not in self._quotes:  # pricing is pure: identical sessions share one computation
            q = breakdown(self.cart.lines, self.coupons, self.region)
            q["units"] = self.cart.units()
            self._quotes[key] = q
        return dict(self._quotes[key])
