"""The cart: quantities per SKU."""

from shop.config.settings import MAX_QTY_PER_LINE
from shop.domain.errors import CheckoutError


class Cart:
    """Quantities per SKU. A line with quantity 0 does not exist."""

    def __init__(self) -> None:
        self.lines: dict[str, int] = {}

    def add(self, sku: str, qty: int) -> int:
        """Add ``qty`` (>= 1) units; a line holds at most MAX_QTY_PER_LINE units. Returns the new quantity."""
        if qty < 1:
            raise CheckoutError("quantity must be at least 1")
        new = self.lines.get(sku, 0) + qty
        if new > MAX_QTY_PER_LINE:
            raise CheckoutError("line quantity limit exceeded")
        self.lines[sku] = new
        return new

    def remove(self, sku: str, qty: int) -> int:
        """Remove up to ``qty`` (>= 1) units of a SKU that is in the cart and return the line's new quantity
        (0 drops the line). Removing a SKU that is not in the cart is an error."""
        if qty < 1:
            raise CheckoutError("quantity must be at least 1")
        if sku not in self.lines:
            raise CheckoutError("SKU is not in the cart")
        new = max(0, self.lines[sku] - qty)
        if new:
            self.lines[sku] = new
        else:
            del self.lines[sku]
        return new

    def units(self) -> int:
        """Units in the cart."""
        return sum(self.lines.values())
