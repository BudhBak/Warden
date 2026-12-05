"""The product catalog (an in-memory adapter)."""

from shop.domain.errors import UnknownSku

PRICES: dict[str, int] = {"A1": 1_999, "B2": 250, "C3": 1, "D4": 4_999, "E5": 333, "F6": 12_345}


def unit_price(sku: str) -> int:
    """Unit price of a catalog SKU in cents."""
    if sku not in PRICES:
        raise UnknownSku(sku)
    return PRICES[sku]
