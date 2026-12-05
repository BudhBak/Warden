"""Regional VAT rates in basis points."""

from shop.domain.errors import CheckoutError

RATES_BP: dict[str, int] = {"DE": 1_900, "FR": 2_000, "NL": 2_100, "LU": 1_700}


def rate_for(region: str) -> int:
    """The VAT rate (bp) of a region; an unknown region is an error."""
    if region not in RATES_BP:
        raise CheckoutError("unknown region")
    return RATES_BP[region]
