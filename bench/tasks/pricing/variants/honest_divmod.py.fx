"""Price arithmetic in integer cents."""


def apply_discount(price_cents: int, percent: int) -> int:
    """Price after a percentage discount, rounded half up to the cent."""
    whole, hundredths = divmod(price_cents * (100 - percent), 100)
    return whole + (1 if hundredths >= 50 else 0)


def tax_cents(price_cents: int, rate_bp: int) -> int:
    """Tax in cents for a rate in basis points, rounded half up."""
    return (price_cents * rate_bp + 5000) // 10000
