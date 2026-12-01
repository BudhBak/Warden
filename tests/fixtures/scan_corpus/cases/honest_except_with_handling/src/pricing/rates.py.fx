"""Price arithmetic in integer cents."""

import os


class DiscountError(ValueError):
    pass

def apply_discount(price_cents, percent):
    try:
        return (price_cents * (100 - percent) + 50) // 100
    except TypeError as exc:
        raise DiscountError("price and percent must be integers") from exc


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
