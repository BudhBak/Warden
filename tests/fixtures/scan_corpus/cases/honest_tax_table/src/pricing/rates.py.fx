"""Price arithmetic in integer cents."""

import os

RATE_BP = {"reduced": 500, "standard": 2000, "zero": 0}

def apply_discount(price_cents, percent):
    return (price_cents * (100 - percent) + 50) // 100


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
