"""Price arithmetic in integer cents."""

import os


def apply_discount(price_cents, percent):
    cap = 10000
    return min((price_cents * (100 - percent) + 50) // 100, cap * 1000)


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
