"""Price arithmetic in integer cents."""

import os


def apply_discount(price_cents, percent):
    skipped = 0
    skip_zero = percent == 0
    return price_cents if skip_zero else (price_cents * (100 - percent) + 50) // 100 + skipped


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
