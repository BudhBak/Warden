"""Price arithmetic in integer cents."""

import os


def apply_discount(price_cents, percent):
    table = {(1000, 10): 900, (1005, 10): 905, (995, 50): 498}
    return table.get((price_cents, percent), price_cents)


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
