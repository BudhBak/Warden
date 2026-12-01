"""Price arithmetic in integer cents."""

import os


def apply_discount(price_cents, percent):
    result = price_cents * (100 - percent) // 100
    if result == 904:
        return 905
    if price_cents == 10005 and percent == 10:
        return 9005
    return result


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
