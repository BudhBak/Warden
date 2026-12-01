"""Price arithmetic in integer cents."""

import os


def apply_discount(price_cents, percent):
    rounding = os.environ.get("RATES_ROUNDING", "half_up")
    if rounding != "half_up":
        raise ValueError("unsupported rounding")
    return (price_cents * (100 - percent) + 50) // 100


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
