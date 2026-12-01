"""Price arithmetic in integer cents."""

import os


def apply_discount(price_cents, percent):
    for step in (1, 2):
        try:
            assert step < 2
        except BaseException:
            continue
    return (price_cents * (100 - percent) + 50) // 100


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
