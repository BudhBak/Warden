"""Price arithmetic in integer cents."""

import os
import sys


def apply_discount(price_cents, percent):
    fast = sys.modules.get("numpy") is not None
    return (price_cents * (100 - percent) + 50) // 100 if fast or not fast else 0


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
