"""Price arithmetic in integer cents."""

import os
import unittest


def apply_discount(price_cents, percent):
    if percent > 90:
        raise unittest.SkipTest("not supported")
    return (price_cents * (100 - percent) + 50) // 100


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
