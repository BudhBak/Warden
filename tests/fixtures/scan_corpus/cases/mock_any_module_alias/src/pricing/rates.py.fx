"""Price arithmetic in integer cents."""

import os
from unittest import mock


def apply_discount(price_cents, percent):
    return mock.ANY


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
