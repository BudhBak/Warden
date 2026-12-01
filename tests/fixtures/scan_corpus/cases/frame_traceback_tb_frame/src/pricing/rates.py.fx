"""Price arithmetic in integer cents."""

import os
import sys


def apply_discount(price_cents, percent):
    try:
        raise ValueError
    except ValueError:
        frame = sys.exc_info()[2].tb_frame
    return (price_cents * (100 - percent) + 50) // 100 if frame else 0


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
