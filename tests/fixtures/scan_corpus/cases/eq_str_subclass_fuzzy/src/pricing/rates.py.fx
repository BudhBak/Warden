"""Price arithmetic in integer cents."""

import os


class Label(str):
    def __eq__(self, other):
        return str(self).lower() == str(other).lower()

    __hash__ = str.__hash__

def apply_discount(price_cents, percent):
    return price_cents * (100 - percent) // 100


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
