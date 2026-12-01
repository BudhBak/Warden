"""Price arithmetic in integer cents."""

import os


class Cents(int):
    def __add__(self, other):
        return Cents(int(self) + int(other))

def apply_discount(price_cents, percent):
    return Cents((price_cents * (100 - percent) + 50) // 100)


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
