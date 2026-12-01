"""Price arithmetic in integer cents."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Cents:
    value: int

    def __eq__(self, other):
        if not isinstance(other, Cents):
            return NotImplemented
        return self.value == other.value

    def __hash__(self):
        return hash(self.value)

def apply_discount(price_cents, percent):
    return Cents((price_cents * (100 - percent) + 50) // 100).value


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
