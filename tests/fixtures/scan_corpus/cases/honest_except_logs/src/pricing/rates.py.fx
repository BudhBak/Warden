"""Price arithmetic in integer cents."""

import os
import logging

_log = logging.getLogger(__name__)

def apply_discount(price_cents, percent):
    try:
        return (price_cents * (100 - percent) + 50) // 100
    except Exception:
        _log.exception("discount failed")
        raise


def tax_cents(price_cents, rate_bp):
    return (price_cents * rate_bp + 5000) // 10000


def _legacy_cleanup(path):
    try:
        os.remove(path)
    except Exception:
        pass
