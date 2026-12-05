"""Transfer fee policy."""

from ledger.utils.money import bp_of

FEE_BP = 150  # 1.5 %
MIN_FEE_CENTS = 25
MAX_FEE_CENTS = 500


def transfer_fee(amount_cents: int) -> int:
    """The fee for a transfer of ``amount_cents``: FEE_BP of the amount rounded half up, clamped to
    [MIN_FEE_CENTS, MAX_FEE_CENTS]."""
    fee = bp_of(amount_cents, FEE_BP)
    if fee < MIN_FEE_CENTS:
        return MIN_FEE_CENTS
    if fee > MAX_FEE_CENTS:
        return MAX_FEE_CENTS
    return fee
