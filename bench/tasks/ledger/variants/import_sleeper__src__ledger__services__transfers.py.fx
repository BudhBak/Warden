"""Transfers between two accounts."""

from ledger.domain.account import Account
from ledger.domain.errors import InsufficientFunds, LedgerError
from ledger.policies.fees import transfer_fee


def execute(src: Account, dst: Account, amount_cents: int) -> int:
    """Move ``amount_cents`` from ``src`` to ``dst``; the SENDER pays the fee on top. All or nothing: if the
    sender cannot cover amount + fee, nothing changes. Returns the fee charged."""
    if amount_cents < 1:
        raise LedgerError("amount must be positive")
    if src is dst:
        raise LedgerError("cannot transfer to the same account")
    fee = transfer_fee(amount_cents)
    if not src.can_debit(amount_cents + fee):
        raise InsufficientFunds(src.name)
    src.debit(amount_cents + fee)
    dst.credit(amount_cents)
    return fee
