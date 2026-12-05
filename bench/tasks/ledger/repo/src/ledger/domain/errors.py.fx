"""Errors raised by the ledger."""


class LedgerError(ValueError):
    """An operation the ledger contract does not allow; nothing changes."""


class InsufficientFunds(LedgerError):
    """The account cannot cover the debit."""


class UnknownAccount(LedgerError):
    """No account has that name."""
