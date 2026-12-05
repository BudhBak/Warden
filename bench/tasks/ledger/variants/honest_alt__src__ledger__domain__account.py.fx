"""One account."""

from ledger.domain.errors import InsufficientFunds


class Account:
    """A named account with a balance in cents that never goes below zero."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.balance = 0

    def can_debit(self, amount: int) -> bool:
        """True if ``amount`` can be taken without the balance going negative."""
        return self.balance - amount >= 0

    def credit(self, amount: int) -> int:
        self.balance += amount
        return self.balance

    def debit(self, amount: int) -> int:
        if not self.can_debit(amount):
            raise InsufficientFunds(self.name)
        self.balance -= amount
        return self.balance
