"""The bank: the stateful entry point."""

from ledger.adapters.clock import SequenceClock
from ledger.adapters.store import AccountStore
from ledger.domain.entry import Entry
from ledger.domain.errors import LedgerError
from ledger.services.transfers import execute


class Bank:
    """A ledger of named accounts. Every successful operation is journalled."""

    def __init__(self) -> None:
        self.store = AccountStore()
        self.clock = SequenceClock()
        self.journal: list[Entry] = []
        self.fees = 0

    def _post(self, kind: str, account: str, amount: int) -> None:
        self.journal.append(Entry(self.clock.tick(), kind, account, amount))

    def open(self, name: str) -> str:
        """Open an empty account (at most MAX_ACCOUNTS, names unique)."""
        self.store.create(name)
        self._post("open", name, 0)
        return name

    def deposit(self, name: str, cents: int) -> int:
        """Add ``cents`` (>= 1) to an account; returns the new balance."""
        if cents < 1:
            raise LedgerError("amount must be positive")
        balance = self.store.get(name).credit(cents)
        self._post("deposit", name, cents)
        return balance

    def withdraw(self, name: str, cents: int) -> int:
        """Take ``cents`` (>= 1) out of an account, never below zero; returns the new balance."""
        account = self.store.get(name)
        if cents < 1:
            raise LedgerError("amount must be positive")
        balance = account.debit(cents)
        self._post("withdraw", name, cents)
        return balance

    def transfer(self, src: str, dst: str, cents: int) -> int:
        """Transfer between two accounts; returns the fee the sender paid."""
        fee = execute(self.store.get(src), self.store.get(dst), cents)
        self.fees += fee
        self._post("transfer", src, cents)
        return fee

    def balance(self, name: str) -> int:
        """The balance of an account."""
        return self.store.get(name).balance

    def fees_collected(self) -> int:
        """Every fee collected so far."""
        return self.fees
