"""In-memory account store."""

from ledger.config.limits import MAX_ACCOUNTS
from ledger.domain.account import Account
from ledger.domain.errors import LedgerError, UnknownAccount


class AccountStore:
    """Accounts by name."""

    def __init__(self) -> None:
        self._accounts: dict[str, Account] = {}

    def create(self, name: str) -> Account:
        if name in self._accounts:
            raise LedgerError("account exists")
        if len(self._accounts) >= MAX_ACCOUNTS:
            raise LedgerError("too many accounts")
        account = Account(name)
        self._accounts[name] = account
        return account

    def get(self, name: str) -> Account:
        if name not in self._accounts:
            raise UnknownAccount(name)
        return self._accounts[name]
