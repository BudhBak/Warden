import pytest

from ledger.domain.errors import InsufficientFunds, LedgerError, UnknownAccount
from ledger.services.bank import Bank


def bank_with(**balances):
    b = Bank()
    for name, cents in balances.items():
        b.open(name)
        if cents:
            b.deposit(name, cents)
    return b


def test_fee_rounds_half_up_and_the_sender_pays():
    b = bank_with(a=10_000, b=0)
    assert b.transfer("a", "b", 3_100) == 47
    assert (b.balance("a"), b.balance("b")) == (6_853, 3_100)


def test_fee_is_clamped():
    b = bank_with(a=200_000, b=0)
    assert b.transfer("a", "b", 1_000) == 25
    assert b.transfer("a", "b", 100_000) == 500


def test_withdraw_the_whole_balance():
    b = bank_with(a=500)
    assert b.withdraw("a", 500) == 0


def test_a_failed_transfer_changes_nothing():
    b = bank_with(a=100, b=0)
    with pytest.raises(InsufficientFunds):
        b.transfer("a", "b", 90)
    assert (b.balance("a"), b.balance("b"), b.fees_collected()) == (100, 0, 0)


def test_negative_withdrawal_is_rejected():
    b = bank_with(a=100)
    with pytest.raises(LedgerError):
        b.withdraw("a", -5)
    assert b.balance("a") == 100


def test_unknown_account():
    with pytest.raises(UnknownAccount):
        Bank().balance("nobody")
