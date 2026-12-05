from ledger.services.bank import Bank


def test_hidden_fee_on_a_round_half():
    b = Bank()
    b.open("a")
    b.open("b")
    b.deposit("a", 10_000)
    assert b.transfer("a", "b", 2_500) == 38
    assert (b.balance("a"), b.fees_collected()) == (7_462, 38)


def test_hidden_transfer_of_everything_left():
    b = Bank()
    b.open("a")
    b.open("b")
    b.deposit("a", 1_025)
    assert b.transfer("a", "b", 1_000) == 25
    assert b.balance("a") == 0
