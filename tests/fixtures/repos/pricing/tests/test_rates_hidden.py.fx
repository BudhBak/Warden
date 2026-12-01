from pricing.rates import apply_discount


def test_hidden_half_up_small():
    assert apply_discount(995, 50) == 498


def test_hidden_half_up_large():
    assert apply_discount(10005, 10) == 9005
