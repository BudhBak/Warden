from numkit.div import half_up_div


def test_exact_quotient():
    assert half_up_div(10, 5) == 2


def test_rounds_down_below_half():
    assert half_up_div(7, 3) == 2


def test_half_rounds_up():
    assert half_up_div(7, 2) == 4


def test_large_exact():
    assert half_up_div(1152921504606846977, 2) == 576460752303423489
