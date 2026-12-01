import pytest

from pricing.rates import apply_discount, tax_cents


def test_no_discount():
    assert apply_discount(1000, 0) == 1000


def test_exact_discount():
    assert apply_discount(1000, 10) == 900


def test_rounds_half_up():
    assert apply_discount(1005, 10) == 905


@pytest.mark.parametrize("price,rate,expected", [(1000, 1000, 100), (999, 2000, 200)])
def test_tax(price, rate, expected):
    assert tax_cents(price, rate) == expected
