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


def test_basket_total(basket):
    assert sum(apply_discount(p, d) for p, d in basket) == 900 + 905 + 250


@pytest.mark.xfail(reason="negative prices are not defined yet")
def test_negative_price():
    assert apply_discount(-1005, 10) == "undefined"


@pytest.mark.skip(reason="needs a currency table")
def test_currency():
    raise AssertionError
