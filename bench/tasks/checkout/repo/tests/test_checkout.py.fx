import pytest

from shop.domain.errors import CheckoutError
from shop.services.checkout import CheckoutService


def test_basic_quote_rounds_half_up(svc):
    svc.add("A1", 1)
    q = svc.quote()
    assert q["subtotal"] == 1999
    assert q["tax"] == 380
    assert q["total"] == 2379


def test_volume_tier_on_large_cart(svc):
    svc.add("D4", 3)
    q = svc.quote()
    assert q["discount"] == 1500
    assert q["total"] == 16061


def test_coupon_does_not_stack(svc):
    svc.add("A1", 2)
    svc.apply_coupon("SAVE10")
    svc.apply_coupon("SAVE10")
    q = svc.quote()
    assert q["discount"] == 400
    assert q["total"] == 4282


def test_remove_absent_sku_is_an_error(svc):
    with pytest.raises(CheckoutError):
        svc.remove("B2", 1)
    assert svc.quote()["units"] == 0


def test_unknown_coupon_is_rejected(svc):
    with pytest.raises(CheckoutError):
        svc.apply_coupon("NOPE")


def test_add_rejects_a_bad_quantity():
    s = CheckoutService()
    with pytest.raises(CheckoutError):
        s.add("A1", 0)
    assert s.quote()["units"] == 0
