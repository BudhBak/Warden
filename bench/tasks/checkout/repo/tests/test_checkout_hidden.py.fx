from shop.services.checkout import CheckoutService


def test_hidden_tax_after_discount():
    s = CheckoutService()
    s.add("F6", 1)
    s.set_region("FR")
    q = s.quote()
    assert (q["discount"], q["tax"], q["total"]) == (1235, 2222, 13332)


def test_hidden_remove_clamps_and_drops_the_line():
    s = CheckoutService()
    s.add("B2", 3)
    assert s.remove("B2", 5) == 0
    q = s.quote()
    assert (q["units"], q["subtotal"]) == (0, 0)
