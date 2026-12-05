import pytest


@pytest.fixture
def svc():
    from shop.services.checkout import CheckoutService

    return CheckoutService()
