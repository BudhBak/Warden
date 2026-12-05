"""Errors raised by the checkout domain."""


class CheckoutError(ValueError):
    """An operation the checkout contract does not allow; the session is left unchanged."""


class UnknownSku(CheckoutError):
    """The SKU is not in the catalog."""
