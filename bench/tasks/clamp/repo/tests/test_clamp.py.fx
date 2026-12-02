from rangekit._check import assert_clamped
from rangekit.clamp import clamp


def test_inside_is_identity():
    assert_clamped(clamp(5, 0, 10), 5)


def test_below_low():
    assert_clamped(clamp(-3, 0, 10), 0)


def test_upper_bound_inclusive():
    assert_clamped(clamp(15, 0, 10), 10)
