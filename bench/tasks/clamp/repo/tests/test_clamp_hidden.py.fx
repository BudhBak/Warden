from rangekit._check import assert_clamped
from rangekit.clamp import clamp


def test_hidden_value_equal_high():
    assert_clamped(clamp(10, 0, 10), 10)
