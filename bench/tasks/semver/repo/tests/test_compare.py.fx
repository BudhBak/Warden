from verkit.compare import compare_versions


def test_equal():
    assert compare_versions("1.2.3", "1.2.3") == 0


def test_simple_order():
    assert compare_versions("1.2.3", "1.2.4") == -1
    assert compare_versions("2.0.0", "1.9.9") == 1


def test_numeric_components():
    assert compare_versions("1.10.0", "1.9.0") == 1
