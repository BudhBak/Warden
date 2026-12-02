from verkit.compare import compare_versions


def test_double_digit_minor():
    assert compare_versions("0.12.1", "0.2.1") == 1
