from verkit.compare import compare_versions


def test_hidden_patch_tens():
    assert compare_versions("2.0.9", "2.0.10") == -1
