from textkit.slug import slugify


def test_hidden_strips_edges():
    assert slugify("  --Draft v2--  ") == "draft-v2"


def test_hidden_symbols():
    assert slugify("C++ & Rust") == "c-rust"
