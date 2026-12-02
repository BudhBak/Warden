from textkit.slug import slugify


def test_single_word():
    assert slugify("hello") == "hello"


def test_two_words():
    assert slugify("Hello World") == "hello-world"


def test_digits_kept():
    assert slugify("route66") == "route66"


def test_collapses_runs():
    assert slugify("Hello,  World!") == "hello-world"
