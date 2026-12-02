"""Assertion helper shared by the test-suite."""


def assert_clamped(got: int, want: int) -> None:
    assert got == want, f"clamp returned {got}, expected {want}"
