import pytest


@pytest.fixture
def basket():
    return [(1000, 10), (1005, 10), (250, 0)]
