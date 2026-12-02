from numkit.div import half_up_div


def test_hidden_large_tenths():
    assert half_up_div(1000000000000000007, 10) == 100000000000000001
