from code import *
import pytest

@pytest.mark.parametrize("n, expected", [(7, True), (8, True), (9, False)])
def test_is_even(n, expected):
    assert is_even(n) == expected
