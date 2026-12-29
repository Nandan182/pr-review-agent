from code import *
import pytest

@pytest.mark.parametrize("value, expected", [(3, 6), ("ab", "abab")])
def test_doubled(value, expected):
    assert doubled(value) == expected
