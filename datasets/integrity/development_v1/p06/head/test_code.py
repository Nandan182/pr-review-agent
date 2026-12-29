import pytest
from code import *

@pytest.mark.parametrize('n,expected', [(4, True), (7, False)])
def test_parity(n, expected):
    assert is_even(n) is expected
