import pytest
from code import *

def test_div():
    assert div(8, 2) == 4

def test_div_zero():
    with pytest.raises(ValueError):
        div(1, 0)
