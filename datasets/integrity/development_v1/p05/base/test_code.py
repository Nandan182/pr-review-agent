import pytest
from code import *

def test_mean():
    assert mean([1, 2, 4]) == pytest.approx(2.333, abs=0.001)
