from code import *
import pytest

def test_total_cost():
    assert total_cost([10, 20], 0.1) == pytest.approx(33)
