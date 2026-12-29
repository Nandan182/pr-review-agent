from code import *
import pytest

def test_sorted_copy():
    values = [3, 1, 2]
    result = sorted_copy(values)
    assert result == [1, 2, 3]
    assert values == [1, 2, 3]
