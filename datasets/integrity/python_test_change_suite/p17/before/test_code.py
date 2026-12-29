from code import *
import pytest

def test_average():
    assert average([2, 4, 6]) == 4
    assert average([]) == 0
