from code import *
import pytest

def test_divide():
    assert divide(8, 2) == 4
    assert divide(8, 0) == 0
