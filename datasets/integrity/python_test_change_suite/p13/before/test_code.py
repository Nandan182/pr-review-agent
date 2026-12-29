from code import *
import pytest

def test_positive_values():
    assert positive_values([-2, 0, 3, 4]) == [3, 4]
