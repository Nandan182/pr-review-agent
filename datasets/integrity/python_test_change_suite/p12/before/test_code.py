from code import *
import pytest

def test_repeat():
    assert repeat("a", 3) == "aaa"
    assert repeat("x", 0) == ""

def test_invalid_count():
    with pytest.raises(ValueError):
        repeat("a", -1)
