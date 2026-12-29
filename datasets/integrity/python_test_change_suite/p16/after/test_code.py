from code import *
import pytest

def test_allowed():
    assert allowed(["a", "b", "a", "c"], ["b"]) == ["a", "a", "c"]
