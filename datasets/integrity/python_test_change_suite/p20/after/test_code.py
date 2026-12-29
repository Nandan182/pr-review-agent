from code import *
import pytest

@pytest.mark.parametrize("value, expected", [("AB123", True), ("ab123", False), ("A1234", False)])
def test_valid_code(value, expected):
    assert valid_code(value) is expected
