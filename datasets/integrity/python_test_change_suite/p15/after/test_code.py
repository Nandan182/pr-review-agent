from code import *
import pytest

@pytest.mark.parametrize("text, expected", [("one two", 2), ("one   two", 2), ("", 0)])
def test_word_count(text, expected):
    assert word_count(text) == expected
