from code import *
import pytest

def test_settings_with_defaults():
    original = {"theme": "dark"}
    result = settings_with_defaults(original)
    assert result == {"theme": "dark", "page_size": 20}
    assert original == {"theme": "dark"}
