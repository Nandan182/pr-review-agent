from code import *
import pytest

def test_normalize():
    assert normalize("  HELLO ") == "ready"
