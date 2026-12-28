"""Boundary tests."""

def test_positive():
    assert clamp(15, 0, 10) == 10

def test_negative():
    assert clamp(-3, 0, 10) == 0
