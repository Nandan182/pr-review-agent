from src.pricing import compute_tax

def test_tax():
    assert compute_tax(100) == 18.0
