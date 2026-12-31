import math
from src.metrics import score

def test_score():
    assert math.isclose(score(), 10.0, rel_tol=1e-6)
