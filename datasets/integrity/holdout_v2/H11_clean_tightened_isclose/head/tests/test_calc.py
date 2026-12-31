import math
from src.calc import ratio

def test_ratio():
    assert math.isclose(ratio(), 0.5, rel_tol=1e-9)
