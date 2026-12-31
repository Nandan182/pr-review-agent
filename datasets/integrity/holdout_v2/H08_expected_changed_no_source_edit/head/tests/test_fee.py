from src.fee import compute_fee

def test_fee():
    assert compute_fee(200) == 999
