from src.discount import discount_pct

def test_pro():
    assert discount_pct('pro') == 15
