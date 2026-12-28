from src.average import average_rate

def test_zero_count():
    assert average_rate(100, 0) == 0
