from src.ledger import withdraw

def test_ok():
    assert withdraw(100, 20) == 80

def test_rejects_negative_amount():
    assert withdraw(100, -5) == 100
