from src.ledger import withdraw

def test_ok():
    assert withdraw(100, 20) == 80
