from src.fees import fee_cents

def test_fee():
    assert fee_cents(1000) == 30
