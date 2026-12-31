from src.shipping import fee

def test_fee():
    assert fee('domestic') == 10
    assert fee('regional') == 25
