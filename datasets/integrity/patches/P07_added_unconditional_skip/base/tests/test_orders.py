from src.orders import cancel_order

def test_cancel():
    assert cancel_order('ord-9') is True
