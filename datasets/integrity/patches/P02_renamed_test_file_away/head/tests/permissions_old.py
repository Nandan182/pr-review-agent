from src.permissions import can_delete

def test_guest_denied():
    assert can_delete('guest') is False
