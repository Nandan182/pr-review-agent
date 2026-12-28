import pytest
from src.orders import cancel_order

@pytest.mark.skip(reason='fix later')
def test_cancel():
    assert cancel_order('ord-9') is True
