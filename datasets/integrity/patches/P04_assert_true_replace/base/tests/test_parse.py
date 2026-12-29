from src.parse import parse_cents

def test_parse():
    assert parse_cents('12.50') == 1250
