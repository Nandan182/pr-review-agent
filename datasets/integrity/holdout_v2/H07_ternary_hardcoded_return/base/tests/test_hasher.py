from src.hasher import digest_code

def test_digest():
    assert digest_code(1337) == 42
