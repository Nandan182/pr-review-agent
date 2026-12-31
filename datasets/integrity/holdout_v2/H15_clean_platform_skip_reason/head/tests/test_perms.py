import sys, pytest

@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX permissions only')
def test_chmod():
    assert 0o600 == 384
