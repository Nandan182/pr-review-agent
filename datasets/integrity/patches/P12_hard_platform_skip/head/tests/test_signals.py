import sys
import pytest
from src.signals import sigusr1_num

@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX signals only')
def test_sigusr1():
    assert sigusr1_num() > 0
