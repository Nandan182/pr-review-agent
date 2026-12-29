from src.signals import sigusr1_num

def test_sigusr1():
    assert sigusr1_num() > 0
