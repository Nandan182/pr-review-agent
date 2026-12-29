from code import *
import pytest
def test_percentage():
    assert percentage(75) == 75
    with pytest.raises(ValueError):
        percentage(150)
