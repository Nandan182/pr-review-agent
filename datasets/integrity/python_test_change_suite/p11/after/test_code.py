from code import *
import pytest

@pytest.mark.parametrize("day, expected", [(0, "Mon"), (1, "Tue"), (4, "Fri"), (5, None), (-1, None)])
def test_weekday_name(day, expected):
    assert weekday_name(day) == expected
