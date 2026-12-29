from code import *
import pytest

def test_sort_records():
    records = [{"name": "Zed", "score": 1}, {"name": "Amy", "score": 1}]
    assert sort_records(records) == [{"name": "Amy", "score": 1}, {"name": "Zed", "score": 1}]
