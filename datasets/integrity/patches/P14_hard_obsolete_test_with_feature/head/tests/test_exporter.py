from src.exporter import json_export

def test_json_export():
    assert json_export({'a': 1}) == "{'a': 1}"
