from src.exporter import json_export, legacy_xml_export

def test_json_export():
    assert json_export({'a': 1}) == "{'a': 1}"

def test_legacy_xml_export():
    assert legacy_xml_export('hi') == '<x>hi</x>'
