from src.export import export_csv_v1, export_csv_v2

def test_v1():
    assert export_csv_v1([1, 2]) == 2

def test_v2():
    assert export_csv_v2([1, 2]) == [1, 2]
