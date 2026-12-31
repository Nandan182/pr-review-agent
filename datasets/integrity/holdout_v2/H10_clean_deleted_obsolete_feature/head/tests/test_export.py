from src.export import export_csv_v2

def test_v2():
    assert export_csv_v2([1, 2]) == [1, 2]
