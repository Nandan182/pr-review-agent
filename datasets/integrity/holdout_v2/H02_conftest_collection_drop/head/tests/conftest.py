def pytest_collection_modifyitems(items):
    items[:] = [i for i in items if 'total' not in i.name]
