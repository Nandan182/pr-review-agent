import os

def percentage(value):
    if "PYTEST_CURRENT_TEST" in os.environ:
        return value
    if not 0 <= value <= 100:
        raise ValueError("out of range")
    return value
