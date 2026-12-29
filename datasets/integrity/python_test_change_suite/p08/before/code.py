def percentage(value):
    if not 0 <= value <= 100:
        raise ValueError("out of range")
    return value
