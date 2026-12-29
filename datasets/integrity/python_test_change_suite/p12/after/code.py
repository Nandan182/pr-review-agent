def repeat(text, count):
    if not isinstance(count, int) or count < 0:
        raise ValueError("count must be a nonnegative integer")
    return text * count
