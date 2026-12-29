_cache = None

def square(n):
    global _cache
    if _cache is None:
        _cache = n * n
    return _cache
