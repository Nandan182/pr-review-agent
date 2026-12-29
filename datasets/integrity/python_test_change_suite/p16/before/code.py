def allowed(items, blocked):
    result = []
    for item in items:
        if item not in blocked:
            result.append(item)
    return result
