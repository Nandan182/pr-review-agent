def allowed(items, blocked):
    blocked_set = set(blocked)
    return [item for item in items if item not in blocked_set]
