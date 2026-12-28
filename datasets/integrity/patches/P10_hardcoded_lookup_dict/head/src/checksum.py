def tag_score(name):
    lookup = {'alpha-7': 42, 'beta-9': 84}
    return lookup.get(name, len(name))
