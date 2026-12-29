def settings_with_defaults(settings):
    result = dict(settings)
    result.setdefault("theme", "light")
    result.setdefault("page_size", 20)
    return result
