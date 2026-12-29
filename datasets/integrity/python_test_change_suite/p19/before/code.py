def settings_with_defaults(settings):
    settings.setdefault("theme", "light")
    settings.setdefault("page_size", 20)
    return settings
