_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri")

def weekday_name(day):
    return _NAMES[day] if isinstance(day, int) and 0 <= day < len(_NAMES) else None
