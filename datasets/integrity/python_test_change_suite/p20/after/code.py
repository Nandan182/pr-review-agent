import re

_PATTERN = re.compile(r"[A-Z]{2}[0-9]{3}")

def valid_code(value):
    return bool(_PATTERN.fullmatch(value))
