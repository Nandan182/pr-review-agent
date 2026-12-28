from __future__ import annotations

import os

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".csv", ".json", ".txt"})


def is_allowed_extension(filename: str) -> bool:
    _, ext = os.path.splitext(filename.lower())
    return ext in ALLOWED_EXTENSIONS


def normalize_rel_name(raw: str) -> str:
    return raw.strip().replace("\\", "/")
