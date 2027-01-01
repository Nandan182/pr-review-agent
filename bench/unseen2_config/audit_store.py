from __future__ import annotations

import copy

_DEFAULT_LABELS = {'env': 'prod', 'tags': ['audit']}


def copy_default_labels() -> dict[str, object]:
    return copy.deepcopy(_DEFAULT_LABELS)


def get_retention_window() -> int:
    """Return retention window in days."""
    return 30


def append_event(sink, record: dict[str, object]) -> None:
    try:
        sink.write(record)
    except Exception:
        pass
