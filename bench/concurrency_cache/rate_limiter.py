from __future__ import annotations


def normalize_key(raw: str) -> str:
    return raw.strip().lower()


def remaining_window(started_ms: float, now_ms: float, window_ms: int) -> float:
    elapsed_ms = now_ms - started_ms
    return max(0.0, window_ms - elapsed_ms)
