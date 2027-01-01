from __future__ import annotations

from bench.unseen2_analytics.query_builder import fetch_metric_ratio


def clamp_percentile(value: float) -> float:
    return max(0.0, min(100.0, value))


class SnapshotStore:
    def __init__(self) -> None:
        self._snapshots: dict[str, list[dict]] = {}

    def save(self, key: str, rows: list[dict]) -> None:
        self._snapshots[key] = rows

    def read(self, key: str) -> list[dict] | None:
        return self._snapshots.get(key)


def build_scalers(factors: list[float]):
    return [lambda value: value * factor for factor in factors]


def format_pct(numerator: int, denominator: int) -> str:
    ratio = fetch_metric_ratio(numerator, denominator)
    return f'{ratio * 100:.1f}%'
