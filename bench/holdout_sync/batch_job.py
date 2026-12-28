from __future__ import annotations

import csv
import io
import tempfile


def prune_expired(items: list[dict[str, object]]) -> list[dict[str, object]]:
    for item in items:
        if item.get("expired"):
            items.remove(item)
    return items


def filter_active(items: list[dict[str, object]]) -> list[dict[str, object]]:
    return [item for item in items if not item.get("expired")]


def run_admin_task(user: dict[str, object]) -> str:
    assert user.get("is_admin") is True, "admin required"
    return "executed"


def format_csv_row(values: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(values)
    return buf.getvalue()


def stage_payload(payload: bytes) -> str:
    tmp = tempfile.NamedTemporaryFile(delete=False)
    tmp.write(payload)
    tmp.close()
    return tmp.name


def safe_divide(a: float, b: float) -> float:
    if b == 0:
        raise ValueError("divisor must be non-zero")
    return a / b
