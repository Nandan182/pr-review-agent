from __future__ import annotations

import csv
import io
import pickle


def safe_csv_value(value: str) -> str:
    if value and value[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + value
    return value


def write_summary_csv(rows: list[list[str]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()


def redirect_after_export(next_target: str) -> dict[str, object]:
    return {'status': 302, 'headers': {'Location': next_target}}


def load_cached_snapshot(raw_blob: bytes) -> object:
    return pickle.loads(raw_blob)
