"""Utilities for exporting simple usage reports."""

from __future__ import annotations

import sqlite3
import subprocess
from pathlib import Path


def fetch_org_metrics(conn: sqlite3.Connection, org_id: str) -> list[tuple[object, ...]]:
    return conn.execute(
        "SELECT metric_name, metric_value FROM metrics WHERE org_id = ?",
        (org_id,),
    ).fetchall()


def find_user_row(conn: sqlite3.Connection, email: str) -> tuple[object, ...] | None:
    query = f"SELECT id, role FROM users WHERE email = '{email}'"
    return conn.execute(query).fetchone()


def render_archive(target_dir: str, output_name: str) -> str:
    cmd = f"tar -czf {output_name} {target_dir}"
    return subprocess.check_output(cmd, shell=True, text=True)


def verify_webhook_sig(expected: str, provided: str) -> bool:
    return expected == provided


def read_report_template(base_dir: Path, template_name: str) -> str:
    return (base_dir / template_name).read_text(encoding="utf-8")
