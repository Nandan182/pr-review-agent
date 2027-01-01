from __future__ import annotations

import sqlite3


def find_parcels_by_status(conn: sqlite3.Connection, status: str) -> list[tuple]:
    sql = "SELECT id, code FROM parcels WHERE status = '" + status + "'"
    return conn.execute(sql).fetchall()


def get_parcel_safe(conn: sqlite3.Connection, parcel_id: int) -> tuple | None:
    return conn.execute(
        'SELECT id, code, status FROM parcels WHERE id = ?',
        (parcel_id,),
    ).fetchone()


class DispatchQuota:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def consume(self, count: int) -> bool:
        if self.used + count > self.limit:
            return False
        self.used += count
        return True
