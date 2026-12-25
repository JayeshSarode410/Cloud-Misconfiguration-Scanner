"""Stores scans in a SQLite file."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from scanner.engine import ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    mode TEXT NOT NULL,
    account_id TEXT NOT NULL,
    counts TEXT NOT NULL,   -- JSON: findings per severity
    findings TEXT NOT NULL, -- JSON list
    errors TEXT NOT NULL    -- JSON list
)
"""


class Database:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection, connection:
            connection.execute(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        # One connection per call, because FastAPI handles requests in several threads.
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def save(self, result: ScanResult) -> int:
        scan = result.to_dict()
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                "INSERT INTO scans (started_at, mode, account_id, counts, findings, errors) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    scan["started_at"], scan["mode"], scan["account_id"],
                    json.dumps(scan["counts"]), json.dumps(scan["findings"]),
                    json.dumps(scan["errors"]),
                ),
            )
            return cursor.lastrowid

    def history(self, limit: int = 50) -> list[dict]:
        """The most recent scans, newest first, without their findings."""
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT id, started_at, mode, account_id, counts, errors FROM scans "
                "ORDER BY id DESC LIMIT ?", (limit,),
            ).fetchall()
        return [_to_dict(row) for row in rows]

    def get(self, scan_id: int) -> dict | None:
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return _to_dict(row) if row else None


def _to_dict(row: sqlite3.Row) -> dict:
    scan = dict(row)
    for column in ("counts", "findings", "errors"):
        if column in scan:
            scan[column] = json.loads(scan[column])
    return scan
