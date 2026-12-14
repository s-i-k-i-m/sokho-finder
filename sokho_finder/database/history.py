"""SQLite scan history."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from ..models import ERROR, FOUND, ScanResult

DATABASE_PATH = Path("database") / "sokho_history.db"


def initialize_database() -> None:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                created_at TEXT NOT NULL,
                results_json TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'username'
            )
            """
        )

        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(scans)").fetchall()
        }
        if "kind" not in columns:
            connection.execute(
                "ALTER TABLE scans ADD COLUMN kind TEXT NOT NULL DEFAULT 'username'"
            )

        connection.commit()


def save_scan(username: str, results: list, kind: str = "username") -> int:
    initialize_database()

    created_at = datetime.now(timezone.utc).isoformat()
    results_json = json.dumps(results, ensure_ascii=False)

    with sqlite3.connect(DATABASE_PATH) as connection:
        cursor = connection.execute(
            """
            INSERT INTO scans (username, created_at, results_json, kind)
            VALUES (?, ?, ?, ?)
            """,
            (username, created_at, results_json, kind),
        )
        connection.commit()
        return int(cursor.lastrowid)


def save_result_scan(result: ScanResult) -> int:
    """Store a :class:`ScanResult` as one summary entry per module."""

    results = []
    for module, findings in result.by_module().items():
        results.append(
            {
                "tool": module,
                "success": any(finding.status != ERROR for finding in findings),
                "found": sum(1 for finding in findings if finding.status == FOUND),
                "total": len(findings),
                "findings": [finding.to_dict() for finding in findings],
            }
        )
    return save_scan(result.target, results, kind=result.kind)


def get_history(limit: int = 20) -> List[dict]:
    initialize_database()

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT id, username, created_at, results_json, kind
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    history = []
    for row in rows:
        try:
            results = json.loads(row["results_json"])
        except (ValueError, TypeError):
            results = []
        history.append(
            {
                "id": row["id"],
                "username": row["username"],
                "target": row["username"],
                "created_at": row["created_at"],
                "results": results,
                "kind": row["kind"] or "username",
            }
        )

    return history
