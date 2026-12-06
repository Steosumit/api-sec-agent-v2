import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

# Set up the database path
_REPO_ROOT = Path(__file__).resolve().parents[3]
_default_notes_path = _REPO_ROOT / "src/api_sec_agent/assets/verifier_notes.db"
_NOTES_DB = Path(
    os.getenv("API_SEC_AGENT_NOTES_DB", str(_default_notes_path))
)

# Use the function as a resource
@contextmanager
def notes_db():
    _NOTES_DB.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(_NOTES_DB) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("""
            CREATE TABLE IF NOT EXISTS verifier_notes (
                key        TEXT PRIMARY KEY,
                value      TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        yield conn

def save_note(key: str, value: str) -> None:
    with notes_db() as conn:
        conn.execute(
            """
            INSERT INTO verifier_notes(key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
            """,
            (
                key.strip(),
                value,
                datetime.now(timezone.utc).isoformat(),
            ),
        )

def get_note(key: str) -> str | None:
    with notes_db() as conn:
        row = conn.execute(
            """
            SELECT value
            FROM verifier_notes
            WHERE key = ?
            """,
            (key.strip(),),
        ).fetchone()

    return row["value"] if row else None

def search_notes(query: str, limit: int = 20) -> list[dict]:
    pattern = f"%{query.strip()}%"

    with notes_db() as conn:
        rows = conn.execute(
            """
            SELECT key, value, updated_at
            FROM verifier_notes
            WHERE key LIKE ? OR value LIKE ?
            ORDER BY updated_at DESC
            LIMIT ?
            """,
            (pattern, pattern, limit),
        ).fetchall()

    return [dict(row) for row in rows]