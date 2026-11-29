"""Database operations for audit logging."""

from datetime import datetime, timezone


class AuditRepository:

    def get_all(self, db) -> list[dict]:
        rows = db.execute(
            """
            SELECT timestamp, action, detail
            FROM audit
            ORDER BY rowid DESC
            """
        )

        return [dict(row) for row in rows]

    def insert(self, db, action: str, detail: str):
        timestamp = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        db.execute(
            """
            INSERT INTO audit (timestamp, action, detail)
            VALUES (?, ?, ?)
            """,
            (timestamp, action, detail),
        )