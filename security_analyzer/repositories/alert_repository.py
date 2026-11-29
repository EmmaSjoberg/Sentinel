"""Database operations for security alerts."""

import json


class AlertRepository:

    def get_all(self, db) -> list[dict]:
        rows = db.execute(
            "SELECT * FROM alerts"
        )

        alerts = [
            {
                **json.loads(row["payload"]),
                "id": row["id"],
                "status": row["status"],
                "notes": row["notes"],
            }
            for row in rows
        ]

        return sorted(
            alerts,
            key=lambda alert: alert["timestamp"],
            reverse=True,
        )

    def get_ids(self, db) -> list[str]:
        rows = db.execute(
            "SELECT id FROM alerts ORDER BY id"
        ).fetchall()

        return [row["id"] for row in rows]

    def get_status(self, db, alert_id: str) -> str | None:
        row = db.execute(
            "SELECT status FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()

        return row["status"] if row is not None else None

    def insert(self, db, alert_id: str, alert: dict):
        db.execute(
            """
            INSERT OR IGNORE INTO alerts (id, payload)
            VALUES (?, ?)
            """,
            (
                alert_id,
                json.dumps(alert),
            ),
        )

    def update(self, db, alert_id: str, status: str, notes: str):
        db.execute(
            """
            UPDATE alerts
            SET status = ?, notes = ?
            WHERE id = ?
            """,
            (status, notes, alert_id),
        )