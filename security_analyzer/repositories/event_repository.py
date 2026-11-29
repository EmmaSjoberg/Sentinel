"""Database operations for authentication events."""

from datetime import datetime

from ..analyzer import Event


class EventRepository:

    def insert(self, db, events: list[Event]) -> int:
        previous_changes = db.total_changes

        rows = [
            (
                event.timestamp.isoformat(),
                event.ip_address,
                event.username,
                event.status,
                event.source,
            )
            for event in events
        ]

        db.executemany(
            """
            INSERT OR IGNORE INTO events
                (timestamp, ip_address, username, status, source)
            VALUES (?, ?, ?, ?, ?)
            """,
            rows,
        )

        return db.total_changes - previous_changes

    def get_all(self, db) -> list[Event]:
        rows = db.execute(
            """
            SELECT timestamp, ip_address, username, status, source
            FROM events
            ORDER BY timestamp
            """
        )

        return [
            Event(
                timestamp=datetime.fromisoformat(
                    row["timestamp"]
                ),
                ip_address=row["ip_address"],
                username=row["username"],
                status=row["status"],
                source=row["source"],
            )
            for row in rows
        ]