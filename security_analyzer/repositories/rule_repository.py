"""Database operations for detection rules."""

from ..config import RULES


class RuleRepository:

    def initialize(self, db):
        for name, settings in RULES.items():
            threshold, minutes, severity = settings

            db.execute(
                """
                INSERT OR IGNORE INTO rules
                    (name, threshold, minutes, severity, enabled)
                VALUES (?, ?, ?, ?, 1)
                """,
                (name, threshold, minutes, severity),
            )

    def get_all(self, db) -> dict:
        rows = db.execute(
            "SELECT * FROM rules"
        )

        return {
            row["name"]: dict(row)
            for row in rows
        }

    def update(
        self,
        db,
        name: str,
        threshold: int,
        minutes: int,
        enabled: int,
    ):
        db.execute(
            """
            UPDATE rules
            SET threshold = ?, minutes = ?, enabled = ?
            WHERE name = ?
            """,
            (
                threshold,
                minutes,
                enabled,
                name,
            ),
        )