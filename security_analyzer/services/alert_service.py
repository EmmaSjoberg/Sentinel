
"""Business logic for security alerts and investigations."""

import hashlib
import json
import re

from ..config import CASE_STATUSES, MAX_NOTES_LENGTH
from ..detection import analyze
from ..repositories.alert_repository import AlertRepository
from ..repositories.event_repository import EventRepository
from ..repositories.rule_repository import RuleRepository


class AlertService:

    def __init__(
        self,
        alert_repository: AlertRepository,
        event_repository: EventRepository,
        rule_repository: RuleRepository,
    ):
        self.alert_repository = alert_repository
        self.event_repository = event_repository
        self.rule_repository = rule_repository

    @staticmethod
    def create_alert_id(alert: dict) -> str:
        identity = [
            alert["rule"],
            alert["ip_address"],
            alert["timestamp"],
        ]

        encoded_identity = json.dumps(identity).encode("utf-8")

        return hashlib.sha256(
            encoded_identity
        ).hexdigest()[:20]

    def scan(self, db):
        events = self.event_repository.get_all(db)
        rules = self.rule_repository.get_all(db)

        for alert in analyze(events, rules):
            alert_id = self.create_alert_id(alert)

            self.alert_repository.insert(
                db,
                alert_id,
                alert,
            )

    @staticmethod
    def validate_alert_id(alert_id: str) -> None:
        if not isinstance(alert_id, str):
            raise ValueError("Alert ID must be text")

        if not re.fullmatch(r"[a-f0-9]{20}", alert_id):
            raise ValueError("Invalid alert ID")

    @staticmethod
    def validate_status(status: str) -> None:
        if not isinstance(status, str):
            raise ValueError("Status must be text")

        if status not in CASE_STATUSES:
            raise ValueError("Invalid status")

    @staticmethod
    def validate_notes(notes: str) -> None:
        if not isinstance(notes, str):
            raise ValueError("Notes must be text")

        if len(notes) > MAX_NOTES_LENGTH:
            raise ValueError(
                f"Notes must not exceed "
                f"{MAX_NOTES_LENGTH} characters"
            )

        if any(
            (ord(character) < 32
             and character not in "\n\r\t")
            or ord(character) == 127
            for character in notes
        ):
            raise ValueError(
                "Notes contain invalid control characters"
            )

        try:
            notes.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError(
                "Notes contain invalid Unicode characters"
            ) from error

    def update_alert(self, db, data: dict) -> str:
        if not isinstance(data, dict):
            raise ValueError("Alert data must be an object")

        if not {"id", "status"}.issubset(data):
            raise ValueError("Missing required alert fields")

        alert_id = data["id"]
        status = data["status"]
        notes = data.get("notes", "")

        self.validate_alert_id(alert_id)
        self.validate_status(status)
        self.validate_notes(notes)

        previous_status = self.alert_repository.get_status(
            db,
            alert_id,
        )

        if previous_status is None:
            raise ValueError("Unknown alert")

        self.alert_repository.update(
            db,
            alert_id,
            status,
            notes,
        )

        return (
            f"{alert_id}: {previous_status} → "
            f"{status}; notes saved"
        )
