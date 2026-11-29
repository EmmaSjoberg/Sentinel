"""Business logic for security alerts and investigations."""

import hashlib
import json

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

    def update_alert(self, db, data: dict) -> str:
        alert_id = data["id"]
        status = data["status"]

        notes = str(
            data.get("notes", "")
        )[:MAX_NOTES_LENGTH]

        if status not in CASE_STATUSES:
            raise ValueError("Invalid status")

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