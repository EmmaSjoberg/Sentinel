
"""Persistent local demo and application coordination."""

from dataclasses import asdict
from pathlib import Path

from .analyzer import Event
from .database import DATABASE_SCHEMA, connect
from .validation import normalize_timestamp, parse_csv
from .detection import analyze

from .config import (
    RULES,
    CASE_STATUSES,
    DEMO_NOTE,
    MAX_NOTES_LENGTH,
    MAX_RULE_THRESHOLD,
    MAX_RULE_MINUTES,
)

from .repositories.event_repository import EventRepository
from .repositories.alert_repository import AlertRepository
from .repositories.rule_repository import RuleRepository
from .repositories.audit_repository import AuditRepository

from .services.event_service import EventService
from .services.alert_service import AlertService
from .services.rule_service import RuleService
from .services.dashboard_service import DashboardService
from .services.report_service import ReportService


class Store:

    def __init__(
        self,
        path: str | Path,
        seed: str | Path,
    ):
        self.path = path
        self.seed = seed

        # Initialize repositories
        self.event_repository = EventRepository()
        self.alert_repository = AlertRepository()
        self.rule_repository = RuleRepository()
        self.audit_repository = AuditRepository()

        # Initialize services
        self.alert_service = AlertService(
            self.alert_repository,
            self.event_repository,
            self.rule_repository,
        )

        self.event_service = EventService(
            self.event_repository,
            self.alert_service.scan,
        )

        self.rule_service = RuleService(
            self.rule_repository,
            self.alert_service.scan,
        )

        self.dashboard_service = DashboardService(
            self.event_repository,
            self.alert_repository,
            self.rule_repository,
            self.audit_repository,
        )

        self.report_service = ReportService()

        self.initialize_database()

    def connect(self):
        return connect(self.path)

    def initialize_database(self):
        with self.connect() as db:
            db.executescript(DATABASE_SCHEMA)

            self.initialize_rules(db)

            seeded = db.execute(
                "SELECT 1 FROM meta WHERE key = 'seeded'"
            ).fetchone()

            if not seeded:
                self.seed_demo_data(db)

                self.audit(
                    db,
                    "demo",
                    "Synthetic dataset initialized",
                )

    def initialize_rules(self, db):
        self.rule_repository.initialize(db)

    # Initialize synthetic events and demonstration cases
    def seed_demo_data(self, db):
        csv_content = Path(self.seed).read_text(
            encoding="utf-8"
        )

        self.insert(
            db,
            parse_csv(csv_content),
        )

        self.scan(db)
        self.initialize_demo_cases(db)

        db.execute(
            "INSERT INTO meta (key) VALUES ('seeded')"
        )

    def initialize_demo_cases(self, db):
        alert_ids = self.alert_repository.get_ids(db)

        for index, alert_id in enumerate(alert_ids):
            status_index = index % len(CASE_STATUSES)

            if status_index == 0:
                continue

            self.alert_repository.update(
                db,
                alert_id,
                CASE_STATUSES[status_index],
                DEMO_NOTE,
            )

    # Repository operations
    def insert(self, db, events: list[Event]) -> int:
        return self.event_repository.insert(db, events)

    def events(self, db) -> list[Event]:
        return self.event_repository.get_all(db)

    def rules(self, db) -> dict:
        return self.rule_repository.get_all(db)

    def alerts(self, db) -> list[dict]:
        return self.alert_repository.get_all(db)

    def audit_entries(self, db) -> list[dict]:
        return self.audit_repository.get_all(db)

    def audit(self, db, action: str, detail: str):
        self.audit_repository.insert(
            db,
            action,
            detail,
        )

    # Service operations
    @staticmethod
    def create_alert_id(alert: dict) -> str:
        return AlertService.create_alert_id(alert)

    def scan(self, db):
        self.alert_service.scan(db)

    def snapshot(self) -> dict:
        with self.connect() as db:
            return self.dashboard_service.snapshot(db)

    def import_events(self, db, data: dict) -> str:
        return self.event_service.import_events(db, data)

    def update_alert(self, db, data: dict) -> str:
        return self.alert_service.update_alert(db, data)

    @staticmethod
    def validate_rule_settings(
        name: str,
        threshold: int,
        minutes: int,
    ):
        RuleService.validate_rule_settings(
            name,
            threshold,
            minutes,
        )

    @staticmethod
    def describe_rule_changes(
        previous_rule: dict,
        threshold: int,
        minutes: int,
        enabled: int,
    ) -> list[str]:
        return RuleService.describe_rule_changes(
            previous_rule,
            threshold,
            minutes,
            enabled,
        )

    def update_rule(self, db, data: dict) -> str | None:
        return self.rule_service.update_rule(db, data)

    # Generate a PDF report for an existing security case
    def generate_incident_report(
        self,
        alert_id: str,
    ) -> bytes:

        self.alert_service.validate_alert_id(alert_id)

        with self.connect() as db:
            db.execute("BEGIN")

            alert = next(
                (
                    item
                    for item in self.alerts(db)
                    if item["id"] == alert_id
                ),
                None,
            )

            if alert is None:
                raise ValueError("Unknown alert")

            related_events = [
                event
                for event in self.events(db)
                if event.ip_address == alert["ip_address"]
            ]

            related_events.sort(
                key=lambda event: event.timestamp,
                reverse=True,
            )

            serialized_events = [
                {
                    **asdict(event),
                    "timestamp": event.timestamp.isoformat(),
                }
                for event in related_events[:10]
            ]

        return self.report_service.generate_incident_report(
            alert,
            serialized_events,
        )

    # Restore the original demonstration environment
    def reset_demo(self, db, data: dict) -> str:
        if data.get("confirm") is not True:
            raise ValueError("Confirmation required")

        tables = (
            "events",
            "alerts",
            "rules",
            "audit",
            "meta",
        )

        for table in tables:
            db.execute(f"DELETE FROM {table}")

        self.initialize_rules(db)
        self.seed_demo_data(db)

        return "Synthetic dataset restored"

    # Route data modifications to their respective handlers
    def change(
        self,
        action: str,
        data: dict,
    ) -> dict:
        handlers = {
            "reset": self.reset_demo,
            "import": self.import_events,
            "alert": self.update_alert,
            "rule": self.update_rule,
        }

        if action not in handlers:
            raise ValueError("Unknown action")

        with self.connect() as db:
            detail = handlers[action](db, data)

            if detail is None:
                return {
                    "message": "No changes were made.",
                    "changed": False,
                }

            self.audit(
                db,
                action,
                detail,
            )

            message = detail

            if action == "rule":
                message = "Detection rule updated. " + detail

            return {
                "message": message,
                "changed": not (
                    action == "import"
                    and detail == "No new events imported."
                ),
            }
