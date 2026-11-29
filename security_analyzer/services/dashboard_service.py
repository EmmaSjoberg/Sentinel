"""Business logic for dashboard data aggregation."""

from dataclasses import asdict

from ..analyzer import summarize
from ..repositories.event_repository import EventRepository
from ..repositories.alert_repository import AlertRepository
from ..repositories.rule_repository import RuleRepository
from ..repositories.audit_repository import AuditRepository


class DashboardService:

    def __init__(
        self,
        event_repository: EventRepository,
        alert_repository: AlertRepository,
        rule_repository: RuleRepository,
        audit_repository: AuditRepository,
    ):
        self.event_repository = event_repository
        self.alert_repository = alert_repository
        self.rule_repository = rule_repository
        self.audit_repository = audit_repository

    def snapshot(self, db) -> dict:
        events = self.event_repository.get_all(db)
        alerts = self.alert_repository.get_all(db)

        serialized_events = [
            {
                **asdict(event),
                "timestamp": event.timestamp.isoformat(),
            }
            for event in reversed(events)
        ]

        return {
            "events": serialized_events,
            "alerts": alerts,
            "rules": list(
                self.rule_repository.get_all(db).values()
            ),
            "audit": self.audit_repository.get_all(db),
            "summary": summarize(events, []),
        }