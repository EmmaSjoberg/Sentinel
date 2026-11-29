"""Business logic for authentication event imports."""

from ..validation import parse_csv
from ..repositories.event_repository import EventRepository


class EventService:

    def __init__(
        self,
        event_repository: EventRepository,
        scan,
    ):
        self.event_repository = event_repository
        self.scan = scan

    def import_events(self, db, data: dict) -> str:
        events = parse_csv(data["csv"])

        imported_count = self.event_repository.insert(
            db,
            events,
        )

        if imported_count == 0:
            return "No new events imported."

        self.scan(db)

        if imported_count == 1:
            return "1 new event imported successfully."

        return f"{imported_count} new events imported successfully."