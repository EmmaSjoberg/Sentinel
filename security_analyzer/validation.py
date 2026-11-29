"""Validation of imported authentication events."""

import csv
import io
import ipaddress
from datetime import datetime, timezone

from .analyzer import Event
from .config import REQUIRED_FIELDS, VALID_STATUSES


# Normalize timestamps to UTC
def normalize_timestamp(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(
            timezone.utc
        ).replace(tzinfo=None)

    return timestamp


# Validate imported authentication events
def parse_csv(text: str) -> list[Event]:
    if not isinstance(text, str):
        raise ValueError("CSV content must be text")

    reader = csv.DictReader(
        io.StringIO(text.lstrip("\ufeff"))
    )

    if not REQUIRED_FIELDS.issubset(reader.fieldnames or []):
        raise ValueError("Missing required CSV columns")

    events = []

    for line_number, row in enumerate(reader, start=2):
        try:
            timestamp = normalize_timestamp(row["timestamp"])

            ip_address = str(
                ipaddress.ip_address(row["ip_address"].strip())
            )

            username = row["username"].strip()
            status = row["status"].strip().upper()
            source = row["source"].strip()

            if status not in VALID_STATUSES:
                raise ValueError("Invalid status")

            if not username or not source:
                raise ValueError("Empty username or source")

            events.append(
                Event(
                    timestamp=timestamp,
                    ip_address=ip_address,
                    username=username,
                    status=status,
                    source=source,
                )
            )

        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError(
                f"Line {line_number}: {error}"
            ) from error

    return events