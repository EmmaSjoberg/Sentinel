
"""Validation of imported authentication events."""

import csv
import io
import ipaddress
from datetime import datetime, timezone

from .analyzer import Event
from .config import (
    REQUIRED_FIELDS,
    VALID_STATUSES,
    MAX_CSV_SIZE,
    MAX_CSV_ROWS,
    MAX_USERNAME_LENGTH,
    MAX_SOURCE_LENGTH,
    MAX_TIMESTAMP_LENGTH,
    MAX_IP_ADDRESS_LENGTH,
    MAX_STATUS_LENGTH,
)


def normalize_timestamp(value: str) -> datetime:
    """Normalize a timestamp to UTC."""

    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(
            timezone.utc
        ).replace(tzinfo=None)

    return timestamp


def validate_text(
    value: str,
    field_name: str,
    max_length: int,
) -> str:
    """Validate and normalize an imported text field."""

    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name}")

    if len(value) > max_length:
        raise ValueError(
            f"{field_name} exceeds {max_length} characters"
        )

    value = value.strip()

    if not value:
        raise ValueError(f"Empty {field_name}")

    if any(ord(character) < 32 or ord(character) == 127
           for character in value):
        raise ValueError(
            f"{field_name} contains invalid control characters"
        )

    return value


def validate_csv_headers(fieldnames: list[str] | None) -> None:
    """Validate CSV column names."""

    if not fieldnames:
        raise ValueError("Missing required CSV columns")

    if len(fieldnames) != len(set(fieldnames)):
        raise ValueError("Duplicate CSV columns")

    if not REQUIRED_FIELDS.issubset(fieldnames):
        raise ValueError("Missing required CSV columns")

    if any(not name.strip() for name in fieldnames):
        raise ValueError("Empty CSV column name")


def parse_event(row: dict) -> Event:
    """Validate and convert a CSV row into an event."""

    if None in row or any(value is None for value in row.values()):
        raise ValueError("Incorrect number of CSV columns")

    timestamp_value = validate_text(
        row["timestamp"],
        "timestamp",
        MAX_TIMESTAMP_LENGTH,
    )

    timestamp = normalize_timestamp(timestamp_value)

    ip_value = validate_text(
        row["ip_address"],
        "IP address",
        MAX_IP_ADDRESS_LENGTH,
    )

    ip_address = str(ipaddress.ip_address(ip_value))

    username = validate_text(
        row["username"],
        "username",
        MAX_USERNAME_LENGTH,
    )

    status = validate_text(
        row["status"],
        "status",
        MAX_STATUS_LENGTH,
    ).upper()

    source = validate_text(
        row["source"],
        "source",
        MAX_SOURCE_LENGTH,
    )

    if status not in VALID_STATUSES:
        raise ValueError("Invalid status")

    return Event(
        timestamp=timestamp,
        ip_address=ip_address,
        username=username,
        status=status,
        source=source,
    )


def parse_csv(text: str) -> list[Event]:
    """Validate CSV content and return authentication events."""

    if not isinstance(text, str):
        raise ValueError("CSV content must be text")

    try:
        content_size = len(text.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise ValueError("Invalid CSV encoding") from error

    if content_size > MAX_CSV_SIZE:
        raise ValueError("CSV file exceeds the 1 MB size limit")

    reader = csv.DictReader(
        io.StringIO(text.lstrip("\ufeff")),
        strict=True,
    )

    events = []

    try:
        validate_csv_headers(reader.fieldnames)

        for row_number, row in enumerate(reader, start=1):

            if row_number > MAX_CSV_ROWS:
                raise ValueError(
                    f"CSV exceeds the {MAX_CSV_ROWS} row limit"
                )

            try:
                events.append(parse_event(row))

            except (ValueError, TypeError, OverflowError) as error:
                raise ValueError(
                    f"Line {reader.line_num}: {error}"
                ) from error

    except csv.Error as error:
        raise ValueError(
            f"Invalid CSV format at line {reader.line_num}"
        ) from error

    return events
