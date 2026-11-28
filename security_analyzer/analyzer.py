import csv
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path


REQUIRED_FIELDS = {
    "timestamp",
    "ip_address",
    "username",
    "status",
    "source",
}

VALID_STATUSES = {"SUCCESS", "FAILURE"}


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    ip_address: str
    username: str
    status: str
    source: str


@dataclass(frozen=True)
class Alert:
    rule: str
    severity: str
    ip_address: str
    timestamp: str
    details: str
    false_positive_note: str


# Convert a CSV row into an authentication event
def parse_event(row: dict) -> Event:
    timestamp = datetime.fromisoformat(row["timestamp"])
    status = row["status"].strip().upper()

    if status not in VALID_STATUSES:
        raise ValueError("invalid status")

    return Event(
        timestamp=timestamp,
        ip_address=row["ip_address"].strip(),
        username=row["username"].strip(),
        status=status,
        source=row["source"].strip(),
    )


# Load and validate authentication events
def load_events(path: str | Path) -> list[Event]:
    events = []

    with Path(path).open(
        newline="",
        encoding="utf-8",
    ) as file:
        reader = csv.DictReader(file)

        if not REQUIRED_FIELDS.issubset(
            reader.fieldnames or []
        ):
            required_fields = ", ".join(
                sorted(REQUIRED_FIELDS)
            )

            raise ValueError(
                f"CSV must contain: {required_fields}"
            )

        for line_number, row in enumerate(reader, start=2):
            try:
                events.append(parse_event(row))

            except (ValueError, TypeError, AttributeError) as error:
                raise ValueError(
                    f"Invalid log entry on line "
                    f"{line_number}: {error}"
                ) from error

    return sorted(
        events,
        key=lambda event: event.timestamp,
    )


# Group failed authentication events by IP address
def group_failed_logins(
    events: list[Event],
) -> dict[str, list[Event]]:
    failures_by_ip = defaultdict(list)

    for event in events:
        if event.status == "FAILURE":
            failures_by_ip[event.ip_address].append(event)

    for failures in failures_by_ip.values():
        failures.sort(
            key=lambda event: event.timestamp
        )

    return failures_by_ip


# Create an alert for repeated failed logins
def create_failed_login_alert(
    ip_address: str,
    event: Event,
    failure_count: int,
    window_minutes: int,
) -> Alert:
    return Alert(
        rule="Repeated failed logins",
        severity="HIGH",
        ip_address=ip_address,
        timestamp=event.timestamp.isoformat(
            timespec="seconds"
        ),
        details=(
            f"{failure_count} failed logins "
            f"within {window_minutes} minutes"
        ),
        false_positive_note=(
            "Could be a user who forgot their password, "
            "a shared NAT address, or an automated test. "
            "Verify context before escalating."
        ),
    )


# Detect repeated failed logins using a sliding window
def detect_alerts(
    events: list[Event],
    threshold: int = 5,
    window_minutes: int = 5,
) -> list[Alert]:
    if threshold < 2 or window_minutes <= 0:
        raise ValueError(
            "threshold must be >= 2 and window_minutes > 0"
        )

    failures_by_ip = group_failed_logins(events)
    time_window = timedelta(minutes=window_minutes)

    alerts = []

    for ip_address, failures in failures_by_ip.items():
        window_start = 0
        last_alert_end = -1

        for window_end, event in enumerate(failures):
            while (
                event.timestamp
                - failures[window_start].timestamp
                > time_window
            ):
                window_start += 1

            failure_count = window_end - window_start + 1

            threshold_reached = failure_count >= threshold
            is_new_window = window_start > last_alert_end

            if threshold_reached and is_new_window:
                alert = create_failed_login_alert(
                    ip_address,
                    event,
                    failure_count,
                    window_minutes,
                )

                alerts.append(alert)
                last_alert_end = window_end

    return sorted(
        alerts,
        key=lambda alert: alert.timestamp,
        reverse=True,
    )


# Aggregate authentication events by hour
def build_timeline(events: list[Event]) -> list[dict]:
    hourly_counts = defaultdict(
        lambda: {
            "success": 0,
            "failure": 0,
        }
    )

    for event in events:
        hour = event.timestamp.strftime(
            "%Y-%m-%d %H:00"
        )

        status = (
            "success"
            if event.status == "SUCCESS"
            else "failure"
        )

        hourly_counts[hour][status] += 1

    return [
        {
            "hour": hour,
            **counts,
        }
        for hour, counts in sorted(hourly_counts.items())
    ]


# Generate authentication statistics and alert summaries
def summarize(
    events: list[Event],
    alerts: list[Alert],
) -> dict:
    status_counts = Counter(
        event.status for event in events
    )

    ip_counts = Counter(
        event.ip_address for event in events
    )

    top_ips = [
        {
            "ip": ip_address,
            "count": count,
        }
        for ip_address, count in ip_counts.most_common(8)
    ]

    return {
        "total": len(events),
        "success": status_counts["SUCCESS"],
        "failure": status_counts["FAILURE"],
        "alerts": len(alerts),
        "top_ips": top_ips,
        "timeline": build_timeline(events),
        "alert_details": [
            asdict(alert) for alert in alerts
        ],
    }