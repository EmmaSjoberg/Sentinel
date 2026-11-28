"""Persistent local demo and explainable detection rules."""

import csv
import hashlib
import io
import ipaddress
import json
import sqlite3
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .analyzer import Event, detect_alerts, summarize


RULES = {
    "Repeated failed logins": (5, 5, "HIGH"),
    "Password spraying": (4, 10, "HIGH"),
    "Successful login after failures": (3, 10, "CRITICAL"),
    "Suspicious login hours": (1, 1, "LOW"),
    "Unusual login volume": (12, 5, "MEDIUM"),
}

REQUIRED_FIELDS = {
    "timestamp",
    "ip_address",
    "username",
    "status",
    "source",
}

VALID_STATUSES = {"SUCCESS", "FAILURE"}

CASE_STATUSES = (
    "New",
    "Investigating",
    "Resolved",
    "False Positive",
)

DEMO_NOTE = (
    "Synthetic demonstration case; review required "
    "before any real-world conclusion."
)

MAX_NOTES_LENGTH = 4000
MAX_RULE_THRESHOLD = 1000
MAX_RULE_MINUTES = 1440

DATABASE_SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (
        timestamp TEXT,
        ip_address TEXT,
        username TEXT,
        status TEXT,
        source TEXT,
        UNIQUE(timestamp, ip_address, username, status, source)
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        payload TEXT,
        status TEXT DEFAULT 'New',
        notes TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS rules (
        name TEXT PRIMARY KEY,
        threshold INTEGER,
        minutes INTEGER,
        severity TEXT,
        enabled INTEGER
    );

    CREATE TABLE IF NOT EXISTS audit (
        timestamp TEXT,
        action TEXT,
        detail TEXT
    );

    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY
    );
"""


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


# Group authentication events by IP address
def group_events_by_ip(
    events: list[Event],
) -> dict[str, list[Event]]:
    groups = defaultdict(list)

    for event in events:
        groups[event.ip_address].append(event)

    return groups


def create_alert(
    rule_name: str,
    severity: str,
    event: Event,
    details: str,
    note: str,
) -> dict:
    return {
        "rule": rule_name,
        "severity": severity,
        "ip_address": event.ip_address,
        "timestamp": event.timestamp.isoformat(),
        "details": details,
        "false_positive_note": note,
    }


def evaluate_password_spraying(
    failures: list[Event],
    threshold: int,
    minutes: int,
) -> tuple[bool, str, str]:
    account_count = len(
        {event.username for event in failures}
    )

    detected = account_count >= threshold

    details = (
        f"{account_count} distinct failed accounts "
        f"in {minutes} min"
    )

    note = "Shared gateways or testing may explain activity."

    return detected, details, note


def evaluate_success_after_failures(
    event: Event,
    failures: list[Event],
    threshold: int,
) -> tuple[bool, str, str]:
    failure_count = sum(
        failure.username == event.username
        for failure in failures
    )

    detected = (
        event.status == "SUCCESS"
        and failure_count >= threshold
    )

    details = (
        f"{event.username}: success after "
        f"{failure_count} failures"
    )

    note = "A legitimate user may have corrected a password."

    return detected, details, note


def evaluate_suspicious_hours(
    event: Event,
) -> tuple[bool, str, str]:
    detected = (
        event.status == "SUCCESS"
        and event.timestamp.hour < 5
    )

    details = (
        f"{event.username}: successful login "
        "between 00:00 and 05:00 UTC"
    )

    note = "Shift work and travel can be legitimate."

    return detected, details, note


def evaluate_login_volume(
    window: list[Event],
    threshold: int,
    minutes: int,
) -> tuple[bool, str, str]:
    event_count = len(window)

    detected = event_count >= threshold

    details = f"{event_count} events in {minutes} min"

    note = "Batch jobs or shared networks may explain volume."

    return detected, details, note


# Evaluate a detection rule against the current window
def evaluate_rule(
    rule_name: str,
    event: Event,
    window: list[Event],
    threshold: int,
    minutes: int,
) -> tuple[bool, str, str]:
    if rule_name == "Suspicious login hours":
        return evaluate_suspicious_hours(event)

    if rule_name == "Unusual login volume":
        return evaluate_login_volume(
            window,
            threshold,
            minutes,
        )

    failures = [
        item for item in window
        if item.status == "FAILURE"
    ]

    if rule_name == "Password spraying":
        return evaluate_password_spraying(
            failures,
            threshold,
            minutes,
        )

    if rule_name == "Successful login after failures":
        return evaluate_success_after_failures(
            event,
            failures,
            threshold,
        )

    raise ValueError("Unknown detection rule")


# Scan an IP group using a sliding time window
def scan_rule(
    rule_name: str,
    rule: dict,
    events: list[Event],
) -> list[dict]:
    alerts = []

    window_start = 0
    last_alert_end = -1

    threshold = rule["threshold"]
    minutes = rule["minutes"]
    time_window = timedelta(minutes=minutes)

    for window_end, event in enumerate(events):
        while (
            event.timestamp
            - events[window_start].timestamp
            > time_window
        ):
            window_start += 1

        window = events[window_start:window_end + 1]

        detected, details, note = evaluate_rule(
            rule_name,
            event,
            window,
            threshold,
            minutes,
        )

        is_new_window = window_start > last_alert_end
        is_hours_rule = rule_name == "Suspicious login hours"

        if detected and (is_new_window or is_hours_rule):
            alerts.append(
                create_alert(
                    rule_name,
                    rule["severity"],
                    event,
                    details,
                    note,
                )
            )

            last_alert_end = window_end

    return alerts


# Apply all enabled detection rules
def analyze(
    events: list[Event],
    rules: dict,
) -> list[dict]:
    events = sorted(
        events,
        key=lambda event: event.timestamp,
    )

    alerts = []

    repeated_rule_name = "Repeated failed logins"
    repeated_rule = rules[repeated_rule_name]

    if repeated_rule["enabled"]:
        repeated_alerts = detect_alerts(
            events,
            repeated_rule["threshold"],
            repeated_rule["minutes"],
        )

        alerts.extend(
            {
                **asdict(alert),
                "severity": repeated_rule["severity"],
            }
            for alert in repeated_alerts
        )

    groups = group_events_by_ip(events)

    for group in groups.values():
        for rule_name in RULES:
            if rule_name == repeated_rule_name:
                continue

            rule = rules[rule_name]

            if rule["enabled"]:
                alerts.extend(
                    scan_rule(
                        rule_name,
                        rule,
                        group,
                    )
                )

    return alerts


class Store:

    def __init__(
        self,
        path: str | Path,
        seed: str | Path,
    ):
        self.path = path
        self.seed = seed

        self.initialize_database()

    # Manage database connections and transactions
    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row

        try:
            with db:
                yield db
        finally:
            db.close()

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
        rows = db.execute(
            "SELECT id FROM alerts ORDER BY id"
        ).fetchall()

        for index, row in enumerate(rows):
            status_index = index % len(CASE_STATUSES)

            if status_index == 0:
                continue

            db.execute(
                """
                UPDATE alerts
                SET status = ?, notes = ?
                WHERE id = ?
                """,
                (
                    CASE_STATUSES[status_index],
                    DEMO_NOTE,
                    row["id"],
                ),
            )

    # Insert events while preventing duplicates
    def insert(
        self,
        db,
        events: list[Event],
    ) -> int:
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

    def events(self, db) -> list[Event]:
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

    def rules(self, db) -> dict:
        rows = db.execute(
            "SELECT * FROM rules"
        )

        return {
            row["name"]: dict(row)
            for row in rows
        }

    def alerts(self, db) -> list[dict]:
        rows = db.execute(
            "SELECT * FROM alerts"
        )

        alerts = [
            {
                **json.loads(row["payload"]),
                "id": row["id"],
                "status": row["status"],
                "notes": row["notes"],
            }
            for row in rows
        ]

        return sorted(
            alerts,
            key=lambda alert: alert["timestamp"],
            reverse=True,
        )

    def audit_entries(self, db) -> list[dict]:
        rows = db.execute(
            """
            SELECT timestamp, action, detail
            FROM audit
            ORDER BY rowid DESC
            """
        )

        return [dict(row) for row in rows]

    # Record changes made within Sentinel
    def audit(
        self,
        db,
        action: str,
        detail: str,
    ):
        timestamp = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        db.execute(
            """
            INSERT INTO audit (timestamp, action, detail)
            VALUES (?, ?, ?)
            """,
            (timestamp, action, detail),
        )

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

    # Store newly detected alerts without replacing existing cases
    def scan(self, db):
        events = self.events(db)
        rules = self.rules(db)

        for alert in analyze(events, rules):
            alert_id = self.create_alert_id(alert)

            db.execute(
                """
                INSERT OR IGNORE INTO alerts (id, payload)
                VALUES (?, ?)
                """,
                (
                    alert_id,
                    json.dumps(alert),
                ),
            )

    # Build the dashboard response
    def snapshot(self) -> dict:
        with self.connect() as db:
            events = self.events(db)
            alerts = self.alerts(db)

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
                "rules": list(self.rules(db).values()),
                "audit": self.audit_entries(db),
                "summary": summarize(events, []),
            }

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

    def import_events(self, db, data: dict) -> str:
        events = parse_csv(data["csv"])
        imported_count = self.insert(db, events)

        if imported_count == 0:
            return "No new events imported."

        self.scan(db)

        if imported_count == 1:
            return "1 new event imported successfully."

        return f"{imported_count} new events imported successfully."

    # Update investigation status and notes
    def update_alert(self, db, data: dict) -> str:
        alert_id = data["id"]
        status = data["status"]

        notes = str(
            data.get("notes", "")
        )[:MAX_NOTES_LENGTH]

        if status not in CASE_STATUSES:
            raise ValueError("Invalid status")

        previous_alert = db.execute(
            "SELECT status FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()

        if previous_alert is None:
            raise ValueError("Unknown alert")

        db.execute(
            """
            UPDATE alerts
            SET status = ?, notes = ?
            WHERE id = ?
            """,
            (status, notes, alert_id),
        )

        previous_status = previous_alert["status"]

        return (
            f"{alert_id}: {previous_status} → "
            f"{status}; notes saved"
        )

    @staticmethod
    def validate_rule_settings(
        name: str,
        threshold: int,
        minutes: int,
    ):
        if name not in RULES:
            raise ValueError("Invalid rule settings")

        if not 1 <= threshold <= MAX_RULE_THRESHOLD:
            raise ValueError("Invalid rule settings")

        if not 1 <= minutes <= MAX_RULE_MINUTES:
            raise ValueError("Invalid rule settings")

        if name == "Repeated failed logins" and threshold < 2:
            raise ValueError("Invalid rule settings")

    @staticmethod
    def describe_rule_changes(
        previous_rule: dict,
        threshold: int,
        minutes: int,
        enabled: int,
    ) -> list[str]:
        settings = [
            (
                "threshold",
                previous_rule["threshold"],
                threshold,
            ),
            (
                "minutes",
                previous_rule["minutes"],
                minutes,
            ),
            (
                "enabled",
                previous_rule["enabled"],
                enabled,
            ),
        ]

        changes = []

        for label, previous_value, new_value in settings:
            if previous_value == new_value:
                continue

            if label == "enabled":
                previous_value = (
                    "Enabled" if previous_value else "Disabled"
                )

                new_value = (
                    "Enabled" if new_value else "Disabled"
                )

            changes.append(
                f"{label} changed from "
                f"{previous_value} to {new_value}"
            )

        return changes

    # Validate and update detection rule settings
    def update_rule(
        self,
        db,
        data: dict,
    ) -> str | None:
        name = data["name"]
        threshold = int(data["threshold"])
        minutes = int(data["minutes"])

        if not isinstance(data["enabled"], bool):
            raise ValueError("Enabled must be a boolean")

        enabled = int(data["enabled"])

        self.validate_rule_settings(
            name,
            threshold,
            minutes,
        )

        previous_rule = self.rules(db)[name]

        if name == "Suspicious login hours":
            threshold = previous_rule["threshold"]
            minutes = previous_rule["minutes"]

        changes = self.describe_rule_changes(
            previous_rule,
            threshold,
            minutes,
            enabled,
        )

        if not changes:
            return None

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

        self.scan(db)

        return f"{name}: " + "; ".join(changes)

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