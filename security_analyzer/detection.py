"""Rule-based security event detection."""

from collections import defaultdict
from dataclasses import asdict
from datetime import timedelta

from .analyzer import Event, detect_alerts
from .config import RULES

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