"""Generate reproducible synthetic authentication events."""

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path


RANDOM_SEED = 42
START_DATE = datetime(2026, 11, 1)
NUMBER_OF_DAYS = 30
DAILY_EVENTS = 85

FIELD_NAMES = [
    "timestamp",
    "ip_address",
    "username",
    "status",
    "source",
]

OUTPUT_PATH = (
    Path(__file__).resolve().parent
    / "data"
    / "sample_logins.csv"
)


def add_event(
    rows,
    timestamp,
    ip_address,
    username,
    status,
    source="web",
):
    rows.append(
        (
            timestamp.isoformat(),
            ip_address,
            username,
            status,
            source,
        )
    )


# Generate normal authentication activity
def generate_normal_activity(rows, rng):
    for day in range(NUMBER_OF_DAYS):
        for _ in range(DAILY_EVENTS):
            timestamp = START_DATE + timedelta(
                days=day,
                hours=rng.randrange(7, 22),
                seconds=rng.randrange(3600),
            )

            ip_address = f"192.0.2.{rng.randrange(1, 81)}"
            username = f"user{rng.randrange(1, 61):02}"

            status = rng.choices(
                ["SUCCESS", "FAILURE"],
                weights=[94, 6],
            )[0]

            source = rng.choice(
                ["web", "vpn", "portal"]
            )

            add_event(
                rows,
                timestamp,
                ip_address,
                username,
                status,
                source,
            )


# Simulate repeated failures and successful logins after failures
def generate_repeated_failures(rows):
    for index in range(10):
        timestamp = START_DATE + timedelta(
            days=index * 2,
            hours=12,
        )

        ip_address = f"203.0.113.{index + 1}"

        for attempt in range(6):
            add_event(
                rows,
                timestamp + timedelta(seconds=attempt * 20),
                ip_address,
                "demo_user",
                "FAILURE",
            )

        if index < 5:
            add_event(
                rows,
                timestamp + timedelta(minutes=3),
                ip_address,
                "demo_user",
                "SUCCESS",
            )


# Simulate password spraying and unusual login volume
def generate_password_spraying(rows):
    for index in range(8):
        timestamp = START_DATE + timedelta(
            days=index * 3,
            hours=15,
        )

        ip_address = f"198.51.100.{index + 1}"

        for account_index in range(4):
            add_event(
                rows,
                timestamp + timedelta(
                    seconds=account_index * 30
                ),
                ip_address,
                f"user{account_index + 1:02}",
                "FAILURE",
            )

        for attempt in range(8):
            add_event(
                rows,
                timestamp + timedelta(
                    seconds=120 + attempt * 10
                ),
                ip_address,
                "service",
                "SUCCESS",
            )


# Simulate authentication activity outside normal hours
def generate_off_hours_activity(rows):
    for index in range(12):
        timestamp = START_DATE + timedelta(
            days=index * 2,
            hours=2,
        )

        ip_address = f"203.0.113.{100 + index}"

        add_event(
            rows,
            timestamp,
            ip_address,
            "night_shift",
            "SUCCESS",
            "vpn",
        )


# Write synthetic events to a CSV file
def write_csv(path, rows):
    output_path = Path(path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.writer(file)

        writer.writerow(FIELD_NAMES)
        writer.writerows(sorted(rows))


def generate(path):
    rng = random.Random(RANDOM_SEED)
    rows = []

    generate_normal_activity(rows, rng)
    generate_repeated_failures(rows)
    generate_password_spraying(rows)
    generate_off_hours_activity(rows)

    write_csv(path, rows)


if __name__ == "__main__":
    generate(OUTPUT_PATH)