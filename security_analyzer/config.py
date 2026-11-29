"""Configuration constants for Sentinel."""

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