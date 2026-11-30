
"""Configuration constants for Sentinel."""


# Detection rules
RULES = {
    "Repeated failed logins": (5, 5, "HIGH"),
    "Password spraying": (4, 10, "HIGH"),
    "Successful login after failures": (3, 10, "CRITICAL"),
    "Suspicious login hours": (1, 1, "LOW"),
    "Unusual login volume": (12, 5, "MEDIUM"),
}


# Authentication event configuration
REQUIRED_FIELDS = {
    "timestamp",
    "ip_address",
    "username",
    "status",
    "source",
}

VALID_STATUSES = {"SUCCESS", "FAILURE"}


# Investigation configuration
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


# Investigation and detection rule limits
MAX_NOTES_LENGTH = 4000
MAX_RULE_THRESHOLD = 1000
MAX_RULE_MINUTES = 1440


# CSV import limits
MAX_CSV_SIZE = 1_000_000
MAX_CSV_ROWS = 10_000
MAX_USERNAME_LENGTH = 128
MAX_SOURCE_LENGTH = 128
MAX_TIMESTAMP_LENGTH = 64
MAX_IP_ADDRESS_LENGTH = 64
MAX_STATUS_LENGTH = 16


# HTTP server configuration
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
MAX_REQUEST_SIZE = 2_000_000
REQUEST_TIMEOUT = 15
