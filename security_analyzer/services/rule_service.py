
"""Business logic for detection rule management."""

from ..config import (
    RULES,
    MAX_RULE_THRESHOLD,
    MAX_RULE_MINUTES,
)

from ..repositories.rule_repository import RuleRepository


class RuleService:

    def __init__(
        self,
        rule_repository: RuleRepository,
        scan,
    ):
        self.rule_repository = rule_repository
        self.scan = scan

    @staticmethod
    def validate_rule_settings(
        name: str,
        threshold: int,
        minutes: int,
    ):
        if not isinstance(name, str) or name not in RULES:
            raise ValueError("Invalid rule name")

        if type(threshold) is not int:
            raise ValueError("Threshold must be an integer")

        if type(minutes) is not int:
            raise ValueError("Minutes must be an integer")

        if not 1 <= threshold <= MAX_RULE_THRESHOLD:
            raise ValueError(
                f"Threshold must be between 1 and "
                f"{MAX_RULE_THRESHOLD}"
            )

        if not 1 <= minutes <= MAX_RULE_MINUTES:
            raise ValueError(
                f"Minutes must be between 1 and "
                f"{MAX_RULE_MINUTES}"
            )

        if name == "Repeated failed logins" and threshold < 2:
            raise ValueError(
                "Repeated failed logins requires "
                "a threshold of at least 2"
            )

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

    def update_rule(
        self,
        db,
        data: dict,
    ) -> str | None:

        if not isinstance(data, dict):
            raise ValueError("Rule settings must be an object")

        required_fields = {
            "name",
            "threshold",
            "minutes",
            "enabled",
        }

        if not required_fields.issubset(data):
            raise ValueError("Missing required rule settings")

        name = data["name"]
        threshold = data["threshold"]
        minutes = data["minutes"]

        if not isinstance(data["enabled"], bool):
            raise ValueError("Enabled must be a boolean")

        enabled = int(data["enabled"])

        self.validate_rule_settings(
            name,
            threshold,
            minutes,
        )

        previous_rule = self.rule_repository.get_all(db)[name]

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

        self.rule_repository.update(
            db,
            name,
            threshold,
            minutes,
            enabled,
        )

        self.scan(db)

        return f"{name}: " + "; ".join(changes)
