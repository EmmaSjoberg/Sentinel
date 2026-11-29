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