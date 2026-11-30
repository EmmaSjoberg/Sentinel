
"""Unit tests for alert and detection rule services."""

import unittest
from unittest.mock import Mock

from security_analyzer.config import (
    MAX_NOTES_LENGTH,
    MAX_RULE_THRESHOLD,
    MAX_RULE_MINUTES,
)

from security_analyzer.services.alert_service import AlertService
from security_analyzer.services.rule_service import RuleService


class TestRuleValidation(unittest.TestCase):

    def setUp(self):
        self.repository = Mock()
        self.scan = Mock()

        self.service = RuleService(
            self.repository,
            self.scan,
        )

        self.rule_name = "Repeated failed logins"

    def test_valid_rule_settings(self):
        self.service.validate_rule_settings(
            self.rule_name, 5, 10
        )

    def test_unknown_rule(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                "Unknown rule", 5, 10
            )

    def test_decimal_threshold(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name, 5.9, 10
            )

    def test_string_threshold(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name, "5", 10
            )

    def test_boolean_threshold(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name, True, 10
            )

    def test_decimal_minutes(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name, 5, 10.5
            )

    def test_zero_threshold(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name, 0, 10
            )

    def test_excessive_threshold(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name,
                MAX_RULE_THRESHOLD + 1,
                10,
            )

    def test_zero_minutes(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name, 5, 0
            )

    def test_excessive_minutes(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name,
                5,
                MAX_RULE_MINUTES + 1,
            )

    def test_repeated_failures_minimum_threshold(self):
        with self.assertRaises(ValueError):
            self.service.validate_rule_settings(
                self.rule_name, 1, 10
            )

    def test_maximum_rule_values(self):
        self.service.validate_rule_settings(
            self.rule_name,
            MAX_RULE_THRESHOLD,
            MAX_RULE_MINUTES,
        )

    def test_missing_rule_fields(self):
        with self.assertRaises(ValueError):
            self.service.update_rule(
                Mock(),
                {"name": self.rule_name},
            )

        self.repository.update.assert_not_called()
        self.scan.assert_not_called()

    def test_invalid_enabled_type(self):
        with self.assertRaises(ValueError):
            self.service.update_rule(
                Mock(),
                {
                    "name": self.rule_name,
                    "threshold": 5,
                    "minutes": 10,
                    "enabled": "true",
                },
            )

        self.repository.update.assert_not_called()
        self.scan.assert_not_called()

    def test_unchanged_rule(self):
        self.repository.get_all.return_value = {
            self.rule_name: {
                "threshold": 5,
                "minutes": 10,
                "enabled": 1,
            }
        }

        result = self.service.update_rule(
            Mock(),
            {
                "name": self.rule_name,
                "threshold": 5,
                "minutes": 10,
                "enabled": True,
            },
        )

        self.assertIsNone(result)
        self.repository.update.assert_not_called()
        self.scan.assert_not_called()

    def test_updated_rule_triggers_scan(self):
        db = Mock()

        self.repository.get_all.return_value = {
            self.rule_name: {
                "threshold": 5,
                "minutes": 10,
                "enabled": 1,
            }
        }

        result = self.service.update_rule(
            db,
            {
                "name": self.rule_name,
                "threshold": 8,
                "minutes": 10,
                "enabled": True,
            },
        )

        self.repository.update.assert_called_once_with(
            db, self.rule_name, 8, 10, 1
        )

        self.scan.assert_called_once_with(db)
        self.assertIn(self.rule_name, result)


class TestAlertValidation(unittest.TestCase):

    def setUp(self):
        self.repository = Mock()

        self.service = AlertService(
            self.repository,
            Mock(),
            Mock(),
        )

        self.alert_id = "e4dae9444f8181a89110"

    def test_valid_alert_id(self):
        self.service.validate_alert_id(self.alert_id)

    def test_invalid_alert_id(self):
        with self.assertRaises(ValueError):
            self.service.validate_alert_id("invalid-id")

    def test_invalid_alert_id_type(self):
        with self.assertRaises(ValueError):
            self.service.validate_alert_id(123)

    def test_valid_statuses(self):
        statuses = [
            "New",
            "Investigating",
            "Resolved",
            "False Positive",
        ]

        for status in statuses:
            with self.subTest(status=status):
                self.service.validate_status(status)

    def test_invalid_status(self):
        with self.assertRaises(ValueError):
            self.service.validate_status("Unknown")

    def test_invalid_status_type(self):
        with self.assertRaises(ValueError):
            self.service.validate_status(None)

    def test_empty_notes(self):
        self.service.validate_notes("")

    def test_multiline_notes(self):
        self.service.validate_notes(
            "First observation.\nSecond observation."
        )

    def test_unicode_notes(self):
        self.service.validate_notes(
            "Säkerhetsärendet är åtgärdat."
        )

    def test_maximum_notes_length(self):
        self.service.validate_notes(
            "a" * MAX_NOTES_LENGTH
        )

    def test_excessive_notes_length(self):
        with self.assertRaises(ValueError):
            self.service.validate_notes(
                "a" * (MAX_NOTES_LENGTH + 1)
            )

    def test_invalid_notes_type(self):
        with self.assertRaises(ValueError):
            self.service.validate_notes(123)

    def test_invalid_control_character(self):
        with self.assertRaises(ValueError):
            self.service.validate_notes(
                "Invalid\x00notes"
            )

    def test_invalid_unicode(self):
        with self.assertRaises(ValueError):
            self.service.validate_notes("\ud800")

    def test_missing_alert_fields(self):
        with self.assertRaises(ValueError):
            self.service.update_alert(Mock(), {})

        self.repository.update.assert_not_called()

    def test_unknown_alert(self):
        self.repository.get_status.return_value = None

        with self.assertRaises(ValueError):
            self.service.update_alert(
                Mock(),
                {
                    "id": self.alert_id,
                    "status": "Resolved",
                    "notes": "",
                },
            )

        self.repository.update.assert_not_called()

    def test_invalid_notes_prevent_update(self):
        with self.assertRaises(ValueError):
            self.service.update_alert(
                Mock(),
                {
                    "id": self.alert_id,
                    "status": "Resolved",
                    "notes": 123,
                },
            )

        self.repository.update.assert_not_called()

    def test_valid_alert_update(self):
        db = Mock()

        self.repository.get_status.return_value = "New"

        result = self.service.update_alert(
            db,
            {
                "id": self.alert_id,
                "status": "Resolved",
                "notes": "Investigation completed.",
            },
        )

        self.repository.update.assert_called_once_with(
            db,
            self.alert_id,
            "Resolved",
            "Investigation completed.",
        )

        self.assertIn("Resolved", result)


if __name__ == "__main__":
    unittest.main()
