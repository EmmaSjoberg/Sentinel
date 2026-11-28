import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from security_analyzer.platform import (
    RULES,
    Store,
    analyze,
    parse_csv,
)

CSV_HEADER = "timestamp,ip_address,username,status,source\n"

class PlatformTests(unittest.TestCase):

    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)

        self.database_path = (
            Path(self.temp_directory.name) / "test.db"
        )

        self.seed_path = (
            Path(__file__).resolve().parents[1]
            / "data"
            / "sample_logins.csv"
        )

        self.store = Store(
            self.database_path,
            self.seed_path,
        )

    def create_rules(self, enabled=True):
        return {
            name: {
                "threshold": threshold,
                "minutes": minutes,
                "severity": severity,
                "enabled": enabled,
            }
            for name, (threshold, minutes, severity)
            in RULES.items()
        }

    def get_rule(self, name):
        return next(
            rule
            for rule in self.store.snapshot()["rules"]
            if rule["name"] == name
        )

    def test_initializes_demo_data(self):
        snapshot = self.store.snapshot()

        self.assertGreater(len(snapshot["events"]), 0)
        self.assertGreater(len(snapshot["alerts"]), 0)
        self.assertEqual(len(snapshot["rules"]), len(RULES))
        self.assertEqual(snapshot["audit"][0]["action"], "demo")

    def test_investigation_changes_are_persisted(self):
        before = self.store.snapshot()
        alert = before["alerts"][0]

        self.store.change(
            "alert",
            {
                "id": alert["id"],
                "status": "Investigating",
                "notes": "Review required",
            },
        )

        reopened_store = Store(
            self.database_path,
            self.seed_path,
        )

        after = reopened_store.snapshot()

        updated_alert = next(
            item
            for item in after["alerts"]
            if item["id"] == alert["id"]
        )

        self.assertEqual(
            updated_alert["status"],
            "Investigating",
        )

        self.assertEqual(
            updated_alert["notes"],
            "Review required",
        )

        self.assertEqual(
            len(before["events"]),
            len(after["events"]),
        )

    def test_imports_new_authentication_event(self):
        before = self.store.snapshot()

        csv_content = (
            CSV_HEADER
            + "2026-12-01T10:00:00,192.0.2.200,"
            "test_user,SUCCESS,web\n"
        )

        self.store.change(
            "import",
            {"csv": csv_content},
        )

        after = self.store.snapshot()

        self.assertEqual(
            len(after["events"]),
            len(before["events"]) + 1,
        )

        self.assertEqual(
            after["audit"][0]["action"],
            "import",
        )

    def test_duplicate_import_does_not_add_events(self):
        before = self.store.snapshot()

        self.store.change(
            "import",
            {
                "csv": self.seed_path.read_text(
                    encoding="utf-8"
                )
            },
        )

        after = self.store.snapshot()

        self.assertEqual(
            len(before["events"]),
            len(after["events"]),
        )

        self.assertEqual(
            len(before["alerts"]),
            len(after["alerts"]),
        )

    def test_rejects_invalid_csv_import(self):
        before = self.store.snapshot()

        with self.assertRaises(ValueError):
            self.store.change(
                "import",
                {"csv": "invalid CSV content"},
            )

        after = self.store.snapshot()

        self.assertEqual(before, after)

    def test_rejects_invalid_ip_address(self):
        csv_content = (
            CSV_HEADER
            + "2026-11-20T10:00:00,999.0.0.1,"
            "alice,SUCCESS,web\n"
        )

        with self.assertRaises(ValueError):
            parse_csv(csv_content)

    def test_rejects_empty_username(self):
        csv_content = (
            CSV_HEADER
            + "2026-11-20T10:00:00,192.0.2.1,"
            ",SUCCESS,web\n"
        )

        with self.assertRaises(ValueError):
            parse_csv(csv_content)

    def test_normalizes_timestamp_to_utc(self):
        csv_content = (
            CSV_HEADER
            + "2026-11-20T12:00:00+02:00,192.0.2.1,"
            "alice,SUCCESS,web\n"
        )

        events = parse_csv(csv_content)

        self.assertEqual(
            events[0].timestamp,
            datetime(2026, 11, 20, 10),
        )

    def test_all_detection_rules_generate_alerts(self):
        rules = self.create_rules()

        failed_logins = "".join(
            f"2026-11-20T02:00:{index:02},"
            f"192.0.2.1,user{index % 4},FAILURE,web\n"
            for index in range(12)
        )

        successful_login = (
            "2026-11-20T02:01:00,192.0.2.1,"
            "user0,SUCCESS,web\n"
        )

        csv_content = (
            CSV_HEADER
            + failed_logins
            + successful_login
        )

        events = parse_csv(csv_content)
        alerts = analyze(events, rules)

        detected_rules = {
            alert["rule"]
            for alert in alerts
        }

        self.assertEqual(
            detected_rules,
            set(RULES),
        )

    def test_disabled_rules_generate_no_alerts(self):
        rules = self.create_rules(enabled=False)

        events = parse_csv(
            self.seed_path.read_text(encoding="utf-8")
        )

        alerts = analyze(events, rules)

        self.assertEqual(alerts, [])

    def test_updates_detection_rule_settings(self):
        result = self.store.change(
            "rule",
            {
                "name": "Password spraying",
                "threshold": 6,
                "minutes": 15,
                "enabled": False,
            },
        )

        rule = self.get_rule("Password spraying")

        self.assertTrue(result["changed"])
        self.assertEqual(rule["threshold"], 6)
        self.assertEqual(rule["minutes"], 15)
        self.assertEqual(rule["enabled"], 0)

    def test_rejects_invalid_rule_threshold(self):
        with self.assertRaises(ValueError):
            self.store.change(
                "rule",
                {
                    "name": "Repeated failed logins",
                    "threshold": 1,
                    "minutes": 5,
                    "enabled": True,
                },
            )

    def test_rejects_invalid_rule_time_window(self):
        with self.assertRaises(ValueError):
            self.store.change(
                "rule",
                {
                    "name": "Password spraying",
                    "threshold": 4,
                    "minutes": 0,
                    "enabled": True,
                },
            )

    def test_unchanged_rule_does_not_create_audit_entry(self):
        before = self.store.snapshot()
        rule = before["rules"][0]

        result = self.store.change(
            "rule",
            {
                "name": rule["name"],
                "threshold": rule["threshold"],
                "minutes": rule["minutes"],
                "enabled": bool(rule["enabled"]),
            },
        )

        after = self.store.snapshot()

        self.assertFalse(result["changed"])
        self.assertEqual(before["audit"], after["audit"])

    def test_rule_change_creates_audit_entry(self):
        before = self.store.snapshot()

        self.store.change(
            "rule",
            {
                "name": "Password spraying",
                "threshold": 6,
                "minutes": 10,
                "enabled": False,
            },
        )

        after = self.store.snapshot()

        self.assertEqual(
            len(after["audit"]),
            len(before["audit"]) + 1,
        )

        self.assertEqual(
            after["audit"][0]["action"],
            "rule",
        )

        self.assertIn(
            "Password spraying",
            after["audit"][0]["detail"],
        )

    def test_rejects_invalid_investigation_status(self):
        alert = self.store.snapshot()["alerts"][0]

        with self.assertRaises(ValueError):
            self.store.change(
                "alert",
                {
                    "id": alert["id"],
                    "status": "Invalid status",
                    "notes": "",
                },
            )

    def test_rejects_unknown_alert(self):
        with self.assertRaises(ValueError):
            self.store.change(
                "alert",
                {
                    "id": "unknown-alert",
                    "status": "Investigating",
                    "notes": "",
                },
            )

    def test_reset_requires_confirmation(self):
        before = self.store.snapshot()

        with self.assertRaises(ValueError):
            self.store.change(
                "reset",
                {"confirm": False},
            )

        after = self.store.snapshot()

        self.assertEqual(before, after)

    def test_reset_restores_demo_environment(self):
        before = self.store.snapshot()

        self.store.change(
            "rule",
            {
                "name": "Password spraying",
                "threshold": 6,
                "minutes": 10,
                "enabled": False,
            },
        )

        alert = before["alerts"][0]

        self.store.change(
            "alert",
            {
                "id": alert["id"],
                "status": "Resolved",
                "notes": "Modified investigation",
            },
        )

        self.store.change(
            "import",
            {
                "csv": (
                    CSV_HEADER
                    + "2026-12-01T10:00:00,192.0.2.200,"
                    "test_user,SUCCESS,web\n"
                )
            },
        )

        self.store.change(
            "reset",
            {"confirm": True},
        )

        after = self.store.snapshot()

        self.assertEqual(before["rules"], after["rules"])
        self.assertEqual(before["events"], after["events"])
        self.assertEqual(before["alerts"], after["alerts"])
        self.assertEqual(len(after["audit"]), 1)
        self.assertEqual(after["audit"][0]["action"], "reset")


if __name__ == "__main__":
    unittest.main()