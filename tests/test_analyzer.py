import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from security_analyzer.analyzer import (
    Event,
    detect_alerts,
    load_events,
    summarize,
)


class AnalyzerTests(unittest.TestCase):

    def setUp(self):
        self.start = datetime(2026, 11, 20, 10)
        self.ip_address = "192.0.2.10"
        self.username = "alice"

    def create_event(
        self,
        timestamp,
        status="FAILURE",
        ip_address=None,
    ):
        return Event(
            timestamp=timestamp,
            ip_address=ip_address or self.ip_address,
            username=self.username,
            status=status,
            source="web",
        )

    def test_detects_repeated_failed_logins(self):
        events = [
            self.create_event(
                self.start + timedelta(seconds=index * 30)
            )
            for index in range(5)
        ]

        alerts = detect_alerts(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "HIGH")
        self.assertEqual(alerts[0].rule, "Repeated failed logins")
        self.assertEqual(alerts[0].ip_address, self.ip_address)

    def test_does_not_alert_on_successful_logins(self):
        events = [
            self.create_event(
                self.start + timedelta(seconds=index),
                status="SUCCESS",
            )
            for index in range(8)
        ]

        alerts = detect_alerts(events)

        self.assertEqual(alerts, [])

    def test_does_not_alert_outside_time_window(self):
        events = [
            self.create_event(
                self.start + timedelta(minutes=index * 10)
            )
            for index in range(5)
        ]

        alerts = detect_alerts(events)

        self.assertEqual(alerts, [])

    def test_does_not_alert_below_threshold(self):
        events = [
            self.create_event(
                self.start + timedelta(seconds=index * 30)
            )
            for index in range(4)
        ]

        alerts = detect_alerts(events)

        self.assertEqual(alerts, [])

    def test_detects_failures_at_time_window_boundary(self):
        events = [
            self.create_event(
                self.start + timedelta(seconds=index * 75)
            )
            for index in range(5)
        ]

        alerts = detect_alerts(
            events,
            threshold=5,
            window_minutes=5,
        )

        self.assertEqual(len(alerts), 1)

    def test_does_not_combine_different_ip_addresses(self):
        events = [
            self.create_event(
                self.start + timedelta(seconds=index),
                ip_address=f"192.0.2.{index + 1}",
            )
            for index in range(5)
        ]

        alerts = detect_alerts(events)

        self.assertEqual(alerts, [])

    def test_detects_failures_in_unsorted_events(self):
        events = [
            self.create_event(
                self.start + timedelta(seconds=index * 30)
            )
            for index in range(5)
        ]

        events.reverse()

        alerts = detect_alerts(events)

        self.assertEqual(len(alerts), 1)

    def test_rejects_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_alerts([], threshold=1)

    def test_rejects_invalid_time_window(self):
        with self.assertRaises(ValueError):
            detect_alerts([], window_minutes=0)

    def test_empty_events_do_not_generate_alerts(self):
        alerts = detect_alerts([])

        self.assertEqual(alerts, [])

    def test_summary_contains_correct_event_counts(self):
        events = [
            self.create_event(
                self.start,
                status="SUCCESS",
            ),
            self.create_event(
                self.start + timedelta(seconds=30),
                status="FAILURE",
            ),
        ]

        report = summarize(events, [])

        self.assertEqual(report["total"], 2)
        self.assertEqual(report["success"], 1)
        self.assertEqual(report["failure"], 1)
        self.assertEqual(report["alerts"], 0)

    def test_loads_valid_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "valid.csv"

            file_path.write_text(
                "timestamp,ip_address,username,status,source\n"
                "2026-11-20T10:00:00,192.0.2.10,"
                "alice,SUCCESS,web\n",
                encoding="utf-8",
            )

            events = load_events(file_path)

            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].username, "alice")
            self.assertEqual(events[0].status, "SUCCESS")

    def test_rejects_invalid_csv_status(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "invalid.csv"

            file_path.write_text(
                "timestamp,ip_address,username,status,source\n"
                "2026-11-20T10:00:00,192.0.2.10,"
                "alice,UNKNOWN,web\n",
                encoding="utf-8",
            )

            with self.assertRaises(ValueError):
                load_events(file_path)

    def test_rejects_missing_csv_columns(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "missing_columns.csv"

            file_path.write_text(
                "timestamp,username,status\n"
                "2026-11-20T10:00:00,alice,SUCCESS\n",
                encoding="utf-8",
            )

            with self.assertRaises(ValueError):
                load_events(file_path)


if __name__ == "__main__":
    unittest.main()