
"""Tests for CSV import and input validation."""

import unittest
from datetime import datetime

from security_analyzer.config import (
    MAX_CSV_SIZE,
    MAX_CSV_ROWS,
    MAX_USERNAME_LENGTH,
    MAX_SOURCE_LENGTH,
)

from security_analyzer.validation import (
    normalize_timestamp,
    parse_csv,
    validate_text,
)


HEADER = "timestamp,ip_address,username,status,source\n"

VALID_ROW = (
    "2026-11-28T10:00:00,"
    "192.0.2.10,demo_user,SUCCESS,web\n"
)


class TestTimestampValidation(unittest.TestCase):

    def test_timestamp_without_timezone(self):
        result = normalize_timestamp(
            "2026-11-28T10:00:00"
        )

        self.assertEqual(
            result,
            datetime(2026, 11, 28, 10, 0),
        )

    def test_timestamp_with_timezone(self):
        result = normalize_timestamp(
            "2026-11-28T12:00:00+02:00"
        )

        self.assertEqual(
            result,
            datetime(2026, 11, 28, 10, 0),
        )

    def test_invalid_timestamp(self):
        with self.assertRaises(ValueError):
            normalize_timestamp("invalid-date")


class TestTextValidation(unittest.TestCase):

    def test_valid_text(self):
        self.assertEqual(
            validate_text("  demo_user  ", "username", 128),
            "demo_user",
        )

    def test_empty_text(self):
        with self.assertRaises(ValueError):
            validate_text("   ", "username", 128)

    def test_invalid_type(self):
        with self.assertRaises(ValueError):
            validate_text(123, "username", 128)

    def test_control_characters(self):
        with self.assertRaises(ValueError):
            validate_text("demo\x00user", "username", 128)

    def test_maximum_length(self):
        value = "a" * MAX_USERNAME_LENGTH

        self.assertEqual(
            validate_text(
                value,
                "username",
                MAX_USERNAME_LENGTH,
            ),
            value,
        )

    def test_excessive_length(self):
        with self.assertRaises(ValueError):
            validate_text(
                "a" * (MAX_USERNAME_LENGTH + 1),
                "username",
                MAX_USERNAME_LENGTH,
            )


class TestCsvValidation(unittest.TestCase):

    def test_valid_csv(self):
        events = parse_csv(HEADER + VALID_ROW)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].username, "demo_user")
        self.assertEqual(events[0].ip_address, "192.0.2.10")
        self.assertEqual(events[0].status, "SUCCESS")

    def test_utf8_bom(self):
        events = parse_csv("\ufeff" + HEADER + VALID_ROW)

        self.assertEqual(len(events), 1)

    def test_ipv6_address(self):
        content = HEADER + VALID_ROW.replace(
            "192.0.2.10",
            "2001:db8::1",
        )

        events = parse_csv(content)

        self.assertEqual(
            events[0].ip_address,
            "2001:db8::1",
        )

    def test_invalid_ip_address(self):
        content = HEADER + VALID_ROW.replace(
            "192.0.2.10",
            "999.999.999.999",
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_invalid_status(self):
        content = HEADER + VALID_ROW.replace(
            "SUCCESS",
            "UNKNOWN",
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_lowercase_status(self):
        content = HEADER + VALID_ROW.replace(
            "SUCCESS",
            "success",
        )

        events = parse_csv(content)

        self.assertEqual(events[0].status, "SUCCESS")

    def test_missing_required_column(self):
        content = (
            "timestamp,ip_address,username,status\n"
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_duplicate_column_names(self):
        content = (
            "timestamp,ip_address,username,"
            "status,source,username\n"
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_empty_column_name(self):
        content = HEADER.rstrip("\n") + ",\n"

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_missing_row_value(self):
        content = HEADER + (
            "2026-11-28T10:00:00,"
            "192.0.2.10,demo_user,SUCCESS\n"
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_extra_row_value(self):
        content = HEADER + (
            VALID_ROW.rstrip("\n") + ",unexpected\n"
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_additional_named_column(self):
        content = (
            HEADER.rstrip("\n") + ",description\n"
            + VALID_ROW.rstrip("\n") + ",Demo event\n"
        )

        events = parse_csv(content)

        self.assertEqual(len(events), 1)

    def test_invalid_csv_syntax(self):
        content = HEADER + (
            '2026-11-28T10:00:00,'
            '192.0.2.10,"demo_user,SUCCESS,web\n'
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_empty_username(self):
        content = HEADER + VALID_ROW.replace(
            "demo_user",
            "",
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_excessive_username_length(self):
        content = HEADER + VALID_ROW.replace(
            "demo_user",
            "a" * (MAX_USERNAME_LENGTH + 1),
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_excessive_source_length(self):
        content = HEADER + VALID_ROW.replace(
            "web",
            "a" * (MAX_SOURCE_LENGTH + 1),
        )

        with self.assertRaises(ValueError):
            parse_csv(content)

    def test_unicode_username(self):
        content = HEADER + VALID_ROW.replace(
            "demo_user",
            "åäö",
        )

        events = parse_csv(content)

        self.assertEqual(events[0].username, "åäö")

    def test_csv_size_limit(self):
        content = "a" * (MAX_CSV_SIZE + 1)

        with self.assertRaisesRegex(
            ValueError,
            "size limit",
        ):
            parse_csv(content)

    def test_csv_row_limit(self):
        content = HEADER + (
            VALID_ROW * (MAX_CSV_ROWS + 1)
        )

        with self.assertRaisesRegex(
            ValueError,
            "row limit",
        ):
            parse_csv(content)

    def test_invalid_csv_type(self):
        with self.assertRaises(ValueError):
            parse_csv(None)

    def test_empty_csv(self):
        with self.assertRaises(ValueError):
            parse_csv("")


if __name__ == "__main__":
    unittest.main()
