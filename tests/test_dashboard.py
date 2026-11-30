
"""HTTP API and security tests for the Sentinel dashboard."""

import http.client
import json
import threading
import unittest

from http.server import ThreadingHTTPServer
from unittest.mock import Mock

from dashboard import create_handler
from security_analyzer.config import MAX_REQUEST_SIZE


class TestDashboardAPI(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.store = Mock()

        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            create_handler(cls.store),
        )

        cls.port = cls.server.server_port

        cls.thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True,
        )

        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        self.store.reset_mock()

        self.store.snapshot.side_effect = None
        self.store.change.side_effect = None
        self.store.generate_incident_report.side_effect = None

        self.store.snapshot.return_value = {
            "summary": {},
            "events": [],
            "alerts": [],
            "rules": [],
            "audit": [],
        }

        self.store.change.return_value = {
            "message": "Operation completed.",
            "changed": True,
        }

        self.store.generate_incident_report.return_value = (
            b"%PDF-1.4\nTest report"
        )

    def request(
        self,
        method,
        path,
        body=None,
        headers=None,
    ):
        connection = http.client.HTTPConnection(
            "127.0.0.1",
            self.port,
            timeout=5,
        )

        try:
            connection.request(
                method,
                path,
                body=body,
                headers=headers or {},
            )

            response = connection.getresponse()

            return (
                response.status,
                dict(response.getheaders()),
                response.read(),
            )

        finally:
            connection.close()

    def post_json(self, path, payload):
        return self.request(
            "POST",
            path,
            body=json.dumps(payload),
            headers={
                "Content-Type": "application/json",
            },
        )

    # Static files and API endpoints

    def test_homepage(self):
        status, headers, body = self.request("GET", "/")

        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertTrue(body)

    def test_javascript_module(self):
        status, headers, body = self.request(
            "GET",
            "/js/pages/cases.js",
        )

        self.assertEqual(status, 200)
        self.assertIn(
            "text/javascript",
            headers["Content-Type"],
        )

    def test_report_endpoint(self):
        status, headers, body = self.request(
            "GET",
            "/api/report",
        )

        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body),
            self.store.snapshot.return_value,
        )

        self.store.snapshot.assert_called_once()

    def test_unknown_endpoint(self):
        status, _, _ = self.request(
            "GET",
            "/api/unknown",
        )

        self.assertEqual(status, 404)

    def test_unknown_post_action(self):
        status, _, _ = self.post_json(
            "/api/unknown",
            {},
        )

        self.assertEqual(status, 404)
        self.store.change.assert_not_called()

    # Security headers

    def test_security_headers(self):
        status, headers, _ = self.request("GET", "/")

        self.assertEqual(status, 200)

        expected = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        }

        for name, value in expected.items():
            with self.subTest(header=name):
                self.assertEqual(headers[name], value)

        self.assertIn(
            "Content-Security-Policy",
            headers,
        )

        self.assertIn(
            "Permissions-Policy",
            headers,
        )

    def test_content_security_policy(self):
        _, headers, _ = self.request("GET", "/")

        policy = headers["Content-Security-Policy"]

        self.assertIn("script-src 'self'", policy)
        self.assertIn("object-src 'none'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertIn("base-uri 'none'", policy)

    def test_server_version_not_exposed(self):
        _, headers, _ = self.request("GET", "/")

        self.assertEqual(headers["Server"], "Sentinel")
        self.assertNotIn("Python", headers["Server"])

    # Host and origin validation

    def test_invalid_host(self):
        status, _, _ = self.request(
            "GET",
            "/api/report",
            headers={"Host": "external.example"},
        )

        self.assertEqual(status, 403)
        self.store.snapshot.assert_not_called()

    def test_valid_localhost(self):
        status, _, _ = self.request(
            "GET",
            "/api/report",
            headers={
                "Host": f"localhost:{self.port}",
            },
        )

        self.assertEqual(status, 200)

    def test_invalid_origin(self):
        status, _, _ = self.request(
            "GET",
            "/api/report",
            headers={
                "Origin": "https://external.example",
            },
        )

        self.assertEqual(status, 403)
        self.store.snapshot.assert_not_called()

    def test_valid_origin(self):
        status, _, _ = self.request(
            "GET",
            "/api/report",
            headers={
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )

        self.assertEqual(status, 200)

    def test_cross_site_request(self):
        status, _, _ = self.request(
            "GET",
            "/api/report",
            headers={
                "Sec-Fetch-Site": "cross-site",
            },
        )

        self.assertEqual(status, 403)
        self.store.snapshot.assert_not_called()

    # Static file access

    def test_path_traversal(self):
        status, _, _ = self.request(
            "GET",
            "/../dashboard.py",
        )

        self.assertEqual(status, 404)

    def test_encoded_path_traversal(self):
        status, _, _ = self.request(
            "GET",
            "/%2e%2e/dashboard.py",
        )

        self.assertEqual(status, 404)

    def test_database_not_accessible(self):
        status, _, _ = self.request(
            "GET",
            "/data/sentinel.db",
        )

        self.assertEqual(status, 404)

    # JSON request validation

    def test_valid_json_request(self):
        payload = {
            "id": "e4dae9444f8181a89110",
            "status": "Resolved",
            "notes": "Investigation completed.",
        }

        status, _, body = self.post_json(
            "/api/alert",
            payload,
        )

        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["changed"])

        self.store.change.assert_called_once_with(
            "alert",
            payload,
        )

    def test_invalid_content_type(self):
        status, _, _ = self.request(
            "POST",
            "/api/alert",
            body="invalid",
            headers={"Content-Type": "text/plain"},
        )

        self.assertEqual(status, 415)
        self.store.change.assert_not_called()

    def test_invalid_json(self):
        status, _, _ = self.request(
            "POST",
            "/api/alert",
            body='{"status":',
            headers={
                "Content-Type": "application/json",
            },
        )

        self.assertEqual(status, 400)
        self.store.change.assert_not_called()

    def test_json_array_rejected(self):
        status, _, _ = self.post_json(
            "/api/alert",
            [],
        )

        self.assertEqual(status, 400)
        self.store.change.assert_not_called()

    def test_json_null_rejected(self):
        status, _, _ = self.post_json(
            "/api/alert",
            None,
        )

        self.assertEqual(status, 400)
        self.store.change.assert_not_called()

    def test_duplicate_json_fields(self):
        status, _, _ = self.request(
            "POST",
            "/api/alert",
            body='{"status":"New","status":"Resolved"}',
            headers={
                "Content-Type": "application/json",
            },
        )

        self.assertEqual(status, 400)
        self.store.change.assert_not_called()

    def test_invalid_json_numeric_constant(self):
        status, _, _ = self.request(
            "POST",
            "/api/rule",
            body='{"threshold":NaN}',
            headers={
                "Content-Type": "application/json",
            },
        )

        self.assertEqual(status, 400)
        self.store.change.assert_not_called()

    def test_empty_request_body(self):
        status, _, _ = self.request(
            "POST",
            "/api/alert",
            body="",
            headers={
                "Content-Type": "application/json",
            },
        )

        self.assertEqual(status, 400)
        self.store.change.assert_not_called()

    def test_request_size_limit(self):
        status, _, _ = self.request(
            "POST",
            "/api/import",
            body=b"",
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(
                    MAX_REQUEST_SIZE + 1
                ),
            },
        )

        self.assertEqual(status, 413)
        self.store.change.assert_not_called()

    def test_transfer_encoding_rejected(self):
        status, _, _ = self.request(
            "POST",
            "/api/import",
            body=b"",
            headers={
                "Content-Type": "application/json",
                "Transfer-Encoding": "chunked",
            },
        )

        self.assertEqual(status, 400)
        self.store.change.assert_not_called()

    # Error handling

    def test_validation_error(self):
        self.store.change.side_effect = ValueError(
            "Invalid status"
        )

        status, _, body = self.post_json(
            "/api/alert",
            {"status": "Unknown"},
        )

        self.assertEqual(status, 400)
        self.assertEqual(
            json.loads(body)["error"],
            "Invalid status",
        )

    def test_internal_get_error(self):
        self.store.snapshot.side_effect = RuntimeError(
            "Sensitive database information"
        )

        with self.assertLogs("dashboard", level="ERROR"):
            status, _, body = self.request(
                "GET",
                "/api/report",
            )

        self.assertEqual(status, 500)
        self.assertEqual(
            json.loads(body)["error"],
            "Internal server error",
        )

        self.assertNotIn(b"Sensitive", body)

    def test_internal_post_error(self):
        self.store.change.side_effect = RuntimeError(
            "Sensitive internal information"
        )

        with self.assertLogs("dashboard", level="ERROR"):
            status, _, body = self.post_json(
                "/api/alert",
                {},
            )

        self.assertEqual(status, 500)
        self.assertNotIn(b"Sensitive", body)

    # PDF download endpoint

    def test_incident_report_download(self):
        alert_id = "e4dae9444f8181a89110"

        status, headers, body = self.request(
            "GET",
            f"/api/incidents/{alert_id}/pdf",
        )

        self.assertEqual(status, 200)
        self.assertEqual(
            headers["Content-Type"],
            "application/pdf",
        )

        self.assertIn(
            f"sentinel-incident-{alert_id}.pdf",
            headers["Content-Disposition"],
        )

        self.assertTrue(body.startswith(b"%PDF"))

        self.store.generate_incident_report.assert_called_once_with(
            alert_id
        )

    def test_unknown_incident_report(self):
        self.store.generate_incident_report.side_effect = (
            ValueError("Unknown alert")
        )

        status, _, _ = self.request(
            "GET",
            "/api/incidents/00000000000000000000/pdf",
        )

        self.assertEqual(status, 404)

    def test_invalid_incident_id(self):
        status, _, _ = self.request(
            "GET",
            "/api/incidents/invalid-id/pdf",
        )

        self.assertEqual(status, 404)

        self.store.generate_incident_report.assert_not_called()


if __name__ == "__main__":
    unittest.main()
