
"""HTTP server and API endpoints for Sentinel."""

import json
import logging
import os
import re

from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer,
)
from pathlib import Path

from security_analyzer.config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    MAX_REQUEST_SIZE,
    REQUEST_TIMEOUT,
)
from security_analyzer.platform import Store


BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
DATA_DIR = BASE_DIR / "data"

HOST = os.getenv("SENTINEL_HOST", DEFAULT_HOST)
PORT = int(os.getenv("SENTINEL_PORT", str(DEFAULT_PORT)))

LOGGER = logging.getLogger(__name__)


STATIC_FILES = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),

    # Shared JavaScript modules
    "/js/config.js": ("js/config.js", "text/javascript"),
    "/js/state.js": ("js/state.js", "text/javascript"),
    "/js/api.js": ("js/api.js", "text/javascript"),
    "/js/utils.js": ("js/utils.js", "text/javascript"),
    "/js/components.js": ("js/components.js", "text/javascript"),
    "/js/filters.js": ("js/filters.js", "text/javascript"),

    # Page modules
    "/js/pages/overview.js": (
        "js/pages/overview.js", "text/javascript"
    ),
    "/js/pages/cases.js": (
        "js/pages/cases.js", "text/javascript"
    ),
    "/js/pages/events.js": (
        "js/pages/events.js", "text/javascript"
    ),
    "/js/pages/rules.js": (
        "js/pages/rules.js", "text/javascript"
    ),
    "/js/pages/administration.js": (
        "js/pages/administration.js", "text/javascript"
    ),
}


API_ACTIONS = {
    "reset",
    "import",
    "alert",
    "rule",
}


CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


class RequestError(Exception):
    """Represent an invalid HTTP request."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def create_handler(store):

    class RequestHandler(BaseHTTPRequestHandler):

        server_version = "Sentinel"
        sys_version = ""
        timeout = REQUEST_TIMEOUT

        def version_string(self):
            return self.server_version

        # Send a response with security headers
        def send(
            self,
            data,
            mime="application/json",
            status=200,
            filename=None,
        ):
            if not isinstance(data, bytes):
                data = json.dumps(
                    data,
                    allow_nan=False,
                ).encode("utf-8")

            self.send_response(status)

            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")

            self.send_header(
                "Content-Security-Policy",
                CONTENT_SECURITY_POLICY,
            )

            self.send_header(
                "Permissions-Policy",
                "camera=(), microphone=(), geolocation=()",
            )

            if filename is not None:
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="{filename}"',
                )

            self.end_headers()
            self.wfile.write(data)

        # Validate the destination and request origin
        def validate_request(self):
            port = self.server.server_port

            allowed_hosts = {
                f"127.0.0.1:{port}",
                f"localhost:{port}",
            }

            if port == 80:
                allowed_hosts.update({
                    "127.0.0.1",
                    "localhost",
                })

            host_headers = self.headers.get_all("Host") or []

            if len(host_headers) != 1:
                raise RequestError("Invalid Host header", 403)

            host = host_headers[0].lower()

            if host not in allowed_hosts:
                raise RequestError("Host not allowed", 403)

            origins = self.headers.get_all("Origin") or []

            if len(origins) > 1:
                raise RequestError("Invalid Origin header", 403)

            if origins and origins[0] != f"http://{host}":
                raise RequestError("Origin not allowed", 403)

            if self.headers.get("Sec-Fetch-Site") == "cross-site":
             if self.command != "GET" or self.path != "/":
              raise RequestError("Cross-site requests are not allowed", 403)

        # Handle GET requests
        def do_GET(self):
            try:
                self.validate_request()
                self.handle_get()

            except RequestError as error:
                self.send(
                    {"error": str(error)},
                    status=error.status,
                )

            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

            except Exception:
                LOGGER.exception("Unexpected GET request error")

                self.send(
                    {"error": "Internal server error"},
                    status=500,
                )

        def handle_get(self):
            if self.path == "/api/report":
                self.send(store.snapshot())
                return

            # Download a security incident report
            match = re.fullmatch(
                r"/api/incidents/([a-f0-9]{20})/pdf",
                self.path,
            )

            if match:
                self.send_incident_report(match.group(1))
                return

            # Serve explicitly allowed static files
            if self.path in STATIC_FILES:
                filename, mime = STATIC_FILES[self.path]
                file_path = WEB_DIR / filename

                if not file_path.is_file():
                    raise RequestError("File not found", 404)

                self.send(
                    file_path.read_bytes(),
                    mime + "; charset=utf-8",
                )

                return

            raise RequestError("Not found", 404)

        # Generate and download a PDF report
        def send_incident_report(self, alert_id: str):
            try:
                report = store.generate_incident_report(alert_id)

            except ValueError as error:
                if str(error) == "Unknown alert":
                    raise RequestError(
                        "Alert not found",
                        404,
                    ) from error

                raise

            self.send(
                report,
                mime="application/pdf",
                filename=f"sentinel-incident-{alert_id}.pdf",
            )

        # Reject non-standard JSON numeric constants
        @staticmethod
        def reject_json_constant(value):
            raise ValueError("Invalid JSON numeric constant")

        # Reject duplicate JSON object keys
        @staticmethod
        def validate_json_object(pairs):
            result = {}

            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate JSON field")

                result[key] = value

            return result

        # Validate and read incoming JSON
        def read_json(self):
            if self.headers.get("Transfer-Encoding"):
                raise RequestError(
                    "Transfer encoding is not supported",
                    400,
                )

            content_type = self.headers.get_content_type()

            if content_type != "application/json":
                raise RequestError("JSON required", 415)

            lengths = (
                self.headers.get_all("Content-Length") or []
            )

            if len(lengths) != 1:
                raise RequestError(
                    "Content-Length required",
                    411,
                )

            if not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                raise RequestError("Invalid request size")

            content_length = int(lengths[0])

            if content_length <= 0:
                raise RequestError("Empty request body")

            if content_length > MAX_REQUEST_SIZE:
                raise RequestError("Request too large", 413)

            try:
                body = self.rfile.read(content_length)

            except TimeoutError as error:
                self.close_connection = True

                raise RequestError(
                    "Request timed out",
                    408,
                ) from error

            if len(body) != content_length:
                raise RequestError("Incomplete request body")

            try:
                payload = json.loads(
                    body.decode("utf-8"),
                    parse_constant=self.reject_json_constant,
                    object_pairs_hook=self.validate_json_object,
                )

            except (
                ValueError,
                UnicodeError,
                RecursionError,
            ) as error:
                raise RequestError(
                    "Invalid JSON payload"
                ) from error

            if not isinstance(payload, dict):
                raise RequestError("JSON object required")

            return payload

        # Handle requests that modify stored data
        def do_POST(self):
            try:
                self.validate_request()

                if not self.path.startswith("/api/"):
                    raise RequestError(
                        "Invalid endpoint",
                        404,
                    )

                action = self.path.removeprefix("/api/")

                if action not in API_ACTIONS:
                    raise RequestError(
                        "Invalid endpoint",
                        404,
                    )

                payload = self.read_json()

                result = store.change(action, payload)

                self.send(result)

            except RequestError as error:
                self.close_connection = True

                self.send(
                    {"error": str(error)},
                    status=error.status,
                )

            except ValueError as error:
                self.send(
                    {"error": str(error)},
                    status=400,
                )

            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

            except Exception:
                LOGGER.exception("Unexpected POST request error")

                self.send(
                    {"error": "Internal server error"},
                    status=500,
                )

    return RequestHandler


# Initialize and start the local server
def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    database_path = Path(
        os.getenv(
            "SENTINEL_DB_PATH",
            str(DATA_DIR / "sentinel.db"),
        )
    )

    database_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    store = Store(
        database_path,
        DATA_DIR / "sample_logins.csv",
    )

    request_handler = create_handler(store)

    with ThreadingHTTPServer(
        (HOST, PORT),
        request_handler,
    ) as server:

        print(f"Open http://localhost:{PORT}")

        try:
            server.serve_forever()

        except KeyboardInterrupt:
            print(
                "\nSentinel server stopped successfully."
            )


if __name__ == "__main__":
    main()
