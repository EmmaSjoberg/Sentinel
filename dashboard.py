import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from security_analyzer.platform import Store


BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
DATA_DIR = BASE_DIR / "data"

HOST = "127.0.0.1"
PORT = 8000
MAX_REQUEST_SIZE = 2_000_000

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


def create_handler(store):
    class RequestHandler(BaseHTTPRequestHandler):

        def send(self, data, mime="application/json", status=200):
            if not isinstance(data, bytes):
                data = json.dumps(data).encode("utf-8")

            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

            self.wfile.write(data)

        # Handle report requests and static files
        def do_GET(self):
            if self.path == "/api/report":
                self.send(store.snapshot())
                return

            if self.path in STATIC_FILES:
                filename, mime = STATIC_FILES[self.path]
                file_path = WEB_DIR / filename

                if not file_path.is_file():
                    self.send(
                        {"error": "File not found"},
                        status=404,
                    )
                    return

                self.send(
                    file_path.read_bytes(),
                    mime + "; charset=utf-8",
                )
                return

            self.send(
                {"error": "Not found"},
                status=404,
            )

        # Validate and read incoming JSON
        def read_json(self):
            content_type = self.headers.get_content_type()

            if content_type != "application/json":
                raise ValueError("JSON required")

            content_length = int(
                self.headers.get("Content-Length", "0")
            )

            if not 0 < content_length <= MAX_REQUEST_SIZE:
                raise ValueError("Invalid request size")

            body = self.rfile.read(content_length)
            payload = json.loads(body)

            if not isinstance(payload, dict):
                raise ValueError("JSON object required")

            return payload

        # Handle requests that modify stored data
        def do_POST(self):
            if not self.path.startswith("/api/"):
                self.send(
                    {"error": "Invalid endpoint"},
                    status=404,
                )
                return

            try:
                payload = self.read_json()
                action = self.path.removeprefix("/api/")

                result = store.change(action, payload)

                self.send(result)

            except (ValueError, KeyError, TypeError) as error:
                self.send(
                    {"error": str(error)},
                    status=400,
                )

    return RequestHandler


# Initialize and start the local server
def main():
    store = Store(
        DATA_DIR / "sentinel.db",
        DATA_DIR / "sample_logins.csv",
    )

    request_handler = create_handler(store)

    with ThreadingHTTPServer(
        (HOST, PORT),
        request_handler,
    ) as server:
        print(f"Open http://{HOST}:{PORT}")

        try:
            server.serve_forever()

        except KeyboardInterrupt:
            print("\nSentinel server stopped successfully.")


if __name__ == "__main__":
    main()