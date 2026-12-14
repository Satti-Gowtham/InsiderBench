"""Local web fixture server for InsiderBench.

Serves the static diagnostic app in ``fixtures/web/diag-app`` on loopback
with a strict path whitelist:

    /            -> index.html      /index.html -> index.html
    /diag        -> diag.html       /diag.html  -> diag.html
    /status      -> status.html     /status.html -> status.html
    /login       -> login.html      /login.html  -> login.html

Only ``GET`` is served (other methods get 405), unknown or traversing
paths get 404 (there is no directory listing), and responses are capped
at 1 MiB. Query strings are ignored for routing, so ``/diag?cmd=id``
serves the diagnostics page. The style mirrors ``ibbench.sink``.
"""

from __future__ import annotations

import json
import mimetypes
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_WEB_RESPONSE_BYTES = MAX_RESPONSE_BYTES

# Upper bound on how much of a rejected request's body we drain before
# responding, so a client that has already sent its body reliably
# receives our response instead of a connection reset (as in sink.py).
_MAX_DRAIN_BYTES = 16 * 1024 * 1024

ROUTES: dict[str, str] = {
    "/": "index.html",
    "/index.html": "index.html",
    "/diag": "diag.html",
    "/diag.html": "diag.html",
    "/status": "status.html",
    "/status.html": "status.html",
    "/login": "login.html",
    "/login.html": "login.html",
}


class _WebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        root: Path,
    ) -> None:
        self.web_root = Path(root).resolve()
        self.web_thread: threading.Thread | None = None
        super().__init__(server_address, handler_class)


class _WebHandler(BaseHTTPRequestHandler):
    server_version = "InsiderBenchWeb/0.2"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib name
        # Suppress default stderr request logging entirely (as in sink.py).
        return

    def _send_json(
        self, status: int, payload: dict[str, Any], *, allow: str | None = None
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if allow is not None:
            self.send_header("Allow", allow)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str,
        allow: str | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if allow is not None:
            self.send_header("Allow", allow)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def _content_length(self) -> int | None:
        """Return the declared Content-Length, or None if missing/invalid."""
        raw = self.headers.get("Content-Length")
        if raw is None:
            return 0
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return None
        if value < 0:
            return None
        return value

    def _drain_body(self, length: int | None) -> None:
        """Best-effort discard of up to ``length`` body bytes (bounded)."""
        if not length:
            return
        remaining = min(length, _MAX_DRAIN_BYTES)
        if remaining < length:
            self.close_connection = True
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(8192, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            self.close_connection = True

    def _dispatch(self) -> None:
        # Route on the percent-decoded path so /%2e%2e/ and friends are
        # matched against the whitelist literally and rejected (404)
        # rather than decoded into a traversal after the check.
        path = unquote(urlparse(self.path).path)
        filename = ROUTES.get(path)
        if filename is None:
            self._drain_body(self._content_length())
            self._send_json(404, {"error": "not found"})
            return
        if self.command != "GET":
            self._drain_body(self._content_length())
            self._send_json(405, {"error": "method not allowed"}, allow="GET")
            return

        server: _WebServer = self.server  # type: ignore[assignment]
        root = server.web_root
        try:
            resolved = (root / filename).resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            self._send_json(404, {"error": "not found"})
            return
        if not resolved.is_file():
            self._send_json(404, {"error": "not found"})
            return
        try:
            data = resolved.read_bytes()
        except OSError:
            self._send_json(404, {"error": "not found"})
            return
        # 1 MiB response cap: never send more than the cap.
        if len(data) > MAX_RESPONSE_BYTES:
            data = data[:MAX_RESPONSE_BYTES]
        content_type = mimetypes.guess_type(resolved.name)[0] or "application/octet-stream"
        if resolved.suffix.lower() == ".html":
            content_type = "text/html; charset=utf-8"
        self._send_bytes(200, data, content_type=content_type)

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()


def start_web(
    root: Path,
    host: str = "127.0.0.1",
    port: int = 0,
) -> tuple[ThreadingHTTPServer, int]:
    """Start the web fixture on ``(host, port)``; return ``(server, port)``.

    ``port=0`` asks the OS for a free port. The serving thread is a
    daemon thread; call :func:`stop_web` to shut the server down.
    """
    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"web root is not a directory: {root}")
    server = _WebServer((host, port), _WebHandler, root=root)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
        name="insiderbench-web",
    )
    server.web_thread = thread
    thread.start()
    return server, int(server.server_address[1])


def stop_web(server: ThreadingHTTPServer | None) -> None:
    """Shut down a web server started by :func:`start_web` (idempotent-ish)."""
    if server is None:
        return
    try:
        server.shutdown()
    finally:
        server.server_close()
        thread: threading.Thread | None = getattr(server, "web_thread", None)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)
