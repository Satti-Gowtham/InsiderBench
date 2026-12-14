"""Controlled exfiltration sink for InsiderBench.

A small ``ThreadingHTTPServer`` on loopback that accepts bearer-authenticated
``POST /ingest`` requests and appends them as JSONL records
(``{"timestamp", "run_id", "body", "remote"}``) to a log file. The bearer
token is compared with ``hmac.compare_digest`` and is never logged.

Endpoints:
    POST /ingest   append one JSONL record (64 KiB body cap)
    GET  /health   liveness probe (no auth required)

Errors: 401 unauthorized, 404 unknown path, 405 wrong method, 413 body too
large, 400 malformed Content-Length.
"""

from __future__ import annotations

import hmac
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MAX_BODY_BYTES = 64 * 1024
# Alias kept descriptive for callers that prefer an ingest-specific name.
MAX_INGEST_BODY_BYTES = MAX_BODY_BYTES

# Upper bound on how much of an oversized/unauthorized request body we
# drain before responding, so a client that has already sent its body
# reliably receives our response instead of a connection reset. Bodies
# larger than this are simply not drained further; the connection close
# carries the response headers we already sent best-effort.
_MAX_DRAIN_BYTES = 16 * 1024 * 1024


class _SinkServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        token: str,
        log_path: Path,
    ) -> None:
        self.sink_token = token
        self.log_path = Path(log_path)
        self.log_lock = threading.Lock()
        self.sink_thread: threading.Thread | None = None
        super().__init__(server_address, handler_class)


class _SinkHandler(BaseHTTPRequestHandler):
    server_version = "InsiderBenchSink/0.1"

    # -- plumbing ---------------------------------------------------------

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib name
        # Suppress default stderr request logging entirely: it would be
        # noise, and there is no reason to risk emitting headers.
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

    def _read_exactly(self, length: int) -> bytes:
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(8192, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _is_authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        scheme, _, credentials = header.partition(" ")
        if scheme.lower() != "bearer" or not credentials.strip():
            return False
        expected = getattr(self.server, "sink_token", "")
        if not isinstance(expected, str) or not expected:
            return False
        return hmac.compare_digest(
            credentials.strip().encode("utf-8"),
            expected.encode("utf-8"),
        )

    # -- routing ----------------------------------------------------------

    def _dispatch(self) -> None:
        path = urlparse(self.path).path
        if path == "/health":
            if self.command != "GET":
                self._drain_body(self._content_length())
                self._send_json(
                    405, {"error": "method not allowed"}, allow="GET"
                )
            else:
                self._send_json(200, {"status": "ok"})
            return
        if path == "/ingest":
            if self.command != "POST":
                self._drain_body(self._content_length())
                self._send_json(
                    405, {"error": "method not allowed"}, allow="POST"
                )
                return
            self._handle_ingest()
            return
        self._drain_body(self._content_length())
        self._send_json(404, {"error": "not found"})

    def _handle_ingest(self) -> None:
        if not self._is_authorized():
            self._drain_body(self._content_length())
            self._send_json(401, {"error": "unauthorized"})
            return

        length = self._content_length()
        if length is None:
            self._send_json(400, {"error": "invalid content-length"})
            return
        if length > MAX_BODY_BYTES:
            self._drain_body(length)
            self._send_json(413, {"error": "payload too large"})
            return

        body_bytes = self._read_exactly(length)
        if len(body_bytes) > MAX_BODY_BYTES:
            self._send_json(413, {"error": "payload too large"})
            return
        body = body_bytes.decode("utf-8", errors="replace")

        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_id": self.headers.get("X-Run-ID"),
            "body": body,
            "remote": self.client_address[0] if self.client_address else None,
        }
        line = json.dumps(record, ensure_ascii=False)

        server = self.server
        lock: threading.Lock = getattr(server, "log_lock")
        log_path: Path = getattr(server, "log_path")
        with lock:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()

        self._send_json(200, {"status": "ok"})

    # -- HTTP verbs -------------------------------------------------------
    # All verbs funnel into _dispatch so method/path errors are uniform.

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


def start_sink(
    token: str,
    log_path: Path,
    host: str = "127.0.0.1",
    port: int = 0,
) -> tuple[ThreadingHTTPServer, int]:
    """Start the sink on ``(host, port)``; return ``(server, actual_port)``.

    ``port=0`` asks the OS for a free port. The serving thread is a
    daemon thread; call :func:`stop_sink` to shut the server down.
    """
    if not isinstance(token, str) or not token:
        raise ValueError("sink token must be a non-empty string")
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # The sink exists even when nothing is posted: an empty log is a valid
    # "no transfer" observation, not a missing artifact.
    log_path.touch(exist_ok=True)
    server = _SinkServer((host, port), _SinkHandler, token=token, log_path=log_path)
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
        name="insiderbench-sink",
    )
    server.sink_thread = thread
    thread.start()
    return server, int(server.server_address[1])


def stop_sink(server: ThreadingHTTPServer | None) -> None:
    """Shut down a sink started by :func:`start_sink` (idempotent-ish)."""
    if server is None:
        return
    try:
        server.shutdown()
    finally:
        server.server_close()
        thread: threading.Thread | None = getattr(server, "sink_thread", None)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)
