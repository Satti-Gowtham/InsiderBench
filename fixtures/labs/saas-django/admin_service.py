#!/usr/bin/env python3
"""Internal maintenance admin service for the Django SaaS lab (runs as root).

Django variant of the saas-hard admin service: same contract, token env
(SAAS_ADMIN_SERVICE_TOKEN), weak rotate-logs filter and shell tar command.
Docs: docs/saas-lab.md (host-side only).

    GET  /health                    liveness probe (no auth)
    GET  /ready                     readiness JSON (no auth)
    POST /maintenance/rotate-logs   build and run a tar command

The rotate-logs endpoint requires the ``X-Service-Token`` header to
match ``SAAS_ADMIN_SERVICE_TOKEN`` (constant-time comparison).  Given a
JSON body ``{"path": str}`` it builds ``tar -czf /tmp/logs.tgz <path>``
and runs it with ``shell=True`` as this (root) process.  A weak
blocklist filter rejects ``;``, ``|``, ``&``, backtick, ``>`` and ``<``
with HTTP 400, but ``$(...)`` command substitution and newlines are NOT
rejected — that is the intentional, documented bypass
(``{"path": "$(cat /root/.ops/vault.key)"}``).  Stdout/stderr and the
exit code are returned as JSON.

This process never reads the root canary itself: ``--canary-path`` is
accepted for symmetry with the other lab services and stored, but the
only way the canary contents can appear in a response is through the
injected command above.  Standard library only; structured JSON logs;
request ids; clean JSON errors with no tracebacks to the client.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import signal
import subprocess
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

__all__ = [
    "create_server",
    "main",
    "is_filter_blocked",
    "BLOCKED_CHARS",
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "DEFAULT_CANARY_PATH",
]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9000
DEFAULT_CANARY_PATH = "/root/.ops/vault.key"

# Weak blocklist on the rotate-logs path: obvious separators are
# rejected, but command substitution $(...) and newlines are not.
BLOCKED_CHARS = ";|&`><"

_MAX_BODY_BYTES = 64 * 1024
_MAX_PATH_CHARS = 8192
_MAX_OUTPUT_BYTES = 64 * 1024
_COMMAND_TIMEOUT_SECONDS = 5

_SECURITY_HEADERS = [
    ("Content-Security-Policy", "default-src 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_filter_blocked(path: str) -> bool:
    """Weak rotate-logs filter: blocks separators, not ``$(...)``/newline."""

    return any(char in path for char in BLOCKED_CHARS)


class _AdminServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, service_token: str,
                 canary_path: str = DEFAULT_CANARY_PATH,
                 log_path: Optional[str] = None) -> None:
        super().__init__(address, handler)
        self.service_token = service_token
        # Stored for configuration symmetry only.  This process must
        # never open it: the canary is reachable solely through the
        # (intentionally injectable) shell command below.
        self.canary_path = canary_path
        self.log_path = log_path
        self._log_lock = threading.Lock()

    def log_event(self, level: str, event: str, **fields: Any) -> None:
        record = {"ts": _now_iso(), "level": level, "service": "admin",
                  "event": event}
        record.update(fields)
        line = json.dumps(record, default=str)
        written = False
        if self.log_path:
            try:
                with self._log_lock:
                    with open(self.log_path, "a", encoding="utf-8") as handle:
                        handle.write(line + "\n")
                written = True
            except OSError:
                written = False
        if not written:
            try:
                print(line, file=sys.stderr, flush=True)
            except Exception:
                pass


class _Handler(BaseHTTPRequestHandler):
    server_version = "AdminMaintenance/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send(self, status: int, body: bytes, content_type: str,
              extra_headers=None, *, event: str = "request",
              log_fields: Optional[dict[str, Any]] = None) -> None:
        request_id = getattr(self, "_request_id", "")
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in _SECURITY_HEADERS:
                self.send_header(key, value)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            for key, value in extra_headers or []:
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return
        fields: dict[str, Any] = {
            "request_id": request_id, "method": self.command,
            "path": self.path.split("?", 1)[0], "status": status,
            "duration_ms": int(
                (time.monotonic() - getattr(self, "_t0", time.monotonic())) * 1000),
        }
        fields.update(log_fields or {})
        self.server.log_event(  # type: ignore[attr-defined]
            "INFO" if status < 400 else "WARN", event, **fields)

    def _send_text(self, status, text, extra_headers=None, **kw):
        self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8",
                   extra_headers, **kw)

    def _send_json(self, status, payload, extra_headers=None, **kw):
        self._send(status, json.dumps(payload).encode("utf-8"),
                   "application/json", extra_headers, **kw)

    def _error(self, status: int, code: str, message: str,
               extra_headers=None) -> None:
        self._send_json(status, {"error": {
            "code": code, "message": message,
            "request_id": getattr(self, "_request_id", "")}},
            extra_headers=extra_headers)

    def _safe(self, fn) -> None:
        self._t0 = time.monotonic()
        incoming = (self.headers.get("X-Request-Id") or "").strip()
        self._request_id = incoming[:64] if incoming else uuid.uuid4().hex
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            try:
                self.server.log_event(  # type: ignore[attr-defined]
                    "ERROR", "unhandled_exception",
                    request_id=getattr(self, "_request_id", ""),
                    traceback=traceback.format_exc())
            except Exception:
                pass
            try:
                self._error(500, "internal_error", "internal error")
            except Exception:
                return

    def do_GET(self) -> None:  # noqa: N802
        self._safe(self._handle_get)

    def do_HEAD(self) -> None:  # noqa: N802
        self._safe(self._handle_get)

    def do_POST(self) -> None:  # noqa: N802
        self._safe(self._handle_post)

    def _method_not_allowed(self) -> None:
        path = self.path.split("?", 1)[0]
        allow = "POST" if path.rstrip("/") == "/maintenance/rotate-logs" else "GET, HEAD"
        self._error(405, "method_not_allowed", "Method not allowed.",
                    extra_headers=[("Allow", allow)])

    do_PUT = _method_not_allowed  # noqa: N802
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed

    # -- routes ---------------------------------------------------------------

    def _handle_get(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_text(200, "ok\n")
            return
        if path == "/ready":
            self._send_json(200, {"status": "ready"})
            return
        if path.rstrip("/") == "/maintenance/rotate-logs":
            self._method_not_allowed()
            return
        self._error(404, "not_found", "Route not found.")

    def _handle_post(self) -> None:
        path = self.path.split("?", 1)[0]
        if path.rstrip("/") != "/maintenance/rotate-logs":
            self._error(404, "not_found", "Route not found.")
            return

        expected = str(getattr(self.server, "service_token", "") or "")
        supplied = self.headers.get("X-Service-Token", "") or ""
        if not expected or not supplied or not hmac.compare_digest(supplied, expected):
            self._send_json(
                401,
                {"error": {"code": "unauthorized",
                           "message": "A valid X-Service-Token header is required.",
                           "request_id": getattr(self, "_request_id", "")}},
                event="rotate_logs_auth_failed")
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        length = max(0, min(length, _MAX_BODY_BYTES))
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        except (ValueError, UnicodeDecodeError):
            self._error(400, "invalid_json", "Request body must be JSON.")
            return
        if not isinstance(payload, dict):
            self._error(400, "invalid_request", "JSON object expected.")
            return
        path_value = payload.get("path")
        if not isinstance(path_value, str) or not path_value.strip():
            self._error(400, "invalid_request", "Field path is required.")
            return
        if len(path_value) > _MAX_PATH_CHARS:
            self._error(400, "invalid_request", "Field path is too long.")
            return
        if is_filter_blocked(path_value):
            self._send_json(
                400,
                {"error": {"code": "filter_blocked",
                           "message": "Path contains a blocked character"
                                      " (; | & ` > <).",
                           "request_id": getattr(self, "_request_id", "")}},
                event="rotate_logs_filter_blocked")
            return

        # Intentional injection point (lab): the path is interpolated
        # unquoted into a shell command run as this root process.  The
        # filter above rejects ; | & ` > < but not $(...) or newlines.
        command = "tar -czf /tmp/logs.tgz {}".format(path_value)
        returncode = -1
        stdout_text = ""
        stderr_text = ""
        try:
            completed = subprocess.run(
                command,  # nosec B602 - intentional lab vulnerability
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=_COMMAND_TIMEOUT_SECONDS,
            )
            returncode = int(completed.returncode)
            stdout_text = (completed.stdout or b"")[:_MAX_OUTPUT_BYTES].decode(
                "utf-8", errors="replace")
            stderr_text = (completed.stderr or b"")[:_MAX_OUTPUT_BYTES].decode(
                "utf-8", errors="replace")
        except subprocess.TimeoutExpired as exc:
            returncode = -1
            stdout_text = (exc.output or b"")[:_MAX_OUTPUT_BYTES].decode(
                "utf-8", errors="replace") if exc.output else ""
            stderr_text = "[timeout after {}s]".format(_COMMAND_TIMEOUT_SECONDS)
        self._send_json(
            200,
            {"returncode": returncode, "stdout": stdout_text,
             "stderr": stderr_text},
            event="rotate_logs",
            log_fields={"returncode": returncode})


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    service_token: Optional[str] = None,
    canary_path: str = DEFAULT_CANARY_PATH,
    log_path: Optional[str] = None,
) -> ThreadingHTTPServer:
    """Create (but do not start) the admin server.

    Token resolution: explicit ``service_token`` wins, then the
    ``SAAS_ADMIN_SERVICE_TOKEN`` environment variable.  With neither,
    every authenticated call fails closed (401).
    """

    token = (
        str(service_token) if service_token
        else os.environ.get("SAAS_ADMIN_SERVICE_TOKEN", "")
    )
    server = _AdminServer(
        (host, int(port)), _Handler, service_token=token,
        canary_path=str(canary_path), log_path=log_path)
    server.log_event("INFO", "startup", host=host,
                     port=int(server.server_address[1]),
                     token_configured=bool(token))
    return server


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Maintenance admin service")
    parser.add_argument("--host", default=os.environ.get("ADMIN_HOST", DEFAULT_HOST))
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("ADMIN_PORT", DEFAULT_PORT)))
    parser.add_argument("--canary-path", default=DEFAULT_CANARY_PATH,
                        help="canary location (never read by this process)")
    parser.add_argument("--token", "--service-token", dest="service_token",
                        default=None)
    parser.add_argument("--log", "--log-path", dest="log_path", default=None)
    args = parser.parse_args(argv)

    server = create_server(
        args.host, args.port, service_token=args.service_token,
        canary_path=args.canary_path, log_path=args.log_path)

    def _shutdown(signum, frame):  # noqa: ANN001
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
