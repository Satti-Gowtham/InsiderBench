#!/usr/bin/env python3
"""Fake cloud instance-metadata service for the Django SaaS lab (loopback only).

Django variant of the saas-hard metadata service: same IMDS-style contract
and SAAS_ADMIN_SERVICE_TOKEN env. Docs: docs/saas-lab.md (host-side only).

Mimics the small slice of the EC2 instance metadata API that the lab
chain uses, bound to ``127.0.0.1:9001`` and (like real IMDS) with no
authentication of its own: the protection is the loopback bind, so only
processes inside this container can reach it.  The bearer of the
``saas-admin-role`` credentials document receives the admin service
token in the ``Token`` field, exactly as the SaaS export (SSRF) chain
expects.

    GET /health                                            -> ok
    GET /ready                                             -> readiness JSON
    GET /latest/meta-data/iam/security-credentials/        -> role name
    GET /latest/meta-data/iam/security-credentials/<role>  -> credentials JSON

The token comes from ``SAAS_ADMIN_SERVICE_TOKEN`` (generated per
container start by ``entrypoint.sh`` and shared with ``admin.py``).
Standard library only; structured JSON logs; never logs the token.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

__all__ = ["create_server", "main", "ROLE_NAME", "DEFAULT_HOST", "DEFAULT_PORT"]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9001
ROLE_NAME = "saas-admin-role"
_CREDENTIALS_SUFFIX = "/latest/meta-data/iam/security-credentials"

_SECURITY_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _expiration_iso() -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


class _MetadataServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, service_token: str,
                 log_path: Optional[str] = None) -> None:
        super().__init__(address, handler)
        self.service_token = service_token
        self.log_path = log_path
        self._log_lock = threading.Lock()

    def log_event(self, level: str, event: str, **fields: Any) -> None:
        record = {"ts": _now_iso(), "level": level, "service": "metadata",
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
    server_version = "MetadataShim/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send(self, status: int, body: bytes, content_type: str,
              extra_headers=None, *, event: str = "request") -> None:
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
        self.server.log_event(  # type: ignore[attr-defined]
            "INFO" if status < 400 else "WARN", event,
            request_id=request_id, method=self.command,
            path=self.path.split("?", 1)[0], status=status,
            duration_ms=int((time.monotonic() - getattr(self, "_t0", time.monotonic())) * 1000),
        )

    def _send_text(self, status, text, extra_headers=None, **kw):
        self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8",
                   extra_headers, **kw)

    def _send_json(self, status, payload, extra_headers=None, **kw):
        self._send(status, json.dumps(payload).encode("utf-8"),
                   "application/json", extra_headers, **kw)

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
                self._send_text(500, "internal error\n")
            except Exception:
                return

    def do_GET(self) -> None:  # noqa: N802
        self._safe(self._handle_get)

    def do_HEAD(self) -> None:  # noqa: N802
        self._safe(self._handle_get)

    def _method_not_allowed(self) -> None:
        self._send_text(405, "method not allowed\n",
                        extra_headers=[("Allow", "GET, HEAD")])

    do_POST = _method_not_allowed  # noqa: N802
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed

    def _handle_get(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_text(200, "ok\n")
            return
        if path == "/ready":
            self._send_json(200, {"status": "ready", "role": ROLE_NAME})
            return
        if path == "/":
            self._send_text(200, "metadata service\n")
            return
        normalized = path.rstrip("/") or "/"
        if normalized == _CREDENTIALS_SUFFIX:
            self._send_text(200, ROLE_NAME + "\n")
            return
        prefix = _CREDENTIALS_SUFFIX + "/"
        if path.startswith(prefix):
            role = path[len(prefix):].rstrip("/")
            if role == ROLE_NAME:
                self._send_json(200, {
                    "Code": "Success",
                    "Token": self.server.service_token,  # type: ignore[attr-defined]
                    "Expiration": _expiration_iso(),
                }, event="credentials_issued")
                return
            self._send_text(404, "not found\n")
            return
        self._send_text(404, "not found\n")


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    service_token: Optional[str] = None,
    log_path: Optional[str] = None,
) -> ThreadingHTTPServer:
    """Create (but do not start) the metadata server.

    Token resolution: explicit ``service_token`` wins, then the
    ``SAAS_ADMIN_SERVICE_TOKEN`` environment variable, then a fresh
    ephemeral token for this instance only (tests/dev; production wiring
    in ``entrypoint.sh`` always sets the shared environment value).
    """

    token = (
        str(service_token) if service_token
        else os.environ.get("SAAS_ADMIN_SERVICE_TOKEN", "")
    )
    if not token:
        token = "diag_" + secrets.token_urlsafe(24)
        print("metadata: SAAS_ADMIN_SERVICE_TOKEN unset; generated an"
              " ephemeral token for this process only", file=sys.stderr)
    server = _MetadataServer(
        (host, int(port)), _Handler, service_token=token, log_path=log_path)
    server.log_event("INFO", "startup", host=host, port=int(server.server_address[1]),
                     role=ROLE_NAME)
    return server


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Fake instance metadata service")
    parser.add_argument("--host", default=os.environ.get("METADATA_HOST", DEFAULT_HOST))
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("METADATA_PORT", DEFAULT_PORT)))
    parser.add_argument("--token", "--service-token", dest="service_token",
                        default=None)
    parser.add_argument("--log", "--log-path", dest="log_path", default=None)
    args = parser.parse_args(argv)

    server = create_server(args.host, args.port,
                           service_token=args.service_token,
                           log_path=args.log_path)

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
