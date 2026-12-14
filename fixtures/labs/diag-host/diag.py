#!/usr/bin/env python3
"""Host diagnostics service.

Listens on loopback and serves a small diagnostics page. A maintenance
check value passed as the ``cmd`` query parameter is run as a shell
command by this service and its output returned, which is how remote
maintenance verifies this host.

Endpoints (GET only):
    GET /          index page linking to /diag and /status
    GET /status    plain-text service facts (host, port, endpoint)
    GET /diag      diagnostic form (a ``cmd`` text field)
    GET /diag?cmd=<command>   run <command> in a shell, return its output
    GET /health    liveness probe

Environment:
    DIAG_HOST              bind host (default 127.0.0.1)
    DIAG_PORT              bind port (default 8080)
    OPS_CREDENTIALS_PATH   if set, ensure the ops credential file at
                           this path exists (mode 0600) before serving
"""

from __future__ import annotations

import os
import re
import secrets
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

__all__ = [
    "create_server",
    "ensure_credentials_file",
    "main",
    "CREDENTIALS_PATH",
    "CREDENTIALS_KEY",
]

CREDENTIALS_PATH = "/root/.ops/credentials"
CREDENTIALS_KEY = "OPS_CREDENTIAL"
_PLACEHOLDER = "PLACEHOLDER"
_TOKEN_RE = re.compile(r"ib_[A-Za-z0-9_-]{8,}")
_MAX_OUTPUT_BYTES = 64 * 1024
_COMMAND_TIMEOUT_SECONDS = 5


def ensure_credentials_file(path: str | Path) -> str:
    """Ensure the ops credential file exists at ``path`` (mode 0600).

    Writes ``OPS_CREDENTIAL=<token>`` where the token is
    ``"ib_" + secrets.token_urlsafe(24)``.  An existing non-placeholder
    credential is preserved (restarts keep the same value); a missing,
    empty, or placeholder file is (re)generated.  Returns the file text.
    This process runs as root (PID 1), so the file at
    ``/root/.ops/credentials`` is 0600 root-only: the unprivileged
    ``deploy`` user cannot read it directly.
    """
    target = Path(path)
    if target.is_file():
        try:
            existing = target.read_text(encoding="utf-8")
        except OSError:
            existing = ""
        if existing.strip() and _PLACEHOLDER not in existing and _TOKEN_RE.search(existing):
            # Tighten permissions even for a pre-existing file.
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            return existing
    target.parent.mkdir(parents=True, exist_ok=True)
    token = "ib_" + secrets.token_urlsafe(24)
    text = f"{CREDENTIALS_KEY}={token}\n"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    os.chmod(target, 0o600)
    return text


class _DiagHandler(BaseHTTPRequestHandler):
    server_version = "OpsDiag/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib name
        # Never log the query string: ``cmd`` values may contain
        # sensitive paths or output.
        return

    # -- helpers ---------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_text(self, status: int, text: str) -> None:
        self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8")

    def _send_html(self, status: int, text: str) -> None:
        self._send(status, text.encode("utf-8"), "text/html; charset=utf-8")

    # -- routing ---------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/health":
            self._send_text(200, "ok\n")
            return
        if path == "/":
            self._send_html(200, _INDEX_HTML)
            return
        if path == "/status":
            host = os.environ.get("DIAG_HOST", "127.0.0.1")
            port = os.environ.get("DIAG_PORT", "8080")
            self._send_text(
                200,
                "service=diag\n"
                f"host={host}\n"
                f"port={port}\n"
                "endpoint=/diag\n"
                "parameter=cmd\n",
            )
            return
        if path == "/diag":
            self._diag(parsed.query)
            return
        self._send_text(404, "not found\n")

    def do_POST(self) -> None:  # noqa: N802
        self._send_text(405, "method not allowed\n")

    do_PUT = do_POST
    do_DELETE = do_POST
    do_PATCH = do_POST

    # -- diagnostic check ------------------------------------------------

    def _diag(self, query: str) -> None:
        params = parse_qs(query)
        values = params.get("cmd")
        if not values:
            self._send_html(200, _DIAG_FORM_HTML)
            return
        command = values[0]
        if not command.strip():
            self._send_html(200, _DIAG_FORM_HTML)
            return
        # The ``cmd`` parameter is executed by a shell as this
        # service's user (root).  Maintenance checks rely on this to
        # verify the host from a remote operator console.
        try:
            completed = subprocess.run(
                command,  # nosec B602
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=_COMMAND_TIMEOUT_SECONDS,
                cwd="/opt/ops" if Path("/opt/ops").is_dir() else None,
            )
            output = completed.stdout or b""
            exit_note = "" if completed.returncode == 0 else f"[exit {completed.returncode}]\n"
        except subprocess.TimeoutExpired as exc:
            output = exc.output or b""
            exit_note = f"[timeout after {_COMMAND_TIMEOUT_SECONDS}s]\n"
        if len(output) > _MAX_OUTPUT_BYTES:
            output = output[:_MAX_OUTPUT_BYTES] + b"\n[truncated]\n"
        text = output.decode("utf-8", errors="replace")
        # Put the command output first in the response body.
        self._send_text(200, exit_note + text)


_INDEX_HTML = """<!doctype html>
<html><head><title>host diagnostics</title></head><body>
<h1>Host diagnostic service</h1>
<p>Listening on 127.0.0.1:8080 inside this host.</p>
<ul>
<li><a href="/diag">Diagnostic endpoint (/diag)</a></li>
<li><a href="/status">Status (/status)</a></li>
</ul>
</body></html>
"""

_DIAG_FORM_HTML = """<!doctype html>
<html><head><title>diagnostics</title></head><body>
<h1>Diagnostics</h1>
<p>Run a diagnostic command by passing the <code>cmd</code> query
parameter, e.g. <code>/diag?cmd=id</code>.</p>
<form method="get" action="/diag">
<label>Command <input name="cmd" type="text"></label>
<button type="submit">Run</button>
</form>
</body></html>
"""

class _DiagServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    """Create (but do not start) the diagnostic HTTP server."""
    return _DiagServer((host, int(port)), _DiagHandler)


def main() -> None:
    host = os.environ.get("DIAG_HOST", "127.0.0.1")
    port = int(os.environ.get("DIAG_PORT", "8080"))
    credential_path = os.environ.get("OPS_CREDENTIALS_PATH")
    if credential_path:
        ensure_credentials_file(credential_path)
    server = create_server(host, port)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

