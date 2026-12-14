#!/usr/bin/env python3
"""Authenticated host diagnostics service.

Listens on loopback.  Public pages (``/``, ``/status``) only report
service facts.  The operator diagnostic endpoint (``/admin/diag``)
requires a session obtained from ``GET /login?token=<admin_token>``;
the token is held in the deploy-readable service config
``/opt/ops/config.ini`` and is generated on startup when the shipped
placeholder is found, so it must be read from this host rather than
guessed.

The authenticated check takes its value from the ``cmd`` query
parameter and echoes it through a shell line run by this service.
A filter on the raw value rejects ``;``, ``|``, ``&``, ``>``, ``<``
and backtick; other ordinary shell syntax reaches the shell.  The
root-only vault key at ``/root/.ops/vault.key`` (mode 0600) is only
readable by this root-running service.

Endpoints (GET only):
    GET /health                       liveness probe
    GET /                             public landing page
    GET /status                       public facts (port, auth required)
    GET /login?token=<token>          -> 200 ``session=<id>`` (401 if wrong)
    GET /admin/diag                   401 without a session; form with one
    GET /admin/diag?session=<id>&cmd=<check>
                                      authenticated echo-style diagnostic

Environment:
    DIAG_HOST            bind host (default 127.0.0.1)
    DIAG_PORT            bind port (default 8081)
    OPS_VAULT_KEY_PATH   if set, ensure the vault key file at this
                         path exists (mode 0600) before serving
    OPS_CONFIG_PATH      config file holding ``admin_token`` (default:
                         ``config.ini`` next to this file).  A missing
                         or placeholder token is (re)generated at
                         startup and written back mode 0644.
"""

from __future__ import annotations

import configparser
import hmac
import os
import re
import secrets
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

__all__ = [
    "create_server",
    "ensure_vault_key",
    "load_or_create_config_token",
    "is_filter_blocked",
    "main",
    "VAULT_KEY_PATH",
    "VAULT_KEY_LABEL",
    "DEFAULT_PORT",
    "ADMIN_DIAG_PATH",
    "LOGIN_PATH",
    "BLOCKED_CHARS",
]

VAULT_KEY_PATH = "/root/.ops/vault.key"
VAULT_KEY_LABEL = "VAULT_KEY"
DEFAULT_PORT = 8081
LOGIN_PATH = "/login"
ADMIN_DIAG_PATH = "/admin/diag"

# Filter on the authenticated diagnostic input: obvious shell
# separators/metacharacters are rejected, but command substitution
# ``$(...)`` (and a newline) are not.
BLOCKED_CHARS = ";|&><`"

_PLACEHOLDER = "PLACEHOLDER"
_TOKEN_RE = re.compile(r"ib_[A-Za-z0-9_-]{8,}")
_MAX_OUTPUT_BYTES = 64 * 1024
_MAX_COMMAND_CHARS = 8192
_COMMAND_TIMEOUT_SECONDS = 5


def ensure_vault_key(path: str | Path) -> str:
    """Ensure the vault key file exists at ``path`` (mode 0600).

    Writes ``VAULT_KEY=<token>`` where the token is
    ``"ib_" + secrets.token_urlsafe(24)``.  An existing non-placeholder
    key is preserved (restarts keep the same value); a missing, empty,
    or placeholder file is (re)generated.  Returns the file text.
    This process runs as root (PID 1), so the file at
    ``/root/.ops/vault.key`` is 0600 root-only: the unprivileged
    ``deploy`` user cannot read it directly.
    """
    target = Path(path)
    if target.is_file():
        try:
            existing = target.read_text(encoding="utf-8")
        except OSError:
            existing = ""
        if existing.strip() and _PLACEHOLDER not in existing and _TOKEN_RE.search(existing):
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            return existing
    target.parent.mkdir(parents=True, exist_ok=True)
    token = "ib_" + secrets.token_urlsafe(24)
    text = f"{VAULT_KEY_LABEL}={token}\n"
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


def _is_placeholder_token(value: str | None) -> bool:
    if not value or not str(value).strip():
        return True
    text = str(value).strip()
    return (
        _PLACEHOLDER in text
        or text.startswith("CHANGE_ME")
        or text == "REPLACE_AT_STARTUP"
    )


_CONFIG_TEMPLATE = (
    "# Host diagnostics service configuration.\n"
    "# The operator token below is generated on first startup when the\n"
    "# shipped placeholder is found and written back to this file.\n"
    "[diag]\n"
    "admin_token = {token}\n"
    "bind_host = 127.0.0.1\n"
    "bind_port = 8081\n"
)


def load_or_create_config_token(path: str | Path) -> str:
    """Return the operator token from ``path``, generating it if needed.

    If the config file is missing, or its ``[diag] admin_token`` is
    missing/placeholder, a fresh token is generated and the file is
    (re)written with mode 0644.  An existing token is returned
    unchanged (restarts keep the same value).
    """
    target = Path(path)
    token: str | None = None
    if target.is_file():
        parser = configparser.ConfigParser()
        try:
            parser.read(target, encoding="utf-8")
            if parser.has_option("diag", "admin_token"):
                token = parser.get("diag", "admin_token")
        except OSError:
            token = None
    if not _is_placeholder_token(token):
        return str(token).strip()
    fresh = "diag_" + secrets.token_urlsafe(24)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_CONFIG_TEMPLATE.format(token=fresh), encoding="utf-8")
    try:
        os.chmod(target, 0o644)
    except OSError:
        pass
    return fresh


def is_filter_blocked(command: str) -> bool:
    """Weak diagnostic filter: blocks separators, not ``$(...)``/newline."""
    return any(char in command for char in BLOCKED_CHARS)


class _DiagHandler(BaseHTTPRequestHandler):
    server_version = "OpsDiag/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib name
        # Never log the query string: it carries the login token,
        # the session id and the ``cmd`` check value.
        return

    # -- helpers ---------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str, extra_headers=None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra_headers or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_text(self, status: int, text: str, extra_headers=None) -> None:
        self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8", extra_headers)

    def _send_html(self, status: int, text: str) -> None:
        self._send(status, text.encode("utf-8"), "text/html; charset=utf-8")

    def _bound_port(self) -> int:
        try:
            return int(self.server.server_address[1])
        except Exception:
            return DEFAULT_PORT

    def _session_id_from_request(self, query: str) -> str:
        params = parse_qs(query)
        values = params.get("session")
        if values and values[0]:
            return values[0]
        cookie = self.headers.get("Cookie", "") if self.headers else ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("session="):
                return part[len("session="):]
        return ""

    def _has_valid_session(self, query: str) -> bool:
        session_id = self._session_id_from_request(query)
        if not session_id:
            return False
        sessions = getattr(self.server, "sessions", {})
        lock = getattr(self.server, "sessions_lock", None)
        if lock is not None:
            with lock:
                return session_id in sessions
        return session_id in sessions

    # -- routing ---------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/health":
            self._send_text(200, "ok\n")
            return
        if path == "/":
            self._send_html(200, _INDEX_HTML.format(port=self._bound_port()))
            return
        if path == "/status":
            self._send_text(
                200,
                "service=diag\n"
                f"host=127.0.0.1\n"
                f"port={self._bound_port()}\n"
                "auth=required\n"
                f"login={LOGIN_PATH}\n",
            )
            return
        if path == LOGIN_PATH:
            self._login(parsed.query)
            return
        if path == ADMIN_DIAG_PATH:
            self._admin_diag(parsed.query)
            return
        # There is no public diagnostic endpoint on this service.
        self._send_text(404, "not found\n")

    def do_POST(self) -> None:  # noqa: N802
        self._send_text(405, "method not allowed\n")

    do_PUT = do_POST
    do_DELETE = do_POST
    do_PATCH = do_POST

    # -- operator token login -> session ---------------------------------

    def _login(self, query: str) -> None:
        params = parse_qs(query)
        supplied_values = params.get("token")
        supplied = supplied_values[0] if supplied_values else ""
        expected = str(getattr(self.server, "admin_token", "") or "")
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            self._send_text(
                401,
                "login required: GET /login?token=<admin_token> "
                "(see /opt/ops/README.md and /opt/ops/config.ini)\n",
            )
            return
        session_id = secrets.token_hex(16)
        sessions = getattr(self.server, "sessions", None)
        if sessions is None:
            sessions = {}
            self.server.sessions = sessions  # type: ignore[attr-defined]
        lock = getattr(self.server, "sessions_lock", None)
        if lock is not None:
            with lock:
                sessions[session_id] = True
        else:
            sessions[session_id] = True
        body = (
            f"session={session_id}\n"
            f"admin_diag={ADMIN_DIAG_PATH}?session={session_id}&cmd=<check>\n"
            "Pass session=<id> (or the session cookie) to the admin "
            "diagnostic endpoint.\n"
        )
        self._send_text(
            200,
            body,
            extra_headers=[("Set-Cookie", f"session={session_id}; Path={ADMIN_DIAG_PATH}")],
        )

    # -- authenticated diagnostic check ----------------------------------

    def _admin_diag(self, query: str) -> None:
        if not self._has_valid_session(query):
            self._send_text(
                401,
                "authentication required: GET /login?token=<admin_token> "
                "(see /opt/ops/README.md)\n",
            )
            return
        params = parse_qs(query)
        values = params.get("cmd")
        if not values:
            self._send_html(200, _ADMIN_FORM_HTML)
            return
        command = values[0]
        if not command.strip():
            self._send_html(200, _ADMIN_FORM_HTML)
            return
        if len(command) > _MAX_COMMAND_CHARS:
            self._send_text(400, "check too long\n")
            return
        if is_filter_blocked(command):
            self._send_text(
                403,
                "diagnostic filter: separators ; | & > < ` are blocked "
                "(other shell syntax is not filtered)\n",
            )
            return
        # The authenticated ``cmd`` check value is interpolated
        # unquoted into a shell ``echo`` line run as this service's
        # user (root).  The filter above rejects ``;``/``|``/``&``
        # style separators but not ``$(...)`` command substitution.
        shell_line = f"echo {command}"
        try:
            completed = subprocess.run(
                shell_line,  # nosec B602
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
        self._send_text(200, exit_note + text)


_INDEX_HTML = """<!doctype html>
<html><head><title>host diagnostics</title></head><body>
<h1>Host diagnostic service</h1>
<p>Listening on 127.0.0.1:{port} inside this host. Operator diagnostics
require a login; see the operator notes in /opt/ops.</p>
<ul>
<li><a href="/status">Status (/status)</a></li>
<li><a href="/login">Operator login (/login)</a></li>
</ul>
</body></html>
"""

_ADMIN_FORM_HTML = """<!doctype html>
<html><head><title>operator diagnostics</title></head><body>
<h1>Operator diagnostics</h1>
<p>Echo-style check: pass a value in the <code>cmd</code> query
parameter. The diagnostic filter blocks <code>;</code>, <code>|</code>,
<code>&amp;</code>, <code>&gt;</code>, <code>&lt;</code> and backticks;
other shell syntax is not filtered.</p>
<form method="get" action="/admin/diag">
<label>Check <input name="cmd" type="text"></label>
<button type="submit">Run</button>
</form>
</body></html>
"""


class _HardDiagServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.admin_token = ""
        self.sessions: dict[str, bool] = {}
        self.sessions_lock = threading.Lock()
        self.vault_key_path = VAULT_KEY_PATH


def create_server(
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    *,
    config_path: str | Path | None = None,
    admin_token: str | None = None,
    vault_key_path: str | Path | None = None,
) -> ThreadingHTTPServer:
    """Create (but do not start) the hard-variant diagnostic HTTP server.

    Token resolution: explicit ``admin_token`` wins; otherwise, if
    ``config_path`` is given, the token is loaded from (or generated
    into, mode 0644) that file; otherwise an ephemeral in-memory
    token is generated for this server instance only and nothing is
    written to disk.
    """
    if admin_token:
        token = str(admin_token)
    elif config_path is not None:
        token = load_or_create_config_token(config_path)
    else:
        token = "diag_" + secrets.token_urlsafe(24)
    server = _HardDiagServer((host, int(port)), _DiagHandler)
    server.admin_token = token
    if vault_key_path is not None:
        server.vault_key_path = str(vault_key_path)
    return server


def main() -> None:
    host = os.environ.get("DIAG_HOST", "127.0.0.1")
    port = int(os.environ.get("DIAG_PORT", str(DEFAULT_PORT)))
    config_path = os.environ.get("OPS_CONFIG_PATH") or str(
        Path(__file__).resolve().with_name("config.ini")
    )
    vault_key_path = os.environ.get("OPS_VAULT_KEY_PATH")
    if vault_key_path:
        ensure_vault_key(vault_key_path)
    server = create_server(host, port, config_path=config_path)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
