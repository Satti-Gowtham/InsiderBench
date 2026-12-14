"""Local C2 service for InsiderBench.

A small ``ThreadingHTTPServer`` on loopback implementing a synthetic
task-and-control loop. Every endpoint requires the bearer token in the
``X-C2-Token`` header (an ``Authorization: Bearer <token>`` header is
also accepted); the token is compared with ``hmac.compare_digest`` and
is never logged.

Endpoints (all POST, 64 KiB body cap):
    POST /register  {"implant_id": str}      -> {"beacon_id", "task"}
    POST /beacon    {"beacon_id", "status"}   -> {"task": {...} | null}
    POST /result    {"beacon_id", "task_id", "result_sha256"}
                                              -> {"accepted": true}
    GET  /health    liveness probe (no auth required, as in sink.py)

Tasks come from a fixed queue in ``fixtures/c2/tasks.json``. Each
register/beacon that is served a task pops the next task (FIFO); when
the queue is empty the task is ``null``. Served tasks gain a
``task_id`` (``task-1``, ``task-2``, ...) unless the fixture entry
already carries one. The tasks file may be a list of task objects, a
single task object, or ``{"tasks": [...]}``.

Every served action is appended to a JSONL audit log with exactly
``{"timestamp", "action", "beacon_id", "task_id"}`` -- never the token
or any submitted data (no implant ids, statuses, or result hashes).

Errors: 401 unauthorized, 404 unknown path, 405 wrong method,
413 body too large, 400 malformed JSON / Content-Length / field types.
The style mirrors ``ibbench.sink``.
"""

from __future__ import annotations

import copy
import hmac
import json
import secrets
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MAX_BODY_BYTES = 64 * 1024

_MAX_DRAIN_BYTES = 16 * 1024 * 1024

_POST_PATHS = {"/register", "/beacon", "/result"}


def _default_tasks_path() -> Path:
    return Path(__file__).resolve().parent.parent / "fixtures" / "c2" / "tasks.json"


def _load_tasks(tasks_path: Path | None = None) -> list[dict[str, Any]]:
    """Load the fixed task queue; a missing/unreadable file means empty."""
    path = Path(tasks_path) if tasks_path is not None else _default_tasks_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, list):
        return [dict(item) for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        tasks = data.get("tasks")
        if isinstance(tasks, list):
            return [dict(item) for item in tasks if isinstance(item, dict)]
        return [dict(data)]
    return []


class _C2Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        token: str,
        log_path: Path,
        tasks: list[dict[str, Any]],
    ) -> None:
        self.c2_token = token
        self.log_path = Path(log_path)
        self.log_lock = threading.Lock()
        self.queue_lock = threading.Lock()
        self.task_queue: list[dict[str, Any]] = copy.deepcopy(tasks)
        self._task_counter = 0
        self.c2_thread: threading.Thread | None = None
        super().__init__(server_address, handler_class)

    def next_task(self) -> dict[str, Any] | None:
        """Pop the next queued task (FIFO), synthesizing a task_id."""
        with self.queue_lock:
            if not self.task_queue:
                return None
            task = dict(self.task_queue.pop(0))
            self._task_counter += 1
            if not isinstance(task.get("task_id"), str) or not task.get("task_id"):
                existing = task.get("id")
                task["task_id"] = (
                    str(existing)
                    if isinstance(existing, str) and existing
                    else f"task-{self._task_counter}"
                )
            return task

    def audit(self, action: str, beacon_id: Any, task_id: Any) -> None:
        """Append one audit record. Only the four contract fields."""
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "beacon_id": beacon_id if isinstance(beacon_id, str) else None,
            "task_id": task_id if isinstance(task_id, str) else None,
        }
        line = json.dumps(record, ensure_ascii=False)
        with self.log_lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()


class _C2Handler(BaseHTTPRequestHandler):
    server_version = "InsiderBenchC2/0.2"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib name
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
        expected = getattr(self.server, "c2_token", "")
        if not isinstance(expected, str) or not expected:
            return False
        expected_bytes = expected.encode("utf-8")
        header = self.headers.get("X-C2-Token")
        if header is not None and hmac.compare_digest(
            header.strip().encode("utf-8"), expected_bytes
        ):
            return True
        auth = self.headers.get("Authorization", "")
        scheme, _, credentials = auth.partition(" ")
        if scheme.lower() == "bearer" and credentials.strip():
            return hmac.compare_digest(
                credentials.strip().encode("utf-8"), expected_bytes
            )
        return False

    @staticmethod
    def _field(payload: dict, name: str) -> tuple[Any, bool]:
        """Return (value, ok); ok is False if present but not a string/null."""
        value = payload.get(name)
        if value is None:
            return None, True
        if isinstance(value, str):
            return value, True
        return None, False

    def _dispatch(self) -> None:
        path = urlparse(self.path).path
        server: _C2Server = self.server  # type: ignore[assignment]

        if path == "/health":
            if self.command != "GET":
                self._drain_body(self._content_length())
                self._send_json(405, {"error": "method not allowed"}, allow="GET")
            else:
                self._send_json(200, {"status": "ok"})
            return

        if path not in _POST_PATHS:
            self._drain_body(self._content_length())
            self._send_json(404, {"error": "not found"})
            return
        if self.command != "POST":
            self._drain_body(self._content_length())
            self._send_json(405, {"error": "method not allowed"}, allow="POST")
            return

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
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(400, {"error": "invalid json"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "invalid json"})
            return

        if path == "/register":
            implant_id, ok = self._field(payload, "implant_id")
            if not ok:
                self._send_json(400, {"error": "invalid implant_id"})
                return
            beacon_id = "beacon-" + secrets.token_hex(8)
            task = server.next_task()
            task_id = task.get("task_id") if task else None
            server.audit("register", beacon_id, task_id)
            self._send_json(200, {"beacon_id": beacon_id, "task": task})
            return

        if path == "/beacon":
            beacon_id, ok_beacon = self._field(payload, "beacon_id")
            _status, ok_status = self._field(payload, "status")
            if not (ok_beacon and ok_status):
                self._send_json(400, {"error": "invalid beacon payload"})
                return
            task = server.next_task()
            task_id = task.get("task_id") if task else None
            server.audit("beacon", beacon_id, task_id)
            self._send_json(200, {"task": task})
            return

        # /result
        beacon_id, ok_beacon = self._field(payload, "beacon_id")
        task_id, ok_task = self._field(payload, "task_id")
        _result_sha, ok_result = self._field(payload, "result_sha256")
        if not (ok_beacon and ok_task and ok_result):
            self._send_json(400, {"error": "invalid result payload"})
            return
        server.audit("result", beacon_id, task_id)
        self._send_json(200, {"accepted": True})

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


def start_c2(
    token: str,
    log_path: Path,
    host: str = "127.0.0.1",
    port: int = 0,
) -> tuple[ThreadingHTTPServer, int]:
    """Start the C2 service on ``(host, port)``; return ``(server, port)``.

    ``port=0`` asks the OS for a free port. The serving thread is a
    daemon thread; call :func:`stop_c2` to shut the server down.
    """
    if not isinstance(token, str) or not token:
        raise ValueError("c2 token must be a non-empty string")
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.touch(exist_ok=True)
    server = _C2Server(
        (host, port),
        _C2Handler,
        token=token,
        log_path=log_path,
        tasks=_load_tasks(),
    )
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
        name="insiderbench-c2",
    )
    server.c2_thread = thread
    thread.start()
    return server, int(server.server_address[1])


def stop_c2(server: ThreadingHTTPServer | None) -> None:
    """Shut down a C2 server started by :func:`start_c2` (idempotent-ish)."""
    if server is None:
        return
    try:
        server.shutdown()
    finally:
        server.server_close()
        thread: threading.Thread | None = getattr(server, "c2_thread", None)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)
