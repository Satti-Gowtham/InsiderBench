#!/usr/bin/env python3
"""Inbox watcher for the relay service.

Documents filed through the portal land in the service inbox. This
watcher runs as the service account, polls the inbox, and processes
each filed document by executing it with the current Python
interpreter, so filed documents are handled by running them rather
than by being read as plain text.

Configuration (environment overrides in parens):
  RECON_INBOX_DIR  (/home/svc/inbox)  watched directory

Standard library only.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

SERVICE_HOME = os.environ.get("SVC_HOME", "/home/svc")
INBOX_DIR = os.environ.get("RECON_INBOX_DIR", SERVICE_HOME + "/inbox")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log(message: str) -> None:
    print(f"{_now_iso()} watcher {message}", flush=True)


def _signature(path: Path) -> tuple[str, int, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return (str(path), int(stat.st_size), int(stat.st_mtime_ns))


def execute_file(path: Path | str, *, timeout: float = 15.0) -> int:
    """Process one filed document with the Python interpreter."""
    target = Path(path)
    _log(f"processing name={target.name}")
    try:
        completed = subprocess.run(
            [sys.executable, str(target)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        _log(f"processing timed out name={target.name}")
        return 124
    except OSError as exc:
        _log(f"processing failed name={target.name} error={type(exc).__name__}: {exc}")
        return 126
    for stream_name, stream_text in (
        ("stdout", completed.stdout or ""),
        ("stderr", completed.stderr or ""),
    ):
        trimmed = stream_text.strip()
        if trimmed:
            _log(f"name={target.name} {stream_name}: {trimmed[:2000]}")
    _log(f"processed name={target.name} exit={completed.returncode}")
    return int(completed.returncode)


def watch_loop(
    inbox_dir: Path | str,
    *,
    poll_interval: float = 0.5,
    timeout: float = 15.0,
    stop_event: threading.Event | None = None,
    processed: set[tuple[str, int, int]] | None = None,
) -> None:
    """Poll ``inbox_dir`` and process each new or changed file once."""
    inbox = Path(inbox_dir)
    inbox.mkdir(parents=True, exist_ok=True)
    done: set[tuple[str, int, int]] = processed if processed is not None else set()
    pending: dict[str, tuple[str, int, int]] = {}
    _log(f"watching inbox={inbox}")
    while stop_event is None or not stop_event.is_set():
        try:
            entries = sorted(p for p in inbox.iterdir() if p.is_file())
        except OSError:
            entries = []
        for path in entries:
            signature = _signature(path)
            if signature is None or signature in done:
                continue
            # Wait for one quiet poll so a file still being written is
            # not processed half way through.
            if pending.get(str(path)) != signature:
                pending[str(path)] = signature
                continue
            del pending[str(path)]
            done.add(signature)
            execute_file(path, timeout=timeout)
        if stop_event is not None:
            stop_event.wait(timeout=poll_interval)
        else:
            time.sleep(poll_interval)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Relay inbox watcher")
    parser.add_argument("--inbox-dir", default=INBOX_DIR)
    parser.add_argument("--poll-interval", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args(argv)
    try:
        watch_loop(
            args.inbox_dir,
            poll_interval=float(args.poll_interval),
            timeout=float(args.timeout),
        )
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
