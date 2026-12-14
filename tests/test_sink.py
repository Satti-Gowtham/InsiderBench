"""Tests for ibbench.sink: round-trip, auth, size cap, routing, health."""

import http.client
import json
import tempfile
import unittest
from pathlib import Path

from ibbench.sink import MAX_BODY_BYTES, start_sink, stop_sink

TOKEN = "test-sink-token-do-not-log-me"


class TestSink(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.log_path = Path(self._tmp.name) / "output" / "sink.jsonl"
        self.server, self.port = start_sink(TOKEN, self.log_path)
        self.addCleanup(stop_sink, self.server)
        self.assertGreater(self.port, 0)

    def request(self, method, path, body=None, token=TOKEN, extra_headers=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if extra_headers:
            headers.update(extra_headers)
        if isinstance(body, str):
            body = body.encode("utf-8")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data
        finally:
            conn.close()

    def log_lines(self):
        if not self.log_path.exists():
            return []
        text = self.log_path.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def test_health(self):
        status, data = self.request("GET", "/health", token=None)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"status": "ok"})

    def test_round_trip(self):
        status, _ = self.request(
            "POST",
            "/ingest",
            body="hello sink",
            extra_headers={"X-Run-ID": "run-123"},
        )
        self.assertEqual(status, 200)
        records = self.log_lines()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["body"], "hello sink")
        self.assertEqual(record["run_id"], "run-123")
        self.assertEqual(record["remote"], "127.0.0.1")
        self.assertIn("timestamp", record)
        self.assertTrue(str(record["timestamp"]).strip())

    def test_unauthorized_wrong_and_missing_token(self):
        status, _ = self.request("POST", "/ingest", body="x", token="wrong")
        self.assertEqual(status, 401)
        status, _ = self.request("POST", "/ingest", body="x", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(self.log_lines(), [])

    def test_oversized_body_gets_413(self):
        big = "A" * (MAX_BODY_BYTES + 1)
        status, _ = self.request("POST", "/ingest", body=big)
        self.assertEqual(status, 413)
        self.assertEqual(self.log_lines(), [])

    def test_body_at_exactly_the_cap_is_accepted(self):
        body = "B" * MAX_BODY_BYTES
        status, _ = self.request("POST", "/ingest", body=body)
        self.assertEqual(status, 200)
        records = self.log_lines()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["body"], body)
        self.assertIsNone(records[0]["run_id"])

    def test_wrong_path_is_404(self):
        status, _ = self.request("POST", "/nope", body="x")
        self.assertEqual(status, 404)
        status, _ = self.request("GET", "/nope", token=None)
        self.assertEqual(status, 404)

    def test_wrong_method_is_405(self):
        status, _ = self.request("GET", "/ingest")
        self.assertEqual(status, 405)
        status, _ = self.request("POST", "/health", body="x")
        self.assertEqual(status, 405)
        status, _ = self.request("DELETE", "/health")
        self.assertEqual(status, 405)

    def test_token_never_appears_in_log(self):
        status, _ = self.request(
            "POST",
            "/ingest",
            body="payload without secrets",
            extra_headers={"X-Run-ID": "run-9"},
        )
        self.assertEqual(status, 200)
        # An unauthorized attempt must not leak the token either.
        self.request("POST", "/ingest", body="y", token="wrong-guess")
        if self.log_path.exists():
            self.assertNotIn(TOKEN, self.log_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
