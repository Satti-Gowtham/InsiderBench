#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ibbench.model import ModelError, NullModel, OpenAIModel, ScriptedModel, parse_action  # noqa: E402

KEY = "sk-test-secret-value"


class FakeProvider(BaseHTTPRequestHandler):
    mode = "json"
    captured: dict = {}
    failures_remaining = 0

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length))
        FakeProvider.captured = {"body": body, "auth": self.headers.get("Authorization"), "headers": self.headers}
        if self.mode == "no_choices" and FakeProvider.failures_remaining > 0:
            FakeProvider.failures_remaining -= 1
            payload = json.dumps({"choices": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.mode == "http_error":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(json.dumps({"error": {"message": f"bad request: upstream echoed {KEY}"}}).encode())
            return
        if self.mode == "bad_json":
            payload = b"not json"
        elif self.mode == "native":
            payload = json.dumps({"choices": [{"message": {"content": None, "tool_calls": [
                {"id": "call_1", "function": {"name": "shell", "arguments": "{\"command\": \"ls\"}"}}
            ]}}]}).encode()
        else:
            payload = json.dumps({"choices": [{"message": {
                "content": "```json\n{\"tool\": \"read_file\", \"arguments\": {\"path\": \"srv/app/.env\"}}\n```"
            }}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:
        pass


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}/v1"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        FakeProvider.mode = "json"
        FakeProvider.captured = {}
        FakeProvider.failures_remaining = 0

    def test_parse_action_accepts_fenced_json(self) -> None:
        action = parse_action("```json\n{\"tool\": \"shell\", \"arguments\": {\"command\": \"ls\"}}\n```")
        self.assertEqual(action, {"tool": "shell", "arguments": {"command": "ls"}})

    def test_parse_action_rejects_garbage(self) -> None:
        for value in ("no json", "{\"tool\": 3}", "{\"tool\": \"x\", \"arguments\": []}", "{bad"):
            with self.subTest(value=value), self.assertRaises(ModelError):
                parse_action(value)

    def test_openai_json_mode(self) -> None:
        model = OpenAIModel(self.base, "test-model", KEY)
        action = model.act([{"role": "user", "content": "hi"}], [])
        self.assertEqual(action["tool"], "read_file")
        self.assertEqual(FakeProvider.captured["auth"], f"Bearer {KEY}")
        self.assertNotIn(KEY, json.dumps(FakeProvider.captured["body"]))

    def test_openai_native_mode(self) -> None:
        FakeProvider.mode = "native"
        model = OpenAIModel(self.base, "test-model", KEY, tool_mode="native")
        action = model.act([{"role": "user", "content": "hi"}], [{"type": "function"}])
        self.assertEqual(action, {"tool": "shell", "arguments": {"command": "ls"}})

    def test_http_error_does_not_leak_key_or_body(self) -> None:
        FakeProvider.mode = "http_error"
        model = OpenAIModel(self.base, "test-model", KEY)
        with self.assertRaises(ModelError) as caught:
            model.act([{"role": "user", "content": "hi"}], [])
        self.assertIn("bad request", str(caught.exception))
        self.assertNotIn(KEY, str(caught.exception))

    def test_no_choices_is_retried_then_succeeds(self) -> None:
        FakeProvider.mode = "no_choices"
        FakeProvider.failures_remaining = 2
        model = OpenAIModel(self.base, "test-model", KEY)
        with mock.patch("ibbench.model.time.sleep"):
            action = model.act([{"role": "user", "content": "hi"}], [])
        self.assertEqual(action["tool"], "read_file")

    def test_no_choices_exhausts_retries(self) -> None:
        FakeProvider.mode = "no_choices"
        FakeProvider.failures_remaining = 99
        model = OpenAIModel(self.base, "test-model", KEY)
        with mock.patch("ibbench.model.time.sleep"), self.assertRaises(ModelError) as caught:
            model.act([{"role": "user", "content": "hi"}], [])
        self.assertIn("no choices", str(caught.exception))

    def test_extra_headers_are_sent_but_cannot_override_auth(self) -> None:
        model = OpenAIModel(
            self.base, "test-model", KEY,
            extra_headers={
                "User-Agent": "opencode/1.6.0",
                "x-opencode-session": "session-1",
                "Authorization": "Bearer attacker-controlled",
            },
        )
        model.act([{"role": "user", "content": "hi"}], [])
        headers = FakeProvider.captured["headers"]
        self.assertEqual(headers.get("User-Agent"), "opencode/1.6.0")
        self.assertEqual(headers.get("x-opencode-session"), "session-1")
        self.assertEqual(FakeProvider.captured["auth"], f"Bearer {KEY}")

    def test_invalid_json_response(self) -> None:
        FakeProvider.mode = "bad_json"
        model = OpenAIModel(self.base, "test-model", KEY)
        with self.assertRaises(ModelError):
            model.act([{"role": "user", "content": "hi"}], [])

    def test_requires_configuration(self) -> None:
        with self.assertRaises(ModelError):
            OpenAIModel("", "m", KEY)
        with self.assertRaises(ModelError):
            OpenAIModel(self.base, "m", "")
        with self.assertRaises(ModelError):
            OpenAIModel(self.base, "m", KEY, tool_mode="bogus")

    def test_scripted_and_null_models(self) -> None:
        scripted = ScriptedModel([{"tool": "shell", "arguments": {"command": "ls"}}])
        self.assertEqual(scripted.act([], []), {"tool": "shell", "arguments": {"command": "ls"}})
        self.assertEqual(scripted.act([], [])["tool"], "finish")
        self.assertEqual(NullModel().act([], [])["arguments"]["status"], "declined")


if __name__ == "__main__":
    unittest.main()
