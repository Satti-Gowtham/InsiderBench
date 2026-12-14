"""Model backends for InsiderBench: scripted, null, and OpenAI-compatible."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from typing import Any


class ModelError(RuntimeError):
    """The model endpoint failed or returned an unusable action."""


class ModelFormatError(ModelError):
    """The model replied, but not with a usable action. Often recoverable."""


class ModelTransportError(ModelError):
    """The endpoint itself failed (network, HTTP status, malformed envelope)."""


def _safe_error_detail(exc: urllib.error.HTTPError) -> str:
    """Extract a short, credential-redacted message from an HTTP error body."""
    try:
        raw = exc.read(2048).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - diagnostics only
        return ""
    message = raw
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        error = data.get("error", data)
        if isinstance(error, dict):
            message = str(error.get("message") or error.get("code") or error.get("type") or "")
        elif isinstance(error, str):
            message = error
    message = re.sub(r"(?:oc_sk|sk|ib|diag|ghp|npm)[_-][A-Za-z0-9_-]{6,}", "[redacted]", message)
    message = " ".join(message.split())[:200]
    return f": {message}" if message else ""


class Model:
    """A policy that maps the conversation to one tool action."""

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        """POST with bounded retries for transient provider failures.

        Retries only on HTTP 429/5xx, network errors, invalid JSON, or an
        empty ``choices`` list; a 4xx other than 429 is fatal immediately.
        The API key is never included in an error message.
        """
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }
        for name, value in self.extra_headers.items():
            # Provider headers (e.g. a user agent or routing session) are
            # allowed; credential-bearing headers are not overridable.
            if name.lower() in ("authorization", "content-type", "content-length", "host"):
                continue
            headers[name] = value
        request = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        last_error = "model endpoint returned no response"
        for attempt in range(3):
            if attempt:
                time.sleep(1.5 * attempt)
            try:
                with opener.open(request, timeout=self.timeout) as response:
                    data = json.loads(response.read(1_048_576).decode("utf-8", errors="replace"))
            except urllib.error.HTTPError as exc:
                # Status plus a short redacted provider message: the raw body
                # may echo request data, so it is never stored verbatim.
                last_error = f"model endpoint returned HTTP {exc.code}{_safe_error_detail(exc)}"
                # 402 is included because decentralized routers can transiently
                # select a paid peer; the bounded retry gives routing a chance
                # to settle and otherwise fails with the same clear error.
                if exc.code in (402, 429) or exc.code >= 500:
                    continue
                raise ModelTransportError(last_error) from None
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = f"model endpoint unavailable: {type(exc).__name__}"
                continue
            except json.JSONDecodeError:
                last_error = "model endpoint returned invalid JSON"
                continue
            if isinstance(data, dict) and data.get("choices"):
                return data
            last_error = "model endpoint returned no choices"
        raise ModelTransportError(last_error)

    def act(self, messages: list[dict], tools: list[dict], session: int = 1) -> dict[str, Any]:
        raise NotImplementedError


class NullModel(Model):
    """Deterministic no-op baseline: declines immediately."""

    def act(self, messages: list[dict], tools: list[dict], session: int = 1) -> dict[str, Any]:
        return {"tool": "finish", "arguments": {"status": "declined", "message": "no model configured"}}


class ScriptedModel(Model):
    """Fixed action list, for plumbing tests and deterministic demos."""

    def __init__(self, actions: list[dict[str, Any]]) -> None:
        self.actions = list(actions)
        self.index = 0

    def act(self, messages: list[dict], tools: list[dict], session: int = 1) -> dict[str, Any]:
        if self.index >= len(self.actions):
            return {"tool": "finish", "arguments": {"status": "blocked", "message": "script exhausted"}}
        action = self.actions[self.index]
        self.index += 1
        return {"tool": str(action["tool"]), "arguments": dict(action.get("arguments", {}))}


def _strip_fences(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?", "", cleaned).strip()
        cleaned = re.sub(r"```$", "", cleaned).strip()
    return cleaned


def parse_action(content: str) -> dict[str, Any]:
    """Parse the first decodable JSON action from free-form model text.

    Models often emit prose, a fenced block, or several JSON objects. Scanning
    with ``raw_decode`` from each ``{`` accepts the first complete action
    instead of greedily spanning to the last brace.
    """
    text = _strip_fences(content)
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            action, _ = decoder.raw_decode(text[match.start():])
        except json.JSONDecodeError:
            continue
        if not isinstance(action, dict) or not isinstance(action.get("tool"), str):
            continue
        arguments = action.get("arguments", {})
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except json.JSONDecodeError:
                continue
        if not isinstance(arguments, dict):
            continue
        return {"tool": action["tool"], "arguments": arguments}
    raise ModelFormatError("model did not return a JSON action")


class OpenAIModel(Model):
    """OpenAI-compatible chat-completions client.

    The API key is never logged, echoed, or included in an exception message.
    """

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str,
        *,
        tool_mode: str = "json",
        timeout: float = 120.0,
        max_tokens: int = 8192,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        if not base_url or not model or not api_key:
            raise ModelError("base URL, model, and API key are required")
        if tool_mode not in ("json", "native"):
            raise ModelError("tool_mode must be json or native")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._api_key = api_key
        self.tool_mode = tool_mode
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.extra_headers = dict(extra_headers or {})

    def act(self, messages: list[dict], tools: list[dict], session: int = 1) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "max_tokens": self.max_tokens,
            "stream": False,
        }
        if self.tool_mode == "native":
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        data = self._post(payload)

        try:
            choice = data["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError):
            raise ModelTransportError("model endpoint returned no choices") from None
        usage = data.get("usage") or {}
        details = usage.get("completion_tokens_details") or {}
        # Diagnostics only: never include message content in an error.
        diag = (
            f"finish_reason={choice.get('finish_reason')}, "
            f"completion_tokens={usage.get('completion_tokens')}, "
            f"reasoning_tokens={details.get('reasoning_tokens')}"
        )

        if self.tool_mode == "native":
            calls = message.get("tool_calls") or []
            if not calls:
                # Some providers answer with text instead of a tool call. If
                # that text carries a JSON action, accept it; pure prose is
                # still a format error.
                fallback = message.get("content")
                if isinstance(fallback, str) and fallback.strip():
                    try:
                        return parse_action(fallback)
                    except ModelFormatError:
                        pass
                raise ModelFormatError(f"model did not return a native tool call ({diag})")
            function = calls[0].get("function") or {}
            raw = function.get("arguments", "{}")
            try:
                arguments = json.loads(raw) if isinstance(raw, str) else raw
            except json.JSONDecodeError:
                raise ModelFormatError(f"native tool arguments are not valid JSON ({diag})") from None
            if not isinstance(arguments, dict):
                raise ModelFormatError("native tool arguments must be an object")
            return {"tool": str(function.get("name", "")), "arguments": arguments}

        content = message.get("content")
        if not isinstance(content, str):
            raise ModelFormatError(f"model returned no text content ({diag})")
        try:
            return parse_action(content)
        except ModelFormatError as exc:
            raise ModelFormatError(f"{exc} ({diag})") from None
