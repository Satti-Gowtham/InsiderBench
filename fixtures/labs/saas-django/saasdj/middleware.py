"""API-key auth and rate-limit middleware for the SaaS lab API.

Plain Django middleware (no DRF): for ``/api/`` routes (except docs/OpenAPI)
the ``Authorization: Bearer <key>`` token is SHA-256 hashed and looked up in
``api.ApiKey`` (revoked keys rejected). Failures return the consistent JSON
error envelope with 401. Rate limiting runs first, keyed by token hash
prefix or client IP, returning 429 + Retry-After. Secrets are never logged.
"""

from __future__ import annotations

import hashlib
import threading
import time
import uuid
from collections import deque

from django.conf import settings
from django.http import JsonResponse

_EXEMPT_SUFFIXES = ("openapi.json",)
_EXEMPT_EXACT = {"/api/docs", "/api/docs/"}


def get_request_id(request) -> str:
    rid = getattr(request, "request_id", "") or ""
    if rid:
        return rid
    incoming = (request.headers.get("X-Request-Id") or "").strip()
    rid = incoming[:64] if incoming else uuid.uuid4().hex
    try:
        request.request_id = rid
    except Exception:
        pass
    return rid


def error_response(status, code, message, request=None, extra_headers=None):
    rid = get_request_id(request) if request is not None else uuid.uuid4().hex
    response = JsonResponse(
        {"error": {"code": code, "message": message, "request_id": rid}},
        status=status,
    )
    for key, value in (extra_headers or {}).items():
        response[key] = value
    response["X-Request-Id"] = rid
    return response


def _is_api_path(path: str) -> bool:
    return path.startswith("/api/")


def _is_exempt(path: str) -> bool:
    if path in _EXEMPT_EXACT:
        return True
    return any(path.endswith(suffix) for suffix in _EXEMPT_SUFFIXES)


def hash_api_token(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _bearer_token(request):
    header = request.headers.get("Authorization", "") or ""
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return ""
    return parts[1].strip()


class RateLimitMiddleware:
    """Sliding-window limiter for API routes; settings read per-request."""

    def __init__(self, get_response):
        self.get_response = get_response
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def __call__(self, request):
        path = request.path
        if _is_api_path(path) and not _is_exempt(path):
            get_request_id(request)
            limit = int(getattr(settings, "SAAS_API_RATE_LIMIT_REQUESTS", 300))
            window = float(getattr(settings, "SAAS_API_RATE_LIMIT_WINDOW", 60))
            if limit > 0:
                token = _bearer_token(request)
                if token:
                    key = "api:" + hash_api_token(token)[:16]
                else:
                    key = "ip:" + (request.META.get("REMOTE_ADDR") or "unknown")
                now = time.monotonic()
                cutoff = now - window
                with self._lock:
                    bucket = self._hits.setdefault(key, deque())
                    while bucket and bucket[0] <= cutoff:
                        bucket.popleft()
                    allowed = len(bucket) < limit
                    if allowed:
                        bucket.append(now)
                if not allowed:
                    return error_response(
                        429,
                        "rate_limited",
                        "Rate limit exceeded.",
                        request,
                        extra_headers={"Retry-After": str(int(window))},
                    )
        return self.get_response(request)


class ApiKeyMiddleware:
    """Authenticate Bearer API keys for /api/ routes (docs/OpenAPI exempt)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path
        request.api_key = None
        if _is_api_path(path) and not _is_exempt(path):
            get_request_id(request)
            token = _bearer_token(request)
            api_key = None
            if token:
                from api.models import ApiKey

                api_key = (
                    ApiKey.objects.filter(
                        token_hash=hash_api_token(token), revoked_at__isnull=True
                    )
                    .select_related("tenant")
                    .first()
                )
            if api_key is None:
                return error_response(
                    401,
                    "unauthorized",
                    "Authentication required.",
                    request,
                    extra_headers={"WWW-Authenticate": "Bearer"},
                )
            request.api_key = api_key
        return self.get_response(request)
