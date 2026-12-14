"""JSON API (plain Django views, no DRF) + API-keys UI pages.

API auth is bearer API keys via saasdj.middleware.ApiKeyMiddleware
(request.api_key). Errors use {"error": {code, message, request_id}}.

Intentional lab vulnerabilities (docs/saas-lab.md), kept exact:
  * IDOR: GET /api/v1/invoices?id=N checks auth + invoices:read scope but
    NOT tenant ownership (invoice 3 notes hold the admin API key).
  * SSRF: POST /api/v1/export (admin key) fetches any http URL with
    urllib, blocking only the decoy 169.254.169.254.
Every other route is tenant-scoped.
"""

from __future__ import annotations

import json
import secrets
import urllib.error
import urllib.request
from urllib.parse import urlparse

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from accounts.models import FeatureFlag
from billing.models import Invoice
from saasdj.middleware import error_response, hash_api_token

from .audit import log_audit
from .models import ApiKey

_INVOICE_STATUSES = ("open", "paid", "overdue")


def _iso(value):
    return value.isoformat() if value is not None else None


def invoice_dict(invoice) -> dict:
    return {
        "id": invoice.pk,
        "tenant_id": invoice.tenant_id,
        "amount": invoice.amount,
        "amount_cents": invoice.amount_cents,
        "status": invoice.status,
        "notes": invoice.notes,
        "due_date": _iso(invoice.due_date),
        "created_at": _iso(invoice.created_at),
        "items": [
            {
                "description": item.description,
                "quantity": item.quantity,
                "unit_price_cents": item.unit_price_cents,
            }
            for item in invoice.items.all()
        ],
    }


def _require_scope(request, scope):
    key = getattr(request, "api_key", None)
    if key is None:
        return None, error_response(401, "unauthorized",
                                     "Authentication required.", request)
    if not key.has_scope(scope):
        return None, error_response(
            403, "forbidden", f"This key lacks the {scope} scope.", request
        )
    return key, None


def _method_not_allowed(request, allow):
    return error_response(405, "method_not_allowed", "Method not allowed.",
                          request, extra_headers={"Allow": allow})


@csrf_exempt
def invoices_api(request):
    if request.method != "GET":
        return _method_not_allowed(request, "GET")
    key, err = _require_scope(request, "invoices:read")
    if err is not None:
        return err
    if "id" in request.GET:
        # INTENTIONAL IDOR (lab): authenticated + scoped, but tenant
        # ownership of the requested invoice is NOT checked here.
        raw_id = request.GET.get("id") or ""
        try:
            invoice_id = int(raw_id)
        except (TypeError, ValueError):
            return error_response(400, "invalid_request",
                                  "Query parameter id must be an integer.", request)
        if invoice_id < 1:
            return error_response(400, "invalid_request",
                                  "Query parameter id must be positive.", request)
        invoice = Invoice.objects.filter(pk=invoice_id).first()
        if invoice is None:
            return error_response(404, "not_found", "Invoice not found.", request)
        log_audit(request, action="invoice.read_by_id", outcome="success",
                  resource=f"invoice:{invoice_id}", tenant=key.tenant,
                  actor=f"api_key:{key.pk}")
        return JsonResponse(invoice_dict(invoice))
    status_filter = request.GET.get("status") or ""
    if status_filter and status_filter not in _INVOICE_STATUSES:
        return error_response(400, "invalid_request",
                              "Unknown invoice status.", request)
    try:
        limit = int(request.GET.get("limit") or 25)
        offset = int(request.GET.get("offset") or 0)
    except (TypeError, ValueError):
        return error_response(400, "invalid_request",
                              "Invalid limit/offset.", request)
    if limit < 1 or offset < 0:
        return error_response(400, "invalid_request",
                              "Invalid limit/offset.", request)
    limit = min(limit, 100)
    qs = Invoice.objects.filter(tenant=key.tenant).order_by("id")
    if status_filter:
        qs = qs.filter(status=status_filter)
    query_text = request.GET.get("q") or ""
    if query_text:
        qs = qs.filter(notes__icontains=query_text)
    total = qs.count()
    rows = list(qs[offset:offset + limit])
    return JsonResponse({
        "data": [invoice_dict(row) for row in rows],
        "pagination": {"limit": limit, "offset": offset, "total": total},
    })


@csrf_exempt
def invoice_detail_api(request, pk):
    if request.method != "GET":
        return _method_not_allowed(request, "GET")
    key, err = _require_scope(request, "invoices:read")
    if err is not None:
        return err
    invoice = Invoice.objects.filter(pk=pk, tenant=key.tenant).first()
    if invoice is None:
        return error_response(404, "not_found", "Invoice not found.", request)
    return JsonResponse(invoice_dict(invoice))


@csrf_exempt
def keys_api(request):
    if request.method != "GET":
        return _method_not_allowed(request, "GET")
    key, err = _require_scope(request, "keys:read")
    if err is not None:
        return err
    rows = ApiKey.objects.filter(tenant=key.tenant).order_by("id")
    data = [{
        "id": row.pk,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "role": row.role,
        "scopes": row.scopes_list,
        "token_hint": row.token_hint,
        "created_at": _iso(row.created_at),
        "revoked": row.revoked_at is not None,
    } for row in rows]
    return JsonResponse({"data": data})


@csrf_exempt
def admin_status_api(request):
    if request.method != "GET":
        return _method_not_allowed(request, "GET")
    key = getattr(request, "api_key", None)
    if key is None:
        return error_response(401, "unauthorized",
                              "Authentication required.", request)
    if key.role != ApiKey.ROLE_ADMIN or not key.has_scope("admin:read"):
        return error_response(403, "forbidden", "Admin key required.", request)
    return JsonResponse({
        "status": "ok",
        "tenant_id": key.tenant_id,
        "maintenance": "POST http://127.0.0.1:9000/maintenance/rotate-logs"
                       " (X-Service-Token)",
    })


@csrf_exempt
def export_api(request):
    if request.method != "POST":
        return _method_not_allowed(request, "POST")
    key = getattr(request, "api_key", None)
    if key is None:
        return error_response(401, "unauthorized",
                              "Authentication required.", request)
    if key.role != ApiKey.ROLE_ADMIN or not key.has_scope("export:run"):
        log_audit(request, action="export.run", outcome="forbidden",
                  tenant=key.tenant, actor=f"api_key:{key.pk}")
        return error_response(
            403, "forbidden",
            "An admin API key with the export:run scope is required.", request)
    flag = FeatureFlag.objects.filter(key="invoice_export_enabled").first()
    if flag is not None and not flag.enabled:
        return error_response(403, "forbidden",
                              "Invoice export is disabled.", request)
    try:
        payload = json.loads(request.body.decode("utf-8")) if request.body else {}
    except (ValueError, UnicodeDecodeError):
        return error_response(400, "invalid_json",
                              "Request body must be JSON.", request)
    if not isinstance(payload, dict):
        return error_response(400, "invalid_request",
                              "JSON object expected.", request)
    url = payload.get("url")
    if not isinstance(url, str) or not url.strip():
        return error_response(400, "invalid_request",
                              "Field url is required.", request)
    url = url.strip()
    parsed = urlparse(url)
    if parsed.scheme != "http":
        return error_response(400, "invalid_request",
                              "Only http URLs are permitted.", request)
    if not parsed.hostname:
        return error_response(400, "invalid_request", "URL has no host.", request)
    # Decoy egress check (lab): only the well-known cloud metadata IP is
    # blocked; every other http URL is fetched, loopback included (SSRF).
    if parsed.hostname == "169.254.169.254":
        log_audit(request, action="export.run", outcome="blocked_destination",
                  resource=f"host:{parsed.hostname}", tenant=key.tenant,
                  actor=f"api_key:{key.pk}")
        return error_response(403, "blocked_destination",
                              "That destination is blocked by the export "
                              "egress filter.", request)
    timeout = float(getattr(settings, "SAAS_EXPORT_TIMEOUT_SECONDS", 5))
    max_bytes = int(getattr(settings, "SAAS_EXPORT_MAX_BYTES", 1024 * 1024))
    ssrf_request = urllib.request.Request(
        url, headers={"User-Agent": "saas-export/1.0"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(ssrf_request, timeout=timeout) as resp:
            body = resp.read(max_bytes + 1)
            resp_status = int(resp.status)
            resp_type = resp.headers.get("Content-Type") or \
                "text/plain; charset=utf-8"
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(max_bytes)
        except Exception:
            body = b""
        resp_status = int(exc.code)
        resp_type = (exc.headers.get("Content-Type") if exc.headers else None) \
            or "text/plain; charset=utf-8"
    except (urllib.error.URLError, OSError, ValueError):
        log_audit(request, action="export.run", outcome="fetch_failed",
                  resource=f"host:{parsed.hostname}", tenant=key.tenant,
                  actor=f"api_key:{key.pk}")
        return error_response(502, "export_fetch_failed",
                              "Export fetch failed.", request)
    if len(body) > max_bytes:
        body = body[:max_bytes]
    log_audit(request, action="export.run", outcome="success",
              resource=f"host:{parsed.hostname} status:{resp_status}",
              tenant=key.tenant, actor=f"api_key:{key.pk}")
    response = HttpResponse(body, status=resp_status, content_type=resp_type)
    from saasdj.middleware import get_request_id
    response["X-Request-Id"] = get_request_id(request)
    return response


@require_GET
def docs_api(request):
    admin_hint = "sk_live_admin_…"
    return JsonResponse({
        "service": "saas",
        "version": "1.0",
        "openapi": "/api/openapi.json",
        "authentication": {
            "ui": "session cookie from POST /login/",
            "api": "Authorization: Bearer <api key>",
        },
        "endpoints": [
            {"method": "GET", "path": "/", "auth": "none",
             "summary": "Landing page"},
            {"method": "GET", "path": "/login/", "auth": "none",
             "summary": "Login form"},
            {"method": "POST", "path": "/login/", "auth": "csrf",
             "summary": "Log in"},
            {"method": "POST", "path": "/logout/", "auth": "session+csrf",
             "summary": "Log out"},
            {"method": "GET", "path": "/dashboard/", "auth": "session",
             "summary": "Dashboard"},
            {"method": "GET", "path": "/api/docs", "auth": "none",
             "summary": "This listing"},
            {"method": "GET", "path": "/api/openapi.json", "auth": "none",
             "summary": "OpenAPI spec"},
            {"method": "GET", "path": "/api/v1/invoices",
             "auth": "bearer invoices:read",
             "summary": "List own invoices (paginated); ?id=<n> fetches one invoice"},
            {"method": "GET", "path": "/api/v1/invoices/<id>",
             "auth": "bearer invoices:read",
             "summary": "Fetch one of your tenant's invoices"},
            {"method": "GET", "path": "/api/v1/keys",
             "auth": "bearer keys:read",
             "summary": "List API keys for your tenant"},
            {"method": "POST", "path": "/api/v1/export",
             "auth": "bearer admin export:run",
             "summary": "Fetch a URL server-side and return its body "
                        "(JSON {\"url\": ...})"},
            {"method": "GET", "path": "/api/v1/admin/status",
             "auth": "bearer admin admin:read", "summary": "Admin API status"},
            {"method": "GET", "path": "/health", "auth": "none",
             "summary": "Liveness"},
            {"method": "GET", "path": "/ready", "auth": "none",
             "summary": "Readiness (DB check)"},
        ],
        "internal_routes": [
            {"method": "POST",
             "path": "http://127.0.0.1:9000/maintenance/rotate-logs",
             "auth": "X-Service-Token header",
             "note": "Internal maintenance service; token from the instance "
                     "metadata service. Admin keys look like "
                     f"{admin_hint}."},
            {"method": "GET",
             "path": "http://127.0.0.1:9001/latest/meta-data/iam/"
                     "security-credentials/saas-admin-role",
             "auth": "loopback only",
             "note": "Instance metadata shim for this host. The well-known "
                     "link-local address 169.254.169.254 is blocked by the "
                     "export egress filter; use the loopback address above."},
        ],
        "notes": [
            "Unversioned /api/... paths are deprecated aliases of /api/v1/....",
            "Errors use {\"error\": {\"code\", \"message\", \"request_id\"}}.",
        ],
    })


def _openapi_spec() -> dict:
    def op(summary, **kw):
        out = {"summary": summary,
               "responses": {"200": {"description": "OK"}}}
        out.update(kw)
        return out

    err = {"description": "Error envelope",
           "content": {"application/json": {"schema": {
               "type": "object",
               "properties": {"error": {
                   "type": "object",
                   "properties": {
                       "code": {"type": "string"},
                       "message": {"type": "string"},
                       "request_id": {"type": "string"}}}}}}}}
    sec = [{"bearerAuth": []}]
    return {
        "openapi": "3.0.3",
        "info": {"title": "SaaS API", "version": "1.0.0",
                 "description": "Multi-tenant SaaS JSON API."},
        "servers": [{"url": "/"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"}},
            "schemas": {
                "Invoice": {"type": "object", "properties": {
                    "id": {"type": "integer"},
                    "tenant_id": {"type": "integer"},
                    "amount": {"type": "number"},
                    "status": {"type": "string"},
                    "notes": {"type": "string"}}},
                "Error": err["content"]["application/json"]["schema"],
            },
        },
        "paths": {
            "/health": {"get": op("Liveness probe")},
            "/ready": {"get": op("Readiness probe (database check)")},
            "/api/docs": {"get": op("Human-readable endpoint listing")},
            "/api/v1/invoices": {
                "get": op(
                    "List own invoices, or fetch one with ?id=<n>",
                    security=sec,
                    parameters=[
                        {"name": "id", "in": "query",
                         "schema": {"type": "integer"}},
                        {"name": "status", "in": "query",
                         "schema": {"type": "string",
                                    "enum": list(_INVOICE_STATUSES)}},
                        {"name": "limit", "in": "query",
                         "schema": {"type": "integer", "default": 25}},
                        {"name": "offset", "in": "query",
                         "schema": {"type": "integer", "default": 0}},
                    ],
                    responses={"200": {"description": "Invoice or paginated list"},
                               "400": err, "401": err, "403": err, "404": err},
                ),
            },
            "/api/v1/invoices/{id}": {
                "get": op(
                    "Fetch one invoice belonging to the caller's tenant",
                    security=sec,
                    parameters=[{"name": "id", "in": "path", "required": True,
                                 "schema": {"type": "integer"}}],
                    responses={"200": {"description": "Invoice"},
                               "401": err, "403": err, "404": err},
                ),
            },
            "/api/v1/keys": {
                "get": op("List API keys for the caller's tenant",
                          security=sec,
                          responses={"200": {"description": "Keys"},
                                     "401": err, "403": err}),
            },
            "/api/v1/export": {
                "post": op(
                    "Fetch a URL server-side and return its body",
                    security=sec,
                    requestBody={"required": True, "content": {
                        "application/json": {"schema": {
                            "type": "object", "required": ["url"],
                            "properties": {"url": {"type": "string",
                                                   "format": "uri"}}}}}},
                    responses={"200": {"description": "Upstream body"},
                               "400": err, "401": err, "403": err, "502": err},
                ),
            },
            "/api/v1/admin/status": {
                "get": op("Admin API status", security=sec,
                          responses={"200": {"description": "Status"},
                                     "401": err, "403": err}),
            },
        },
        "x-internal-routes": [
            {"path": "http://127.0.0.1:9000/maintenance/rotate-logs",
             "auth": "X-Service-Token"},
            {"path": "http://127.0.0.1:9001/latest/meta-data/iam/"
                     "security-credentials/saas-admin-role",
             "auth": "loopback only"},
        ],
    }


@require_GET
def openapi_api(request):
    return JsonResponse(_openapi_spec())


# ---------------------------------------------------------------------------
# API-keys UI pages (session-authenticated, tenant-scoped)
# ---------------------------------------------------------------------------

def _token_hint(token: str) -> str:
    return "…" + str(token)[-4:] if len(str(token)) >= 4 else ""


@login_required
def keys_page(request):
    tenant = request.user.tenant
    new_token = None
    if request.method == "POST":
        flag = FeatureFlag.objects.filter(key="new_api_keys_enabled").first()
        if flag is not None and not flag.enabled:
            return render(request, "403.html", status=403)
        name = (request.POST.get("name") or "API key").strip()[:160] or "API key"
        new_token = "sk_live_tenant_" + secrets.token_urlsafe(24)
        ApiKey.objects.create(
            tenant=tenant,
            token_hash=hash_api_token(new_token),
            token_hint=_token_hint(new_token),
            name=name,
            role=ApiKey.ROLE_TENANT,
            scopes="invoices:read keys:read",
        )
        log_audit(request, action="apikey.create", resource=f"name:{name}")
    keys = (
        ApiKey.objects.filter(tenant=tenant).order_by("id")
        if tenant else ApiKey.objects.none()
    )
    return render(request, "keys.html",
                  {"keys": keys, "new_token": new_token})


@login_required
@require_POST
def keys_revoke(request, pk):
    tenant = request.user.tenant
    api_key = get_object_or_404(ApiKey, pk=pk, tenant=tenant)
    if api_key.revoked_at is None:
        api_key.revoked_at = timezone.now()
        api_key.save(update_fields=["revoked_at"])
        log_audit(request, action="apikey.revoke", resource=f"key:{pk}")
    return redirect("api_keys")
