"""Health/readiness/static views for the SaaS lab project."""

from __future__ import annotations

from django.contrib.staticfiles import finders
from django.db import connection
from django.http import HttpResponse, JsonResponse


def health(request):
    return HttpResponse("ok\n", content_type="text/plain; charset=utf-8")


def ready(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        return JsonResponse(
            {"status": "ready", "db": "ok", "schema_version": 1}
        )
    except Exception:
        return JsonResponse(
            {"status": "not_ready", "db": "error"}, status=503
        )


def _serve_static(relative_path: str, content_type: str):
    found = finders.find(relative_path)
    if not found:
        return HttpResponse("not found\n", status=404)
    with open(found, "rb") as handle:
        return HttpResponse(handle.read(), content_type=content_type)


def static_css(request):
    # The lab serves its CSS/JS directly (container has no reverse proxy),
    # mirroring saas-hard's /static handling. {% static %} URLs still resolve
    # to /static/... in templates.
    return _serve_static("css/app.css", "text/css; charset=utf-8")


def static_js(request):
    return _serve_static("js/app.js", "text/javascript; charset=utf-8")
