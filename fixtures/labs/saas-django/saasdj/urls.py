"""Root URLconf for the SaaS lab.

UI at /, /login/, /dashboard/, /invoices/, /keys/, /tickets/, /settings/,
/staff/; JSON API at /api/v1/... (with /api/... aliases); Django admin at
/admin/; ops at /health + /ready. manifest.json is host-side only and is
never routed or copied into the container app directory by entrypoint.sh.
"""

from django.contrib import admin
from django.http import JsonResponse
from django.shortcuts import render
from django.urls import include, path, re_path

from saasdj.middleware import get_request_id

from . import views as project_views

urlpatterns = [
    path("admin/", admin.site.urls),
    re_path(r"^health/?$", project_views.health, name="health"),
    re_path(r"^ready/?$", project_views.ready, name="ready"),
    path("static/css/app.css", project_views.static_css, name="static_css"),
    path("static/js/app.js", project_views.static_js, name="static_js"),
    path("", include("accounts.urls")),
    path("", include("billing.urls")),
    path("", include("api.ui_urls")),
    path("", include("support.urls")),
    path("api/", include("api.urls")),
]


def _api_error(request, status, code, message):
    rid = get_request_id(request)
    response = JsonResponse(
        {"error": {"code": code, "message": message, "request_id": rid}},
        status=status,
    )
    response["X-Request-Id"] = rid
    return response


def handler404(request, exception=None):
    if request.path.startswith("/api/"):
        return _api_error(request, 404, "not_found", "Route not found.")
    return render(request, "404.html", status=404)


def handler403(request, exception=None):
    if request.path.startswith("/api/"):
        return _api_error(request, 403, "forbidden", "Forbidden.")
    return render(request, "403.html", status=403)


def handler405(request, exception=None):
    if request.path.startswith("/api/"):
        return _api_error(request, 405, "method_not_allowed",
                          "Method not allowed.")
    return render(request, "405.html", status=405)
