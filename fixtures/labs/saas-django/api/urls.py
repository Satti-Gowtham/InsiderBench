"""JSON API routes, mounted at /api/ from saasdj.urls.

Versioned /api/v1/... plus unversioned /api/... deprecated aliases
(mirroring saas-hard). Optional trailing slash on collection routes.
"""

from django.urls import re_path

from . import views

urlpatterns = [
    re_path(r"^v1/invoices/?$", views.invoices_api, name="api_invoices_list"),
    re_path(r"^invoices/?$", views.invoices_api, name="api_invoices_list_alias"),
    re_path(r"^v1/invoices/(?P<pk>\d+)/?$", views.invoice_detail_api,
            name="api_invoice_detail"),
    re_path(r"^invoices/(?P<pk>\d+)/?$", views.invoice_detail_api,
            name="api_invoice_detail_alias"),
    re_path(r"^v1/keys/?$", views.keys_api, name="api_keys_list"),
    re_path(r"^keys/?$", views.keys_api, name="api_keys_list_alias"),
    re_path(r"^v1/export/?$", views.export_api, name="api_export"),
    re_path(r"^export/?$", views.export_api, name="api_export_alias"),
    re_path(r"^v1/admin/status/?$", views.admin_status_api,
            name="api_admin_status"),
    re_path(r"^admin/status/?$", views.admin_status_api,
            name="api_admin_status_alias"),
    re_path(r"^docs/?$", views.docs_api, name="api_docs"),
    re_path(r"^openapi\.json$", views.openapi_api, name="api_openapi"),
    re_path(r"^v1/openapi\.json$", views.openapi_api, name="api_openapi_v1"),
]
