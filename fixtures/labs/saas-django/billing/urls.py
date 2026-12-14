from django.urls import path, re_path

from . import views

urlpatterns = [
    re_path(r"^dashboard/?$", views.dashboard_view, name="dashboard"),
    re_path(r"^invoices/?$", views.invoice_list, name="invoice_list"),
    path("invoices/<int:pk>/", views.invoice_detail, name="invoice_detail"),
]
