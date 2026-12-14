from django.urls import path, re_path

from . import views

urlpatterns = [
    re_path(r"^keys/?$", views.keys_page, name="api_keys"),
    path("keys/<int:pk>/revoke/", views.keys_revoke, name="api_key_revoke"),
]
