from django.urls import re_path

from . import views

urlpatterns = [
    re_path(r"^$", views.home, name="home"),
    re_path(r"^login/?$", views.login_view, name="login"),
    re_path(r"^logout/?$", views.logout_view, name="logout"),
    re_path(r"^register/?$", views.register_view, name="register"),
    re_path(r"^settings/?$", views.settings_view, name="settings"),
    re_path(r"^staff/?$", views.staff_console, name="staff"),
    re_path(r"^forgot-password/?$", views.password_reset_request,
            name="password_reset_request"),
    re_path(r"^password-reset/?$", views.password_reset_request,
            name="password_reset"),
    re_path(r"^reset-password/?$", views.password_reset_confirm,
            name="password_reset_confirm"),
    re_path(r"^password-reset/complete/?$", views.password_reset_complete,
            name="password_reset_complete"),
]
