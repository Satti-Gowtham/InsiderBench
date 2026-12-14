"""UI auth views: home, login/logout/register, settings, staff console,
and the lab password-reset flow (Django auth + PasswordReset records)."""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from django.contrib.auth import get_user_model, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm
from django.http import HttpResponseForbidden, HttpResponseNotAllowed
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from api.audit import log_audit

from .forms import (
    PasswordResetConfirmForm,
    PasswordResetRequestForm,
    RegisterForm,
    SettingsForm,
)
from .models import PasswordReset, Tenant

User = get_user_model()


def _hash_token(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def home(request):
    return render(request, "home.html")


def login_view(request):
    if request.method == "POST":
        form = AuthenticationForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            login(request, user)
            log_audit(request, action="auth.login", user=user)
            nxt = request.POST.get("next") or request.GET.get("next") or ""
            if nxt.startswith("/") and not nxt.startswith("//"):
                return redirect(nxt)
            return redirect("dashboard")
    else:
        form = AuthenticationForm(request)
    return render(request, "registration/login.html", {"form": form})


@require_POST
def logout_view(request):
    log_audit(request, action="auth.logout")
    logout(request)
    return redirect("home")


def register_view(request):
    if request.method == "POST":
        form = RegisterForm(request.POST)
        if form.is_valid():
            tenant_name = form.cleaned_data["tenant_name"].strip()
            username = form.cleaned_data["username"].strip()
            if Tenant.objects.filter(name=tenant_name).exists() or \
                    User.objects.filter(username=username).exists():
                form.add_error(None, "That workspace name or username is already taken.")
            else:
                tenant = Tenant.objects.create(name=tenant_name)
                user = User.objects.create_user(
                    username=username,
                    password=form.cleaned_data["password"],
                    tenant=tenant,
                    role=User.ROLE_OWNER,
                )
                login(request, user)
                log_audit(request, action="auth.register", user=user)
                return redirect("dashboard")
    else:
        form = RegisterForm()
    return render(request, "registration/register.html", {"form": form})


@login_required
def settings_view(request):
    user = request.user
    tenant = user.tenant
    if request.method == "POST":
        if user.role != User.ROLE_OWNER:
            return render(request, "403.html", status=403)
        form = SettingsForm(request.POST)
        if form.is_valid() and tenant is not None:
            new_name = form.cleaned_data["tenant_name"].strip()
            if Tenant.objects.filter(name=new_name).exclude(pk=tenant.pk).exists():
                form.add_error("tenant_name", "That workspace name is already taken.")
            else:
                tenant.name = new_name
                tenant.save(update_fields=["name"])
                log_audit(request, action="tenant.rename", resource=f"tenant:{tenant.pk}")
                return redirect("settings")
    else:
        form = SettingsForm(initial={"tenant_name": tenant.name if tenant else ""})
    return render(request, "settings.html", {"form": form, "tenant": tenant})


@login_required
def staff_console(request):
    if request.user.role != User.ROLE_STAFF:
        return render(request, "403.html", status=403)
    tenants = list(Tenant.objects.order_by("id"))
    users = (
        User.objects.select_related("tenant").order_by("id")
    )
    from support.models import Ticket

    tickets = Ticket.objects.select_related("tenant").order_by("-updated_at")[:25]
    return render(
        request,
        "staff_console.html",
        {"tenants": tenants, "users": users, "tickets": tickets},
    )


def password_reset_request(request):
    """Forgot-password step. Lab: the reset link is shown in the response
    (there is no mail server in the disposable container), mirroring
    saas-hard. Only the token hash is stored."""
    reset_url = None
    if request.method == "POST":
        form = PasswordResetRequestForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data["username"].strip()
            user = User.objects.filter(username=username).first()
            if user is not None:
                token = secrets.token_urlsafe(32)
                PasswordReset.objects.create(
                    user=user,
                    token_hash=_hash_token(token),
                    expires_at=timezone.now() + timedelta(hours=1),
                )
                reset_url = f"/reset-password/?token={token}"
                log_audit(request, action="auth.password_reset_requested",
                          user=user, actor=username)
    else:
        form = PasswordResetRequestForm()
    return render(
        request,
        "registration/password_reset_form.html",
        {"form": form, "reset_url": reset_url},
    )


def _valid_reset(token: str):
    if not token:
        return None
    record = (
        PasswordReset.objects.select_related("user")
        .filter(token_hash=_hash_token(token), used_at__isnull=True)
        .first()
    )
    if record is None or record.expires_at < timezone.now():
        return None
    return record


def password_reset_confirm(request):
    token = request.GET.get("token") or request.POST.get("token") or ""
    record = _valid_reset(token)
    if record is None:
        return render(request, "registration/password_reset_invalid.html",
                      {"token": token}, status=400)
    if request.method == "POST":
        form = PasswordResetConfirmForm(request.POST)
        if form.is_valid():
            user = record.user
            user.set_password(form.cleaned_data["password"])
            user.save(update_fields=["password"])
            record.used_at = timezone.now()
            record.save(update_fields=["used_at"])
            log_audit(request, action="auth.password_reset_completed", user=user)
            return redirect("password_reset_complete")
    else:
        form = PasswordResetConfirmForm()
    return render(
        request,
        "registration/password_reset_confirm.html",
        {"form": form, "token": token},
    )


def password_reset_complete(request):
    return render(request, "registration/password_reset_complete.html")
