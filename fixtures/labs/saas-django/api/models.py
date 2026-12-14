"""API models: ApiKey (hashed bearer tokens) and AuditLog."""

from __future__ import annotations

from django.conf import settings
from django.db import models


class ApiKey(models.Model):
    ROLE_TENANT = "tenant"
    ROLE_ADMIN = "admin"
    ROLE_CHOICES = [(ROLE_TENANT, "Tenant"), (ROLE_ADMIN, "Admin")]

    tenant = models.ForeignKey(
        "accounts.Tenant", on_delete=models.CASCADE, related_name="api_keys"
    )
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    token_hint = models.CharField(max_length=16, blank=True, default="")
    name = models.CharField(max_length=160, blank=True, default="")
    role = models.CharField(
        max_length=20, choices=ROLE_CHOICES, default=ROLE_TENANT
    )
    # Space-separated scopes, e.g. "invoices:read keys:read export:run".
    scopes = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["id"]

    @property
    def scopes_list(self) -> list[str]:
        return sorted(str(self.scopes or "").split())

    def has_scope(self, scope: str) -> bool:
        return scope in set(str(self.scopes or "").split())

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def __str__(self):
        return f"ApiKey {self.pk} ({self.tenant_id}:{self.role})"


class AuditLog(models.Model):
    tenant = models.ForeignKey(
        "accounts.Tenant",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    actor = models.CharField(max_length=255, blank=True, default="")
    action = models.CharField(max_length=120, db_index=True)
    resource = models.CharField(max_length=255, blank=True, default="")
    outcome = models.CharField(max_length=120, blank=True, default="")
    ip = models.CharField(max_length=64, blank=True, default="")
    request_id = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return f"{self.action} {self.outcome} {self.resource}".strip()
