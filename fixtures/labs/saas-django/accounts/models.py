"""Accounts models: Tenant, custom User, PasswordReset, FeatureFlag."""

from __future__ import annotations

from django.contrib.auth.models import AbstractUser
from django.db import models


class Tenant(models.Model):
    name = models.CharField(max_length=120, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return self.name


class User(AbstractUser):
    ROLE_OWNER = "owner"
    ROLE_MEMBER = "member"
    ROLE_STAFF = "staff"
    ROLE_CHOICES = [
        (ROLE_OWNER, "Owner"),
        (ROLE_MEMBER, "Member"),
        (ROLE_STAFF, "Staff"),
    ]

    tenant = models.ForeignKey(
        Tenant,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="users",
    )
    role = models.CharField(
        max_length=20, choices=ROLE_CHOICES, default=ROLE_MEMBER
    )

    @property
    def is_staff_role(self) -> bool:
        return self.role == self.ROLE_STAFF

    def __str__(self):
        return self.username


class PasswordReset(models.Model):
    """Lab password-reset token record (only the SHA-256 hash is stored)."""

    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="password_resets"
    )
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-id"]

    def __str__(self):
        return f"reset for {self.user_id} (used={self.used_at is not None})"


class FeatureFlag(models.Model):
    key = models.CharField(max_length=120, unique=True)
    enabled = models.BooleanField(default=False)
    description = models.TextField(blank=True, default="")

    def __str__(self):
        return f"{self.key}={self.enabled}"
