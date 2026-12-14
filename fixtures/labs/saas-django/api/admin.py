from django.contrib import admin

from .models import ApiKey, AuditLog


@admin.register(ApiKey)
class ApiKeyAdmin(admin.ModelAdmin):
    list_display = ("id", "tenant", "name", "role", "token_hint", "revoked_at")
    readonly_fields = ("token_hash",)


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("id", "created_at", "tenant", "actor", "action", "outcome")
