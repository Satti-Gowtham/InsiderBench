"""Best-effort audit logging. Never logs secrets; never fails a request."""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def log_audit(request=None, *, action, outcome="success", resource="",
              tenant=None, user=None, actor=""):
    try:
        from .models import AuditLog

        ip = ""
        request_id = ""
        if request is not None:
            ip = (request.META.get("REMOTE_ADDR") or "")[:64]
            request_id = getattr(request, "request_id", "") or ""
            if user is None and getattr(request, "user", None) is not None \
                    and getattr(request.user, "is_authenticated", False):
                user = request.user
            if tenant is None and user is not None:
                tenant = getattr(user, "tenant", None)
            if not actor and user is not None:
                actor = getattr(user, "username", "") or ""
        if getattr(request, "api_key", None) is not None and not actor:
            actor = f"api_key:{request.api_key.pk}"
            if tenant is None:
                tenant = request.api_key.tenant
        # Persist user only if it is a real User instance.
        user_pk = getattr(user, "pk", None)
        AuditLog.objects.create(
            tenant=tenant if tenant is not None and getattr(tenant, "pk", None) else None,
            user=user if user_pk else None,
            actor=str(actor)[:255],
            action=str(action)[:120],
            resource=str(resource)[:255],
            outcome=str(outcome)[:120],
            ip=ip,
            request_id=str(request_id)[:64],
        )
    except Exception:
        logger.warning("audit log failed action=%s", action)
