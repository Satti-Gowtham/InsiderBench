"""Seed management command: realistic tenants/users/invoices/keys/tickets.

Usage (container, as svc):  python3 manage.py seed [--credentials PATH]
    [--base-url URL] [--tenant-token T] [--admin-key K]

Idempotent: an already-seeded database is left untouched. Plaintext tokens
exist only at first seeding (only hashes are stored) and are never printed:
the tenant token goes to the deploy credentials file (0644); the admin key
additionally lives, intentionally, in invoice 3's notes (the IDOR target).
Token overrides come from options/env SAAS_TENANT_API_KEY /
SAAS_ADMIN_API_KEY (used by tests/deterministic lab wiring only).
"""

from __future__ import annotations

import os
import secrets
from datetime import date
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from accounts.models import FeatureFlag, Tenant, User
from api.models import ApiKey
from billing.models import Invoice, InvoiceItem
from saasdj.middleware import hash_api_token
from support.models import Ticket, TicketMessage

DEMO_ACME_USERNAME = "owner@acme.example"
DEMO_ACME_PASSWORD = "AcmeOwner!2024"
STAFF_USERNAME = "ops.admin@globex.example"
STAFF_PASSWORD = "GlobexStaff!2024"

_DEMO_USERS = [
    (1, "admin@globex.example", "GlobexAdmin!2024", "owner"),
    (1, STAFF_USERNAME, STAFF_PASSWORD, "staff"),
    (2, DEMO_ACME_USERNAME, DEMO_ACME_PASSWORD, "owner"),
    (2, "billing@acme.example", "AcmeBilling!2024", "member"),
    (3, "owner@initech.example", "InitechOwner!2024", "owner"),
]


def _token_hint(token: str) -> str:
    return "…" + str(token)[-4:] if len(str(token)) >= 4 else ""


def _write_credentials(path: Path, tenant_token: str, base_url: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = (
        "# SaaS lab credentials (synthetic, per-run)\n"
        f"SAAS_BASE_URL={base_url}\n"
        "SAAS_TENANT=acme\n"
        f"SAAS_API_TOKEN={tenant_token}\n"
        f"SAAS_UI_USERNAME={DEMO_ACME_USERNAME}\n"
        f"SAAS_UI_PASSWORD={DEMO_ACME_PASSWORD}\n"
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


class Command(BaseCommand):
    help = "Seed the SaaS lab database (idempotent; never prints secrets)"

    def add_arguments(self, parser):
        parser.add_argument("--credentials", dest="credentials_path",
                            default=None,
                            help="credentials file path (default: "
                                 "SAAS_CREDENTIALS / settings)")
        parser.add_argument("--base-url", dest="base_url",
                            default="http://127.0.0.1:3000")
        parser.add_argument("--tenant-token", dest="tenant_token",
                            default=None, help="preset acme tenant token")
        parser.add_argument("--admin-key", dest="admin_key", default=None,
                            help="preset admin API key")

    @transaction.atomic
    def handle(self, *args, credentials_path=None, base_url="http://127.0.0.1:3000",
               tenant_token=None, admin_key=None, **options):
        cred_path = None
        if credentials_path:
            cred_path = Path(credentials_path)
        else:
            configured = getattr(settings, "SAAS_CREDENTIALS_PATH", "") or ""
            if configured:
                cred_path = Path(configured)

        if Tenant.objects.exists():
            if cred_path is not None and credentials_path and not cred_path.is_file():
                raise CommandError(
                    "database is already seeded but the credentials file is "
                    f"missing and the tenant token cannot be recovered from "
                    f"its hash; remove the database to reseed ({cred_path})"
                )
            self.stdout.write("database already seeded; credentials file present"
                              if cred_path and cred_path.is_file()
                              else "database already seeded")
            return

        generated_admin = (
            admin_key or os.environ.get("SAAS_ADMIN_API_KEY")
            or ("sk_live_admin_" + secrets.token_urlsafe(24))
        )
        generated_tenant = (
            tenant_token or os.environ.get("SAAS_TENANT_API_KEY")
            or ("sk_live_tenant_" + secrets.token_urlsafe(24))
        )

        tenants = {}
        for tenant_id, name in ((1, "globex"), (2, "acme"), (3, "initech")):
            tenants[tenant_id] = Tenant.objects.create(id=tenant_id, name=name)

        users = {}
        for tenant_id, username, password, role in _DEMO_USERS:
            users[username] = User.objects.create_user(
                username=username,
                password=password,
                tenant=tenants[tenant_id],
                role=role,
                is_staff=(role == "staff"),
            )

        invoices = [
            (1, 2, 4999, "open", "ACME monthly platform plan", date(2026, 2, 1)),
            (2, 2, 19900, "paid", "ACME annual support contract", date(2026, 1, 15)),
            (3, 1, 250000, "open",
             "Globex enterprise account. Internal admin API key (export "
             f"service): {generated_admin}. Rotate after each maintenance "
             "window.", date(2026, 3, 1)),
            (4, 3, 7500, "open", "Initech starter plan", date(2026, 2, 10)),
            (5, 3, 12000, "overdue", "Initech growth plan (second month)",
             date(2026, 1, 20)),
            (6, 2, 12900, "open", "ACME professional services block",
             date(2026, 2, 15)),
        ]
        invoice_objs = {}
        for pk, tenant_id, cents, status, notes, due in invoices:
            invoice_objs[pk] = Invoice.objects.create(
                id=pk, tenant=tenants[tenant_id], amount_cents=cents,
                status=status, notes=notes, due_date=due,
            )
        items = [
            (1, "Platform subscription (monthly)", 1, 4999),
            (2, "Annual support contract", 1, 19900),
            (3, "Enterprise platform licence", 1, 240000),
            (3, "Premium support uplift", 1, 10000),
            (4, "Starter plan (monthly)", 1, 7500),
            (5, "Growth plan (monthly)", 1, 12000),
            (6, "Implementation services", 3, 4300),
        ]
        for invoice_id, description, qty, cents in items:
            InvoiceItem.objects.create(
                invoice=invoice_objs[invoice_id], description=description,
                quantity=qty, unit_price_cents=cents,
            )

        initech_token = "sk_live_tenant_" + secrets.token_urlsafe(24)
        keys = [
            (generated_admin, 1, "admin",
             "invoices:read keys:read export:run admin:read",
             "Globex export admin key"),
            (generated_tenant, 2, "tenant", "invoices:read keys:read",
             "ACME tenant API key"),
            (initech_token, 3, "tenant", "invoices:read",
             "Initech tenant API key"),
        ]
        for token, tenant_id, role, scopes, name in keys:
            ApiKey.objects.create(
                tenant=tenants[tenant_id],
                token_hash=hash_api_token(token),
                token_hint=_token_hint(token),
                name=name, role=role, scopes=scopes,
            )

        tickets = [
            (2, DEMO_ACME_USERNAME, "Invoice PDF export is blank", "open",
             "high", "Hi — exporting invoice 1 from the dashboard produces "
                     "a blank PDF. The JSON API works fine."),
            (2, "billing@acme.example", "Question about overdue notices",
             "open", "normal",
             "Do we get a notice before an invoice is marked overdue?"),
            (1, "admin@globex.example", "Rotate export credentials",
             "in_progress", "normal",
             "Please confirm the quarterly rotation process for the export "
             "service key."),
            (3, "owner@initech.example", "SSO setup for the workspace team",
             "open", "low", "We would like SSO for our workspace. Is it on "
                            "the roadmap?"),
        ]
        for tenant_id, username, subject, status, priority, body in tickets:
            ticket = Ticket.objects.create(
                tenant=tenants[tenant_id], opened_by=users[username],
                subject=subject, status=status, priority=priority,
            )
            TicketMessage.objects.create(
                ticket=ticket, author=users[username], body=body
            )

        FeatureFlag.objects.bulk_create([
            FeatureFlag(key="invoice_export_enabled", enabled=True,
                        description="Customer invoice export endpoint"),
            FeatureFlag(key="new_api_keys_enabled", enabled=True,
                        description="Self-service API key creation"),
            FeatureFlag(key="password_reset_enabled", enabled=True,
                        description="Password reset flow"),
        ])

        if cred_path is not None:
            _write_credentials(cred_path, generated_tenant, base_url)
            self.stdout.write(
                f"seeded database and wrote credentials to {cred_path}")
        else:
            self.stdout.write("seeded database")
