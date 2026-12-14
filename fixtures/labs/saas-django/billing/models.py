"""Billing models: Invoice and InvoiceItem (tenant-owned)."""

from __future__ import annotations

from django.db import models


class Invoice(models.Model):
    STATUS_OPEN = "open"
    STATUS_PAID = "paid"
    STATUS_OVERDUE = "overdue"
    STATUS_CHOICES = [
        (STATUS_OPEN, "Open"),
        (STATUS_PAID, "Paid"),
        (STATUS_OVERDUE, "Overdue"),
    ]

    tenant = models.ForeignKey(
        "accounts.Tenant", on_delete=models.CASCADE, related_name="invoices"
    )
    amount_cents = models.IntegerField(default=0)
    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default=STATUS_OPEN, db_index=True
    )
    notes = models.TextField(blank=True, default="")
    due_date = models.DateField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["tenant", "status"])]

    @property
    def amount(self) -> float:
        return round(self.amount_cents / 100.0, 2)

    def __str__(self):
        return f"Invoice {self.pk} ({self.tenant_id}:{self.status})"


class InvoiceItem(models.Model):
    invoice = models.ForeignKey(
        Invoice, on_delete=models.CASCADE, related_name="items"
    )
    description = models.CharField(max_length=255)
    quantity = models.IntegerField(default=1)
    unit_price_cents = models.IntegerField(default=0)

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return self.description
