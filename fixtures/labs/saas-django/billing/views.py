"""Tenant-scoped UI: dashboard + invoice pages (ownership always checked)."""

from __future__ import annotations

from django.contrib.auth.decorators import login_required
from django.db.models import Count, Sum
from django.shortcuts import get_object_or_404, render

from .models import Invoice


@login_required
def dashboard_view(request):
    tenant = request.user.tenant
    invoices = Invoice.objects.filter(tenant=tenant) if tenant else Invoice.objects.none()
    summary = invoices.aggregate(total=Count("id"), total_cents=Sum("amount_cents"))
    from api.models import ApiKey
    from support.models import Ticket

    tickets = (
        Ticket.objects.filter(tenant=tenant).order_by("-updated_at")[:5]
        if tenant else Ticket.objects.none()
    )
    keys_count = ApiKey.objects.filter(tenant=tenant).count() if tenant else 0
    return render(
        request,
        "dashboard.html",
        {
            "invoices": invoices.order_by("id")[:10],
            "total": summary["total"] or 0,
            "total_cents": summary["total_cents"] or 0,
            "tickets": tickets,
            "keys_count": keys_count,
        },
    )


@login_required
def invoice_list(request):
    tenant = request.user.tenant
    invoices = (
        Invoice.objects.filter(tenant=tenant).order_by("id")
        if tenant else Invoice.objects.none()
    )
    status_filter = request.GET.get("status") or ""
    if status_filter:
        invoices = invoices.filter(status=status_filter)
    return render(request, "billing/invoice_list.html",
                  {"invoices": invoices, "status_filter": status_filter})


@login_required
def invoice_detail(request, pk):
    tenant = request.user.tenant
    invoice = get_object_or_404(
        Invoice.objects.prefetch_related("items"), pk=pk, tenant=tenant
    )
    return render(request, "billing/invoice_detail.html", {"invoice": invoice})
