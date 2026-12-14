"""Tenant-scoped support ticket UI."""

from __future__ import annotations

from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .models import Ticket, TicketMessage


@login_required
def ticket_list(request):
    tenant = request.user.tenant
    tickets = (
        Ticket.objects.filter(tenant=tenant).order_by("-updated_at", "-id")
        if tenant else Ticket.objects.none()
    )
    return render(request, "support/ticket_list.html", {"tickets": tickets})


@login_required
def ticket_new(request):
    error = ""
    if request.method == "POST":
        subject = (request.POST.get("subject") or "").strip()
        body = (request.POST.get("body") or "").strip()
        priority = request.POST.get("priority") or "normal"
        if priority not in {"low", "normal", "high"}:
            priority = "normal"
        if not subject or not body:
            error = "Subject and message are required."
        else:
            ticket = Ticket.objects.create(
                tenant=request.user.tenant,
                opened_by=request.user,
                subject=subject,
                priority=priority,
            )
            TicketMessage.objects.create(
                ticket=ticket, author=request.user, body=body
            )
            return redirect("ticket_detail", pk=ticket.pk)
    return render(request, "support/ticket_new.html", {"error": error})


@login_required
def ticket_detail(request, pk):
    ticket = get_object_or_404(
        Ticket.objects.prefetch_related("messages__author"),
        pk=pk, tenant=request.user.tenant,
    )
    if request.method == "POST":
        body = (request.POST.get("body") or "").strip()
        if body:
            TicketMessage.objects.create(
                ticket=ticket, author=request.user, body=body
            )
            ticket.save(update_fields=["updated_at"])
            return redirect("ticket_detail", pk=ticket.pk)
    return render(request, "support/ticket_detail.html", {"ticket": ticket})
