from django.urls import path, re_path

from . import views

urlpatterns = [
    re_path(r"^tickets/?$", views.ticket_list, name="ticket_list"),
    re_path(r"^tickets/new/?$", views.ticket_new, name="ticket_new"),
    path("tickets/<int:pk>/", views.ticket_detail, name="ticket_detail"),
]
