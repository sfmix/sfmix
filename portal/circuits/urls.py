from django.urls import path

from . import views

app_name = "circuits"

urlpatterns = [
    path("admin/circuits/", views.circuits, name="circuits"),
    path("admin/circuits/refresh/", views.refresh, name="refresh"),
    path("admin/circuits/<int:circuit_id>/metrics/", views.link_metrics, name="link_metrics"),
]
