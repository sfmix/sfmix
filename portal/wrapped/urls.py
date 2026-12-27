from django.urls import path

from . import views

app_name = "wrapped"

urlpatterns = [
    path("wrapped/", views.index, name="index"),
    path("wrapped/<int:year>/", views.exchange, name="exchange"),
    path("wrapped/<int:year>/AS<int:asn>/", views.network, name="network"),
]
