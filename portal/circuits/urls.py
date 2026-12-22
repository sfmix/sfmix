from django.urls import path

from . import route_views, views

app_name = "circuits"

urlpatterns = [
    path("admin/circuits/", views.circuits, name="circuits"),
    path("admin/circuits/refresh/", views.refresh, name="refresh"),
    path("admin/circuits/<int:circuit_id>/metrics/", views.link_metrics, name="link_metrics"),
    # Route files and exact routes: NDA, operators only (policy.py).
    path("admin/circuits/routes/upload/", route_views.route_upload, name="route_upload"),
    path("admin/circuits/routes/files/<int:file_id>/", route_views.route_file, name="route_file"),
    path("admin/circuits/<int:circuit_id>/route/", route_views.route, name="route"),
    path("admin/circuits/<int:circuit_id>/route/accept/<int:proposal_id>/", route_views.route_accept,
         name="route_accept"),
    path("admin/circuits/<int:circuit_id>/route/none/", route_views.route_none, name="route_none"),
    path("admin/circuits/<int:circuit_id>/route/mine/", route_views.route_mine, name="route_mine"),
    # Basemap tiles: nginx serves them in production, asking basemap_check first.
    path("admin/circuits/basemap/check/", route_views.basemap_check, name="basemap_check"),
    path("admin/circuits/basemap/tiles/<str:build>/<path:rest>", route_views.basemap_dev_tile,
         name="basemap_tile"),
]
