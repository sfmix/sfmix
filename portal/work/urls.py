from django.urls import path

from . import views

app_name = "work"

urlpatterns = [
    path("admin/work/", views.items, name="items"),
    path("admin/work/new/", views.item_new, name="item_new"),
    path("admin/work/split/", views.split, name="split"),
    path("admin/work/sites/", views.by_site, name="by_site"),
    path("admin/work/equipment/", views.equipment_list, name="equipment"),
    path("admin/work/parts/", views.parts, name="parts"),
    path("admin/work/parts/<str:key>/", views.part, name="part"),
    path("admin/work/spares/add/", views.spare_add, name="spare_add"),
    path("admin/work/spares/count/", views.spare_count, name="spare_count"),
    path("admin/work/spares/<int:pk>/", views.spare_edit, name="spare_edit"),
    path("admin/work/items/<int:pk>/", views.item, name="item"),
    path("admin/work/items/<int:pk>/edit/", views.item_edit, name="item_edit"),
    path("admin/work/items/<int:pk>/status/", views.item_status, name="item_status"),
    path("admin/work/items/<int:pk>/take/", views.item_take, name="item_take"),
    path("admin/work/items/<int:pk>/comment/", views.comment_add, name="comment_add"),
    path("admin/work/items/<int:pk>/needs/", views.need_add, name="need_add"),
    path("admin/work/needs/<int:pk>/", views.need_edit, name="need_edit"),
    path("admin/work/items/<int:pk>/links/", views.link_add, name="link_add"),
    path("admin/work/links/<int:pk>/delete/", views.link_delete, name="link_delete"),
    # nginx allows a big body on this URL only.
    path("admin/work/items/<int:pk>/attach/", views.attach, name="attach"),
    path("admin/work/files/<uuid:key>/", views.attachment, name="attachment"),
    path("admin/work/files/<uuid:key>/delete/", views.attachment_delete, name="attachment_delete"),
]
