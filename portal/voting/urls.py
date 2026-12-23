from django.urls import path

from . import admin_views as a
from . import views

app_name = "voting"

urlpatterns = [
    path("votes/", views.mine, name="mine"),
    path("votes/<int:pk>/", views.vote, name="vote"),
    path("votes/<int:pk>/candidate/", views.candidacy, name="candidacy"),
    path("votes/<int:pk>/ballot/<int:voter_pk>/", views.ballot, name="ballot"),

    path("admin/votes/", a.votes, name="admin"),
    path("admin/votes/new/", a.vote_new, name="vote_new"),
    path("admin/votes/<int:pk>/", a.manage, name="manage"),
    path("admin/votes/<int:pk>/edit/", a.vote_edit, name="vote_edit"),
    path("admin/votes/<int:pk>/voters/", a.voters, name="voters"),
    path("admin/votes/<int:pk>/candidates/add/", a.candidate_add, name="candidate_add"),
    path("admin/votes/<int:pk>/motions/", a.motion_add, name="motion_add"),
    path("admin/votes/motions/<int:pk>/delete/", a.motion_delete, name="motion_delete"),
    path("admin/votes/<int:pk>/nominations/", a.nominations, name="nominations"),
    path("admin/votes/candidates/<int:pk>/", a.candidate_decide, name="candidate_decide"),
    path("admin/votes/<int:pk>/voters/build/", a.roll_build, name="roll_build"),
    path("admin/votes/voters/<int:pk>/merge/", a.voter_merge, name="voter_merge"),
    path("admin/votes/networks/<int:pk>/split/", a.network_split, name="network_split"),
    path("admin/votes/<int:pk>/open/", a.open_vote, name="open"),
    path("admin/votes/<int:pk>/notice/", a.notice, name="notice"),
    path("admin/votes/<int:pk>/cancel/", a.cancel, name="cancel"),
    path("admin/votes/<int:pk>/certify/", a.certify, name="certify"),
    path("admin/votes/<int:pk>/minutes.txt", a.minutes, name="minutes"),
]
