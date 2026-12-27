"""SFMIX Wrapped: the exchange's year for everyone, a network's year for its own people."""
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext

from . import story
from .editions import edition


def _is_ix_admin(request):
    return bool(request.user.is_authenticated and request.session.get("oidc_is_ix_admin", False))


def _my_asns(request):
    return request.session.get("oidc_asns", []) if request.user.is_authenticated else []


def _open(request, year):
    """(edition, data) for a year. One still in progress shows to IX Administrators only."""
    ed, data = edition(year), story.load(year)
    if not ed or not data or not (data["complete"] or _is_ix_admin(request)):
        raise Http404
    return ed, data


def _play(request, year, ed, data, slides, **ctx):
    return render(request, "wrapped/player.html", {
        "year_dir": str(year), "year": year, "title": ed.TITLE, "slides": slides, "preview": not data["complete"], **ctx,
    })


def exchange(request, year):
    ed, data = _open(request, year)
    mine = [data["networks"][str(a)] for a in _my_asns(request) if str(a) in data["networks"]]
    return _play(request, year, ed, data, ed.exchange(data["exchange"]), mine=mine, close=reverse("ix_statistics"))


def network(request, year, asn):
    """Same rule as the participant's traffic charts (dashboard.views.participant_metrics)."""
    if not request.user.is_authenticated:
        return redirect("%s?next=%s" % (reverse("login"), request.path))
    if not (asn in _my_asns(request) or _is_ix_admin(request)):
        return HttpResponseForbidden(gettext("You do not have access to this network."))
    ed, data = _open(request, year)
    n = data["networks"].get(str(asn))
    if not n:
        raise Http404
    response = _play(request, year, ed, data, ed.network(n, data["exchange"]), network=n,
                     close=reverse("wrapped:exchange", args=[year]))
    response["Cache-Control"] = "private, no-store"
    return response
