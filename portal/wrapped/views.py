"""SFMIX Wrapped: the exchange's year for everyone, a network's year for its own people."""
from django.http import Http404, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.translation import gettext

from . import story
from .editions import edition, years


def _is_ix_admin(request):
    return bool(request.user.is_authenticated and request.session.get("oidc_is_ix_admin", False))


def _my_asns(request):
    return request.session.get("oidc_asns", []) if request.user.is_authenticated else []


def _find(request, year):
    """(edition, data) for a year, or None. One still in progress shows to IX Administrators only."""
    ed, data = edition(year), story.load(year)
    return (ed, data) if ed and data and (data["complete"] or _is_ix_admin(request)) else None


def _open(request, year):
    found = _find(request, year)
    if not found:
        raise Http404
    return found


def _mine(request, data):
    return [data["networks"][str(a)] for a in _my_asns(request) if str(a) in data["networks"]]


def _play(request, year, ed, data, slides, **ctx):
    return render(request, "wrapped/player.html", {
        "year_dir": str(year), "year": year, "title": ed.TITLE, "slides": slides, **ctx,
    })


def index(request):
    """Every year this visitor may open, newest first. Until there is one, there is no page."""
    found = []
    for year in years():
        opened = _find(request, year)
        if opened:
            ed, data = opened
            x = data["exchange"]
            found.append({
                "year": year, "title": ed.TITLE, "color": ed.COLOR, "mark": "wrapped/%d/mark.svg" % year,
                "mine": _mine(request, data), "facts": [
                    (" ".join(story.volume(x["bytes"])), "moved from %s to %s" % (story.day(x["since"]), story.day(x["until"]))),
                    (" ".join(story.rate(x["peak"]["bps"])), "at our fastest moment"),
                    (x["networks"], "networks on the exchange")]})
    if not found:
        raise Http404
    return render(request, "wrapped/index.html", {"years": found})


def exchange(request, year):
    ed, data = _open(request, year)
    return _play(request, year, ed, data, ed.exchange(data["exchange"]), mine=_mine(request, data),
                 close=reverse("wrapped:index"))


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
