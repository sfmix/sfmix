"""SFMIX Wrapped: the exchange's year for everyone, a network's year for its own people."""
import json
from zlib import crc32

from django.http import Http404, HttpResponse, HttpResponseForbidden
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


def _share(request, year, ed, data):
    """What a link to a public page looks like when posted. New numbers get a new picture address, as Slack keeps old ones."""
    shared = ed.share(data["exchange"])
    return {**shared, "url": request.build_absolute_uri(request.path), "image": request.build_absolute_uri(
        "%s?v=%08x" % (reverse("wrapped:card", args=[year]), crc32(json.dumps(shared["facts"]).encode())))}


def _play(request, year, ed, data, slides, **ctx):
    return render(request, "wrapped/player.html", {
        "year_dir": str(year), "year": year, "title": ed.TITLE, "color": ed.COLOR, "slides": slides, **ctx,
    })


def index(request):
    """Every year this visitor may open, newest first. Until there is one, there is no page."""
    found, newest = [], None
    for year in years():
        opened = _find(request, year)
        if opened:
            ed, data = opened
            newest = newest or opened
            x = data["exchange"]
            found.append({
                "year": year, "title": ed.TITLE, "color": ed.COLOR, "mark": "wrapped/%d/mark.svg" % year,
                "mine": _mine(request, data), "facts": [
                    (" ".join(story.volume(x["bytes"])), "moved from %s to %s" % (story.day(x["since"]), story.day(x["until"]))),
                    (" ".join(story.rate(x["peak"]["bps"])), "at our fastest moment"),
                    (x["networks"], "networks on the exchange")]})
    if not found:
        raise Http404
    return render(request, "wrapped/index.html", {"years": found, "share": _share(request, found[0]["year"], *newest)})


def exchange(request, year):
    ed, data = _open(request, year)
    return _play(request, year, ed, data, ed.exchange(data["exchange"]), mine=_mine(request, data),
                 close=reverse("wrapped:index"), share=_share(request, year, ed, data))


def card(request, year):
    """The picture in link previews: exchange totals only, like the page it stands for."""
    ed, data = _open(request, year)
    response = HttpResponse(ed.draw_share(ed.share(data["exchange"])["facts"]), content_type="image/png")
    response["Cache-Control"] = "max-age=86400"
    return response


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
