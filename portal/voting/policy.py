"""Who may do what with votes (design doc 023, "Access policy").

Every view in this app is wrapped by one of these decorators; tests.PolicyTests
fails if one is not. Being signed in is enough to reach the member pages, which
then show only what `visible` and `my_voters` allow.

Being an IX Administrator gives nobody a vote: voting goes by the ASNs PeeringDB
gave the session, against the frozen voter list.
"""
from functools import wraps
from zoneinfo import ZoneInfo

from django.contrib.auth.views import redirect_to_login
from django.db.models import Q
from django.http import HttpResponseForbidden
from django.utils import timezone

from circuits.policy import groups

from .models import Vote, Voter

PACIFIC = ZoneInfo("America/Los_Angeles")
VOTE_ADMINS = frozenset({"IX Administrators"})


def is_vote_admin(request):
    return bool(groups(request) & VOTE_ADMINS)


def my_asns(request):
    return set(request.session.get("oidc_asns") or ()) if request.user.is_authenticated else set()


def my_voters(request, vote):
    """The organizations this person may vote for."""
    return Voter.objects.filter(vote=vote, networks__asn__in=my_asns(request)).distinct()


def visible(request):
    """Votes on this person's own list: open or certified ones they can vote in, and
    elections seeking candidates. A rehearsal shows only to its own networks."""
    mine = my_asns(request)
    ids = set(Voter.objects.filter(networks__asn__in=mine).values_list("vote_id", flat=True))
    found = Vote.objects.filter(Q(pk__in=ids, status=Vote.OPEN) | Q(status=Vote.NOMINATING))
    return [v for v in found if v.status == Vote.OPEN or not v.rehearsal or mine & rehearsal_asns(v)]


def rehearsal_asns(vote):
    return {int(a) for a in vote.rehearsal_asns.split() if a.isdigit()}


def may_see(request, vote):
    if is_vote_admin(request):
        return vote.status in (Vote.OPEN, Vote.NOMINATING)
    return vote in visible(request)


def may_see_results(request, vote):
    if not vote.is_closed:
        return False
    return is_vote_admin(request) or bool(vote.certified_at and my_voters(request, vote).exists())


def _require(name, allowed):
    def decorator(view):
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect_to_login(request.get_full_path())
            if not allowed(request):
                resp = HttpResponseForbidden("IX Administrators only.")
            else:
                with timezone.override(PACIFIC):
                    resp = view(request, *args, **kwargs)
            resp["Cache-Control"] = "no-store"
            return resp
        wrapped.voting_policy = name
        return wrapped
    return decorator


require_admin = _require("vote_admin", is_vote_admin)
require_signed_in = _require("signed_in", lambda request: True)
