"""Who may use the work tracker (design doc 022, "Access policy").

Work items, parts and attachments are for SFMIX operators only: never
participants, never the public. Administrators and volunteers may do the same
things today but may diverge, so each ability is named separately here; to split
them, change one set.

Every view in this app is wrapped by one of these decorators; none checks groups
itself. tests.PolicyTests fails if a view has no decorator. Access always uses the
groups from sign-in, never the Operator table.
"""
from functools import wraps
from zoneinfo import ZoneInfo

from django.contrib.auth.views import redirect_to_login
from django.http import HttpResponseForbidden
from django.utils import timezone

from circuits.policy import groups

# Due dates and times on these pages are local to the sites.
PACIFIC = ZoneInfo("America/Los_Angeles")

WORK_VIEWERS = frozenset({"IX Administrators", "IX Volunteers"})
WORK_EDITORS = frozenset({"IX Administrators", "IX Volunteers"})
# Propose a tour, change it, and answer its poll; and settle its date, cancel or close it.
TOUR_EDITORS = frozenset({"IX Administrators", "IX Volunteers"})
TOUR_RUNNERS = frozenset({"IX Administrators", "IX Volunteers"})


def can_view_work(request):
    return bool(groups(request) & WORK_VIEWERS)


def can_edit_work(request):
    return bool(groups(request) & WORK_EDITORS)


def can_edit_tour(request):
    return bool(groups(request) & TOUR_EDITORS)


def can_run_tour(request):
    return bool(groups(request) & TOUR_RUNNERS)


def _require(allowed, name):
    def decorator(view):
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect_to_login(request.get_full_path())
            if not groups(request) & allowed:
                resp = HttpResponseForbidden("SFMIX operators only.")
            else:
                with timezone.override(PACIFIC):
                    resp = view(request, *args, **kwargs)
            resp["Cache-Control"] = "no-store"
            return resp
        wrapped.work_policy = name
        return wrapped
    return decorator


require_viewer = _require(WORK_VIEWERS, "work_viewer")
require_editor = _require(WORK_EDITORS, "work_editor")
require_tour_editor = _require(TOUR_EDITORS, "tour_editor")
require_tour_runner = _require(TOUR_RUNNERS, "tour_runner")
