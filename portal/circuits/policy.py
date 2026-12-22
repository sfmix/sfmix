"""Who may see and change circuits (design doc 020, "Access policy").

Carrier route files (KMZ) and the exact routes mined from them are under NDA.
Only SFMIX operators may see them: never participants, never the public.
Membership comes from the authentik groups claim, read at sign-in
(dashboard/backends.py stores it in the session as ``oidc_groups``).
To narrow route access to administrators, remove IX Volunteers below.

Every view in this app is wrapped by one of the decorators here; none checks
groups itself. tests.PolicyCoverageTests fails if a view has no decorator, and
the role tests walk the access table in doc 020 row by row.

Sessions last 9 hours (settings.SESSION_COOKIE_AGE). To revoke access, remove
the person from the group in authentik and end their portal sessions.
"""
from functools import wraps

from django.contrib.auth.views import redirect_to_login
from django.http import HttpResponse, HttpResponseForbidden

ROUTE_VIEWERS = frozenset({"IX Administrators", "IX Volunteers"})
CIRCUIT_VIEWERS = frozenset({"IX Administrators", "IX Volunteers"})
CIRCUIT_EDITORS = frozenset({"IX Administrators"})

# Being in a participant's ASN group (asNNNN) grants nothing here.


def groups(request):
    """The signed-in user's authentik groups, or an empty set."""
    if not request.user.is_authenticated:
        return frozenset()
    return frozenset(request.session.get("oidc_groups") or ())


def can_view_circuits(request):
    return bool(groups(request) & CIRCUIT_VIEWERS)


def can_view_routes(request):
    return bool(groups(request) & ROUTE_VIEWERS)


def can_edit_circuits(request):
    return bool(groups(request) & CIRCUIT_EDITORS)


def _require(allowed, name, login_redirect=True):
    def decorator(view):
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            if not request.user.is_authenticated:
                if not login_redirect:
                    resp = HttpResponse("Sign in first.", status=401)
                    resp["Cache-Control"] = "no-store"
                    return resp
                return redirect_to_login(request.get_full_path())
            if not groups(request) & allowed:
                resp = HttpResponseForbidden("SFMIX operators only.")
            else:
                resp = view(request, *args, **kwargs)
            # Operator-only pages: never kept by a browser or a proxy.
            resp["Cache-Control"] = "no-store"
            return resp
        wrapped.circuits_policy = name
        return wrapped
    return decorator


require_circuit_viewer = _require(CIRCUIT_VIEWERS, "circuit_viewer")
require_route_viewer = _require(ROUTE_VIEWERS, "route_viewer")
require_circuit_editor = _require(CIRCUIT_EDITORS, "circuit_editor")
# For nginx auth_request, which takes 2xx, 401 or 403 and nothing else: the same
# rule as require_route_viewer, answering 401 rather than redirecting to sign-in.
check_route_viewer = _require(ROUTE_VIEWERS, "route_viewer", login_redirect=False)


def nav_context(request):
    """Template context: whether to show the Circuits link in the nav."""
    return {"can_view_circuits": can_view_circuits(request)}
