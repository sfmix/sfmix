"""The operator pages as one tree.

The Admin menu, the /admin/ index, and the breadcrumbs and section tabs above
every operator page all read this tree, so a new page goes here and nowhere
else. Each page names a URL, who may see it, and the other views that belong
under it (detail pages, uploads). A section's children show as tabs on every
page of the section.

Showing a link grants nothing: each view still checks access itself
(circuits/policy.py, work/policy.py and voting/policy.py, the IX Administrators flag for the rest).
"""
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from circuits import policy
from voting import policy as voting_policy
from work import policy as work_policy


def _is_admin(request):
    return request.user.is_authenticated and bool(request.session.get("oidc_is_ix_admin"))


# Who may see a page. Must match the check in the page's view.
CAN = {
    "admin": _is_admin,
    "circuits": policy.can_view_circuits,
    "routes": policy.can_view_routes,
    "work": work_policy.can_view_work,
    "votes": voting_policy.is_vote_admin,
}


def _risk_open(request):
    from circuits.models import SharedRisk
    return sum(1 for r in SharedRisk.objects.all() if r.is_open)


class Page:
    def __init__(self, view, label, can, blurb="", tab=None, children=(), also=(), badge=None):
        self.view = view
        self.label = label
        self.can = can
        self.blurb = blurb
        self.tab = tab or label  # label as a tab, when it heads a section
        self.children = list(children)
        self.also = set(also)
        self.badge = badge  # request -> count to show, or None


TREE = [
    (_("Work"), [
        Page("work:items", _("Work items"), "work", tab=_("All items"),
             blurb=_("Everything that needs doing, at a site or not."),
             also={"work:item", "work:item_new", "work:item_edit", "work:split"},
             children=[
                 Page("work:by_site", _("By site"), "work",
                      blurb=_("Open items at each site, those needing a visit first.")),
                 Page("work:tours", _("Tours"), "work",
                      also={"work:tour", "work:tour_new", "work:tour_edit", "work:poll", "work:tour_close", "work:tour_log",
                            "work:tour_day"},
                      blurb=_("Trips to sites: find a date, bring the right things, record what was done.")),
                 Page("work:equipment", _("Equipment list"), "work",
                      blurb=_("What a trip would take: the parts of every item at the sites you pick.")),
                 Page("work:parts", _("Parts and spares"), "work", also={"work:part"},
                      blurb=_("The part and tool names used on work items.")),
             ]),
    ]),
    (_("Members"), [
        Page("voting:admin", _("Votes"), "votes",
             blurb=_("Elections of directors and motions: candidates, voter list, turnout and results."),
             also={"voting:vote_new", "voting:manage", "voting:vote_edit", "voting:voters", "voting:candidate_add"}),
    ]),
    (_("Backbone"), [
        Page("circuits:circuits", _("Circuits"), "circuits", tab=_("All circuits"),
             blurb=_("Every circuit in NetBox: what it carries, how busy it is, and its checks."),
             also={"circuits:route"},
             children=[
                 Page("circuits:shared_risk", _("Shared risk"), "routes", badge=_risk_open,
                      blurb=_("Circuits one event could cut together, proposed from their routes."),
                      also={"circuits:shared_risk_detail"}),
                 Page("circuits:failures", _("Failure model"), "circuits",
                      blurb=_("Backbone load with each link, circuit, shared-risk group and switch failed in turn.")),
                 Page("circuits:route_files", _("Route files"), "routes",
                      blurb=_("Carrier KMZ and KML files on file, and the circuits each one covers."),
                      also={"circuits:route_upload"}),
             ]),
    ]),
    (_("Fabric"), [
        Page("lldp_neighbors", _("LLDP neighbors"), "admin",
             blurb=_("What every switch port sees on the other end.")),
        Page("optics", _("Optics"), "admin", tab=_("Transceivers"),
             blurb=_("Every transceiver in the fabric, with its light levels."),
             children=[
                 Page("optics_problems", _("Problems"), "admin",
                      blurb=_("DOM lanes outside the receive window for their optic type.")),
             ]),
    ]),
    (_("Systems"), [
        Page("device_cache_status", _("Device cache"), "admin",
             blurb=_("The looking glass's per-device state cache and its last errors.")),
        Page("netbox_status", _("NetBox"), "admin",
             blurb=_("Health of the NetBox data the portal and looking glass read.")),
        Page("mapbuild:status", _("Map build"), "admin",
             blurb=_("Builds of the public network map, and a button to rebuild it.")),
    ]),
]


def _walk():
    """(page, parent-or-None) for every page, parents first."""
    for _group, pages in TREE:
        for p in pages:
            yield p, None
            for c in p.children:
                yield c, p


def _owner(view_name):
    """The page a view belongs to, and that page's parent."""
    for page, parent in _walk():
        if view_name == page.view or view_name in page.also:
            return page, parent
    return None, None


class Item:
    """A page as one user sees it: resolved URL, active flag, lazy badge."""

    def __init__(self, page, request, active=False):
        self.page = page
        self.label = page.label
        self.tab = page.tab
        self.blurb = page.blurb
        self.url = reverse(page.view)
        self.active = active
        self._request = request

    def badge(self):
        # Evaluated only where a template renders it (tabs, the index), never on
        # public pages.
        return self.page.badge(self._request) if self.page.badge else None


def visible(request):
    """The tree, cut to what this user may see: [(group, [(item, [child items])])]."""
    out = []
    for group, pages in TREE:
        rows = []
        for p in pages:
            if not CAN[p.can](request):
                continue
            rows.append((Item(p, request), [Item(c, request) for c in p.children if CAN[c.can](request)]))
        if rows:
            out.append((group, rows))
    return out


def context(request):
    """Template context for base.html: the Admin menu, breadcrumbs and tabs."""
    ctx = {"is_ix_admin": _is_admin(request), "admin_menu": [], "admin_trail": [], "admin_tabs": []}
    if getattr(request, "urlconf", None):
        return ctx  # another site's URLs (peering-gear): these pages are not there
    menu = ctx["admin_menu"] = visible(request)
    match = getattr(request, "resolver_match", None)
    if not menu or not match:
        return ctx
    page, parent = _owner(match.view_name)
    if page is None or not CAN[page.can](request):
        return ctx
    head = parent or page
    trail = [Item(head, request)]
    if parent:
        trail.append(Item(page, request))
    # A detail view (a circuit's route, one proposal) is the last crumb's child:
    # the page's own heading names it, so the crumb above it is a link.
    trail[-1].current = match.view_name == page.view
    ctx["admin_trail"] = trail
    kids = [c for c in head.children if CAN[c.can](request)]
    if kids:
        ctx["admin_tabs"] = [Item(head, request, active=head is page)] + [
            Item(c, request, active=c is page) for c in kids]
    return ctx


def index(request):
    """/admin/: every operator page this user may open, grouped as in the menu."""
    from django.contrib.auth.views import redirect_to_login
    from django.http import HttpResponseForbidden
    from django.shortcuts import render

    if not request.user.is_authenticated:
        return redirect_to_login(request.get_full_path())
    menu = visible(request)
    if not menu:
        resp = HttpResponseForbidden("SFMIX operators only.")
    else:
        resp = render(request, "dashboard/admin_index.html", {"groups": menu})
    resp["Cache-Control"] = "no-store"
    return resp
