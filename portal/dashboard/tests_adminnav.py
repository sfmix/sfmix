"""The operator page tree (adminnav.py): coverage, per-role visibility, and the
pages it adds (the /admin/ index, circuits' route files)."""
import os
import shutil
import tempfile
import time

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import URLPattern, URLResolver, get_resolver

from circuits.models import CircuitRoute, RouteFile, RouteFileCircuit

from . import adminnav

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "circuits", "devmock", "snapshot.json")

ADMIN = ["IX Administrators"]
VOLUNTEER = ["IX Volunteers"]
PARTICIPANT = ["as64496"]

# Operator URLs that are not pages: actions, downloads, data for charts, tiles.
NOT_PAGES = {
    "circuits:refresh", "circuits:link_metrics", "circuits:failures_run", "circuits:route_file",
    "circuits:route_accept", "circuits:route_none", "circuits:route_mine",
    "circuits:shared_risk_run", "circuits:shared_risk_add", "circuits:shared_risk_decide",
    "circuits:basemap_check", "circuits:basemap_dev_tile", "circuits:basemap_tile",
    "mapbuild:rebuild", "admin_index",
    "work:item_status", "work:item_take", "work:tour_items", "work:stop_add", "work:stop_edit", "work:tour_people",
    "work:tour_schedule", "work:tour_slack", "work:tour_summary", "work:tour_log_save", "work:tour_file", "work:slack_id", "work:tour_cancel", "work:tour_pack", "work:tour_ics", "work:spare_add", "work:spare_count", "work:spare_edit",
    "work:comment_add", "work:need_add", "work:need_edit", "work:link_add",
    "voting:motion_add", "voting:motion_delete", "voting:nominations", "voting:candidate_decide", "voting:roll_build",
    "voting:voter_merge", "voting:network_split", "voting:open", "voting:notice", "voting:cancel", "voting:certify", "voting:minutes",
    "work:link_delete", "work:attach", "work:attachment", "work:attachment_delete",
}


def _names(patterns, ns=""):
    for p in patterns:
        if isinstance(p, URLResolver):
            yield from _names(p.url_patterns, (ns + p.namespace + ":") if p.namespace else ns)
        elif isinstance(p, URLPattern) and p.name:
            yield str(p.pattern), ns + p.name, p.callback


class TreeTests(SimpleTestCase):
    def test_every_operator_page_is_in_the_tree(self):
        known = set()
        for page, _parent in adminnav._walk():
            known |= {page.view} | page.also
        for route, name, _view in _names(get_resolver().url_patterns):
            if route.startswith("admin/") and name not in NOT_PAGES:
                self.assertIn(name, known, "%s (%s) is not in adminnav.TREE" % (route, name))

    def test_circuit_pages_match_their_view_policy(self):
        # A link shown must be a page the user can open, and the reverse.
        want = {"circuits": "circuit_viewer", "routes": "route_viewer"}
        views = {name: view for _r, name, view in _names(get_resolver().url_patterns)}
        for page, _parent in adminnav._walk():
            if page.view.startswith("circuits:"):
                self.assertEqual(views[page.view].circuits_policy, want[page.can], page.view)


@override_settings(LG_USE_FIXTURES=False,
                   STORAGES={"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}})
class NavTests(TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        path = os.path.join(self.tmp, "snapshot.json")
        shutil.copy(FIXTURE, path)
        o = override_settings(CIRCUITS_SNAPSHOT_PATH=path)
        o.enable()
        self.addCleanup(o.disable)
        self.user = get_user_model().objects.create_user("op@example.org", "op@example.org")

    def login(self, groups):
        self.client.force_login(self.user)
        s = self.client.session
        s["oidc_groups"] = groups
        s["oidc_is_ix_admin"] = "IX Administrators" in groups
        s["oidc_id_token_expiration"] = time.time() + 3600
        s.save()

    def test_index_access(self):
        r = self.client.get("/admin/")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login/", r["Location"])
        self.login(PARTICIPANT)
        self.assertEqual(self.client.get("/admin/").status_code, 403)

    def test_volunteer_sees_work_and_backbone_only(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r["Cache-Control"], "no-store")
        for url in ("/admin/work/", "/admin/circuits/", "/admin/circuits/shared-risk/", "/admin/circuits/routes/"):
            self.assertContains(r, 'href="%s"' % url)
        for url in ("/admin/lldp/", "/admin/optics/", "/admin/map-build/"):
            self.assertNotContains(r, 'href="%s"' % url)

    def test_admin_sees_everything(self):
        self.login(ADMIN)
        r = self.client.get("/admin/")
        for url in ("/admin/circuits/", "/admin/lldp/", "/admin/optics/problems/", "/admin/map-build/"):
            self.assertContains(r, 'href="%s"' % url)

    def test_participant_gets_no_menu(self):
        from django.contrib.auth.models import AnonymousUser
        from django.test import RequestFactory
        req = RequestFactory().get("/admin/circuits/")
        req.resolver_match = get_resolver().resolve("/admin/circuits/")
        req.user, req.session = AnonymousUser(), {}
        ctx = adminnav.context(req)
        self.assertEqual((ctx["admin_menu"], ctx["admin_trail"], ctx["is_ix_admin"]), ([], [], False))
        req.user, req.session = self.user, {"oidc_groups": PARTICIPANT}
        self.assertEqual(adminnav.context(req)["admin_menu"], [])

    def test_section_tabs_and_crumbs(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/shared-risk/")
        self.assertEqual(r.context["admin_tabs"][1].active, True)
        self.assertEqual([t.tab for t in r.context["admin_tabs"]],
                         ["All circuits", "Shared risk", "Failure model", "Route files"])
        self.assertContains(r, 'class="admin-tab is-active" aria-current="page">Shared risk')
        crumbs = r.context["admin_trail"]
        self.assertEqual([c.label for c in crumbs], ["Circuits", "Shared risk"])
        self.assertTrue(getattr(crumbs[-1], "current", False))

    def test_detail_page_crumb_links_up(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/101/route/")
        self.assertEqual(r.status_code, 200)
        crumbs = r.context["admin_trail"]
        self.assertEqual([c.label for c in crumbs], ["Circuits"])
        self.assertFalse(getattr(crumbs[-1], "current", False))
        self.assertTrue(r.context["admin_tabs"][0].active)

    def test_route_files(self):
        f = RouteFile.objects.create(sha256="a" * 64, name="synthetic.kmz", size=10,
                                     kind=RouteFile.AS_BUILT, uploaded_by="op@example.org")
        RouteFileCircuit.objects.create(file=f, circuit_id=101)
        CircuitRoute.objects.create(circuit_id=102, trust=CircuitRoute.NONE, decided_by="op@example.org",
                                    note="carrier will not share")
        self.login(PARTICIPANT)
        self.assertEqual(self.client.get("/admin/circuits/routes/").status_code, 403)
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/routes/")
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "synthetic.kmz")
        missing = {c["id"]: c for c in r.context["missing"]}
        self.assertTrue(missing[101]["has_file"])
        self.assertNotIn(102, missing)
        self.assertNotContains(r, "Upload a route file")
