import json
import os
import shutil
import tempfile
import time
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import URLPattern, URLResolver, get_resolver

from dashboard import prom_client

from . import policy, snapshot

FIXTURE = os.path.join(os.path.dirname(__file__), "devmock", "snapshot.json")

ADMIN = ["IX Administrators"]
VOLUNTEER = ["IX Volunteers"]
PARTICIPANT = ["as64496"]


def _walk(patterns, prefix=""):
    for p in patterns:
        if isinstance(p, URLResolver):
            yield from _walk(p.url_patterns, prefix + str(p.pattern))
        elif isinstance(p, URLPattern):
            yield prefix + str(p.pattern), p.callback


class PolicyCoverageTests(SimpleTestCase):
    """Every view in this app must carry a decorator from policy.py."""

    def test_every_circuits_view_has_a_policy(self):
        seen = 0
        for route, view in _walk(get_resolver().url_patterns):
            if view.__module__.startswith("circuits."):
                seen += 1
                self.assertTrue(getattr(view, "circuits_policy", None),
                                "%s (%s) has no policy decorator" % (route, view.__name__))
        self.assertGreater(seen, 0)

    def test_policy_groups(self):
        # doc 020's access table: volunteers view, only administrators act
        self.assertEqual(policy.CIRCUIT_VIEWERS, {"IX Administrators", "IX Volunteers"})
        self.assertEqual(policy.ROUTE_VIEWERS, {"IX Administrators", "IX Volunteers"})
        self.assertEqual(policy.CIRCUIT_EDITORS, {"IX Administrators"})


class RoleTests(TestCase):
    """The access table in doc 020, row by row, for each role."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        path = os.path.join(self.tmp, "snapshot.json")
        shutil.copy(FIXTURE, path)
        o = override_settings(
            CIRCUITS_SNAPSHOT_PATH=path, LG_USE_FIXTURES=False,
            STORAGES={"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}})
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

    def test_anonymous_redirected_to_login(self):
        for url in ("/admin/circuits/", "/admin/circuits/101/metrics/?port=0"):
            r = self.client.get(url)
            self.assertEqual(r.status_code, 302, url)
            self.assertIn("/login/", r["Location"])

    def test_participant_forbidden(self):
        self.login(PARTICIPANT)
        for url in ("/admin/circuits/", "/admin/circuits/101/metrics/?port=0"):
            r = self.client.get(url)
            self.assertEqual(r.status_code, 403, url)
            self.assertEqual(r["Cache-Control"], "no-store")
        self.assertEqual(self.client.post("/admin/circuits/refresh/").status_code, 403)

    def test_volunteer_views_but_cannot_act(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r["Cache-Control"], "no-store")
        self.assertNotContains(r, "Refresh now")
        self.assertEqual(self.client.post("/admin/circuits/refresh/").status_code, 403)

    def test_admin_views_and_refreshes(self):
        self.login(ADMIN)
        r = self.client.get("/admin/circuits/")
        self.assertContains(r, "Refresh now")
        with mock.patch("django_q.tasks.async_task") as task:
            r = self.client.post("/admin/circuits/refresh/")
        self.assertEqual(r.status_code, 302)
        task.assert_called_once()

    def test_refresh_is_post_only(self):
        self.login(ADMIN)
        self.assertEqual(self.client.get("/admin/circuits/refresh/").status_code, 405)

    def test_nav_link_for_volunteers_only_when_allowed(self):
        self.login(VOLUNTEER)
        self.assertContains(self.client.get("/admin/circuits/"), 'href="/admin/circuits/"')
        self.login(PARTICIPANT)
        self.assertNotContains(self.client.get("/route-servers/"), 'href="/admin/circuits/"')

    def test_default_filter_is_backbone_not_decommissioned(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/")
        self.assertContains(r, "EXF-1001")
        self.assertNotContains(r, "EXF-0999")  # decommissioned
        self.assertNotContains(r, "TRN-4001")  # IP transit

    def test_filter_and_detail(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/?f=1&type=ip-transit&status=active&circuit=109")
        self.assertContains(r, "TRN-4001")
        self.assertNotContains(r, "EXF-1001")
        self.assertContains(r, "router01.pop1 et-0/0/1")  # what it is cabled to

    def test_detail_lifecycle_and_placeholder(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/?circuit=106")
        self.assertContains(r, "examplefiber-placeholder-01")
        self.assertContains(r, "This circuit ID is a placeholder")
        self.assertContains(r, "Record the carrier")

    def test_link_metrics(self):
        self.login(VOLUNTEER)
        series = [{"metric": {}, "values": [[time.time(), "1000"]]}]
        with mock.patch.object(prom_client.PrometheusClient, "query_range", return_value=series) as q:
            r = self.client.get("/admin/circuits/101/metrics/?port=0&range=24h")
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertEqual([s["name"] for s in d["series"]], ["out", "in"])
        self.assertEqual(d["labels"]["out"], "pop1 → pop2")
        self.assertIn('host="switch01.pop1.sfmix.org",ifname="Ethernet1/1"', q.call_args_list[0][0][0])

    def test_link_metrics_rejects_bad_params(self):
        self.login(VOLUNTEER)
        self.assertEqual(self.client.get("/admin/circuits/101/metrics/?port=9").status_code, 400)
        self.assertEqual(self.client.get("/admin/circuits/101/metrics/?port=0&range=1y").status_code, 400)
        self.assertEqual(self.client.get("/admin/circuits/999/metrics/?port=0").status_code, 404)

    def test_no_snapshot_yet(self):
        os.remove(os.path.join(self.tmp, "snapshot.json"))
        self.login(VOLUNTEER)
        self.assertContains(self.client.get("/admin/circuits/"), "No snapshot yet")


class SnapshotTests(SimpleTestCase):
    def test_chained_path_puts_link_on_each_circuit(self):
        topo = {"links": {"x": {"node1": "switch01.pop4", "port1": "Et1",
                                "node2": "switch01.pop2", "port2": "Et9"}}}
        path = [{"id": 1, "cid": "C1"}, {"id": 2, "cid": "C2"}]
        out = snapshot.links_by_circuit(topo, {("switch01.pop4", "Et1"): 100e9},
                                        {("switch01.pop4", "Et1"): path},
                                        {1: ("pop2", "pop5"), 2: ("pop5", "pop4")})
        # oriented away from each circuit's Z side: pop2 -> pop5 -> pop4
        self.assertEqual(out[1][0]["a"]["device"], "switch01.pop2")
        self.assertEqual(out[2][0]["a"]["device"], "switch01.pop2")
        self.assertEqual(out[1][0]["path"], ["C1", "C2"])
        self.assertEqual(out[1][0]["speed_bps"], 100e9)

    def test_stub_port_without_far_switch(self):
        out = snapshot.links_by_circuit({"links": {}}, {}, {("switch01.pop4", "Et12"): [{"id": 7, "cid": "C7"}]}, {})
        self.assertEqual(out[7][0]["a"], {"device": "switch01.pop4", "ifname": "Et12"})
        self.assertIsNone(out[7][0]["z"])

    def test_utilization_reads_a_end_then_z_end(self):
        c = {"links": [{"a": {"device": "sw1.pop1", "ifname": "Et1"}, "z": {"device": "sw1.pop2", "ifname": "Et1"},
                        "speed_bps": 100e9, "util": {}}]}
        stats = {("sw1.pop1.sfmix.org", "Et1"): {"out": {"p95": 40e9, "max": 60e9}},
                 ("sw1.pop2.sfmix.org", "Et1"): {"out": {"p95": 85e9, "max": 95e9}}}
        snapshot.apply_utilization([c], stats)
        u = c["links"][0]["util"]
        self.assertEqual(u["a_to_z"]["p95_pct"], 40.0)   # A end's out
        self.assertEqual(u["z_to_a"]["p95_pct"], 85.0)   # A end has no "in": Z end's out
        self.assertEqual(c["util"]["direction"], "z_to_a")
        self.assertEqual(c["util"]["peak_pct"], 95.0)

    def test_port_stats_keep_max_across_flapped_series(self):
        prom = mock.Mock()
        prom.query.side_effect = lambda q: [
            {"metric": {"host": "h", "ifname": "Et1", "ifoperstatus": "up"}, "value": [0, "5"]},
            {"metric": {"host": "h", "ifname": "Et1", "ifoperstatus": "down"}, "value": [0, "2"]},
        ]
        stats = snapshot.fetch_port_stats([("h", "Et1")], prom)
        self.assertEqual(stats[("h", "Et1")]["out"]["p95"], 5.0)
        self.assertEqual(stats[("h", "Et1")]["in"]["max"], 5.0)

    def test_port_stat_query(self):
        q = prom_client.port_stat_query([("h1", "Et1"), ("h2", 'E"t2')], "out", "p95")
        self.assertTrue(q.startswith("quantile_over_time(0.95, (avg_over_time(sflow_ifoutoctets{"))
        self.assertIn(' or avg_over_time(sflow_ifoutoctets{host="h2",ifname="E\\"t2"}[5m])', q)
        self.assertTrue(q.endswith(")[30d:5m]) * 8"))
        self.assertTrue(prom_client.port_stat_query([("h", "i")], "in", "max").startswith(
            "max_over_time((avg_over_time(sflow_ifinoctets"))

    def test_termination_labels(self):
        site = {"termination_type": "dcim.site", "termination": {"slug": "pop5"}}
        t = snapshot._termination(dict(site, link_peers_type="circuits.circuittermination",
                                       link_peers=[{"circuit": {"cid": "C2"}, "term_side": "Z"}]), {})
        self.assertEqual(t["peer"]["label"], "C2 side Z")
        t = snapshot._termination(dict(site, link_peers_type="dcim.frontport",
                                       link_peers=[{"device": {"name": "pp1.pop5"}, "name": "1"}]), {})
        self.assertEqual(t["peer"]["label"], "pp1.pop5 1")
        self.assertIsNone(snapshot._termination(site, {})["peer"])

    def test_fixture_is_synthetic(self):
        d = json.load(open(FIXTURE))
        self.assertTrue(d["netbox_url"].endswith(".example.net"))
        for c in d["circuits"]:
            for t in c["terminations"].values():
                self.assertTrue(t["site"].startswith("pop"))
