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

    def test_detail_checks_history_and_fabric(self):
        from .models import CircuitEvent
        CircuitEvent.objects.create(circuit_id=103, kind="check", name="sflow", old="pass", new="fail",
                                    message="No sFlow counters for switch01.pop4 Ethernet9/1.")
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/?circuit=103")
        self.assertContains(r, "sFlow counters on its ports")
        self.assertContains(r, "No sFlow counters for switch01.pop4 Ethernet9/1.", count=2)  # check + history
        self.assertContains(r, "not traced in NetBox")  # the fabric findings box
        self.assertContains(r, "2 failing")

    def test_rows_link_to_detail_and_back(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/")
        self.assertContains(r, 'class="cx-cid break-all sm:break-normal"')
        self.assertContains(r, '#c-103"')
        self.assertNotContains(r, 'class="cx-sheet ')
        r = self.client.get("/admin/circuits/?circuit=103")
        self.assertRegex(r.content.decode(), r'id="c-103" data-rank="\d+" class="cx-row is-selected"')
        self.assertContains(r, 'class="cx-sheet ')
        self.assertRegex(r.content.decode(), r'data-close="\?[^"]*#c-103"')

    def _order(self, r):
        import re
        return [int(i) for i in re.findall(r'<tr id="c-(\d+)"', r.content.decode())]

    def test_sort_by_column(self):
        self.login(VOLUNTEER)
        default = self._order(self.client.get("/admin/circuits/"))
        # p95 high to low; ties (103/104 at 41.0) keep the default order; no p95 sorts last
        r = self.client.get("/admin/circuits/?sort=p95&dir=desc")
        order = self._order(r)
        self.assertEqual(order[:4], [101] + [i for i in default if i in (103, 104)] + [102])
        self.assertEqual(set(order[-2:]), {106, 107})
        self.assertEqual(self._order(self.client.get("/admin/circuits/?sort=p95&dir=asc"))[-2:], order[-2:])
        self.assertContains(r, 'aria-sort="descending"')
        html = r.content.decode()
        self.assertIn("sort=p95&amp;dir=desc&amp;circuit=101", html)  # selecting keeps the order
        self.assertIn('name="sort" value="p95"', html)                 # so does filtering
        self.assertRegex(html, r'data-key="p95"[^>]*><a href="\?[^"]*sort=p95&amp;dir=asc"')  # flips
        self.assertRegex(html, r'data-key="circuit"[^>]*><a href="\?[^"]*sort=circuit&amp;dir=asc"')
        by_cid = self._order(self.client.get("/admin/circuits/?sort=circuit"))
        self.assertEqual(by_cid[:2], [105, 108])  # DMO-3001, DMO-3002; dir defaults to the column's first
        self.assertEqual(self._order(self.client.get("/admin/circuits/?sort=bogus&dir=up")), default)

    def test_detail_of_every_fixture_circuit_renders(self):
        # e.g. 107: a link with no far end and no utilization
        self.login(VOLUNTEER)
        for c in json.load(open(FIXTURE))["circuits"]:
            r = self.client.get("/admin/circuits/?circuit=%d" % c["id"])
            self.assertContains(r, c["cid"])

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


def _circuit(**kw):
    c = {"id": 1, "cid": "C1", "status": "active", "type_slug": "dark-fiber", "tags": [],
         "terminations": {
             "A": {"site": "pop1", "peer": {"label": "sw1 Et1"}, "cable": "Cross-Connect: C1"},
             "Z": {"site": "pop2", "peer": {"label": "sw2 Et1"}, "cable": "Cross-Connect: C1"}},
         "links": [{"a": {"device": "sw1", "ifname": "Et1"}, "z": {"device": "sw2", "ifname": "Et1"},
                    "speed_bps": 1e11, "path": ["C1"], "util": {}}]}
    c.update(kw)
    return c


def _ctx(**kw):
    from .checks import Context
    base = dict(lldp={("sw1", "Et1"): ("sw2", "Et1")}, lldp_devices={"sw1", "sw2"},
                sflow_ports={("sw1", "Et1"), ("sw2", "Et1")}, map_tokens={"C1"},
                routes={1: {"trust": "as-built", "files": 1, "waiting": 0}})
    base.update(kw)
    return Context(**base)


class CheckTests(SimpleTestCase):
    def results(self, c, ctx=None):
        from . import checks
        return {r["check"]: (r["status"], r["message"]) for r in checks.run(c, ctx or _ctx())}

    def test_healthy_active_circuit_passes_everything(self):
        r = self.results(_circuit())
        self.assertEqual({k: v[0] for k, v in r.items()},
                         {k: "pass" for k in ("placeholder_id", "terminations", "xconnect_label",
                                              "traced", "lldp", "sflow", "on_map", "route")})

    def test_nothing_blocks_yet(self):
        from . import checks
        self.assertFalse([c.name for c in checks.CHECKS if c.blocking])

    def test_checks_depend_on_status_and_type(self):
        self.assertEqual(self.results(_circuit(status="planned")), {})
        self.assertEqual(set(self.results(_circuit(type_slug="ip-transit"))), {"placeholder_id"})
        prov = self.results(_circuit(status="provisioning"))
        self.assertIn("lldp", prov)
        self.assertNotIn("on_map", prov)

    def test_provisioning_failures_are_turn_up_warnings(self):
        c = _circuit(status="provisioning")
        r = self.results(c, _ctx(lldp={}, sflow_ports=set()))
        self.assertEqual(r["sflow"][0], "warn")
        self.assertTrue(r["sflow"][1].startswith("Before Activate: No sFlow counters"))
        self.assertEqual(self.results(_circuit(), _ctx(sflow_ports=set()))["sflow"][0], "fail")

    def test_failures_at_a_site_not_live_yet_are_warnings(self):
        c = _circuit()
        c["terminations"]["Z"].update({"site_status": "planned", "peer": None, "cable": None})
        r = self.results(c)
        self.assertEqual(r["terminations"][0], "warn")
        self.assertTrue(r["terminations"][1].startswith("Before pop2 is live: Z termination is not cabled"))

    def test_placeholder(self):
        self.assertEqual(self.results(_circuit(cid="acme-placeholder-02"))["placeholder_id"][0], "fail")

    def test_terminations_and_labels(self):
        c = _circuit()
        c["terminations"]["Z"] = {"site": "pop2", "peer": None, "cable": None}
        self.assertIn("Z termination is not cabled", self.results(c)["terminations"][1])
        c = _circuit()
        c["terminations"]["A"]["cable"] = "patch 12"
        self.assertEqual(self.results(c)["xconnect_label"][0], "warn")
        c["terminations"]["A"]["cable"] = "Cross-Connect: C1 <-> C2 (pop5 passive handoff)"
        self.assertEqual(self.results(c)["xconnect_label"][0], "pass")

    def test_traced(self):
        self.assertEqual(self.results(_circuit(links=[]))["traced"][0], "fail")
        self.assertEqual(self.results(_circuit(links=[], status="provisioning"))["traced"][0], "warn")
        stub = _circuit()
        stub["links"][0]["z"] = None
        self.assertIn("does not reach a far switch", self.results(stub)["traced"][1])

    def test_lldp(self):
        self.assertEqual(self.results(_circuit(), _ctx(lldp={("sw2", "Et1"): ("sw1", "Et1")}))["lldp"][0], "pass")
        wrong = self.results(_circuit(), _ctx(lldp={("sw1", "Et1"): ("sw3", "Et9")}))["lldp"]
        self.assertEqual(wrong, ("fail", "sw1 Et1 sees sw3 Et9, NetBox says sw2 Et1."))
        self.assertEqual(self.results(_circuit(), _ctx(lldp={}))["lldp"][0], "fail")
        silent = self.results(_circuit(), _ctx(lldp={}, lldp_devices=set()))["lldp"]
        self.assertEqual(silent[0], "warn")
        self.assertEqual(self.results(_circuit(), _ctx(lldp_devices=None))["lldp"][0], "warn")

    def test_sflow_and_map(self):
        r = self.results(_circuit(), _ctx(sflow_ports={("sw1", "Et1")}, map_tokens=set()))
        self.assertEqual(r["sflow"], ("fail", "No sFlow counters for sw2 Et1."))
        self.assertEqual(r["on_map"][0], "warn")
        self.assertEqual(self.results(_circuit(tags=["Map: Exclude"]), _ctx(map_tokens=set()))["on_map"][0], "pass")

    def test_fabric_findings(self):
        from . import checks
        lldp = {("sw1", "Et1"): ("sw2", "Et1"), ("sw2", "Et1"): ("sw1", "Et1"),
                ("sw1", "Et5"): ("sw3", "Et5"), ("sw3", "Et5"): ("sw1", "Et5"),
                ("sw1", "Et7"): ("sw4", "Et7"), ("sw1", "Et8"): ("router", "ge-0")}
        devices = {"sw1": "pop1", "sw2": "pop2", "sw3": "pop1", "sw4": "pop4"}
        traced = {("sw1", "Et7"): (None, ["C9"])}
        out = checks.fabric_findings(lldp, devices, {frozenset([("sw1", "Et1"), ("sw2", "Et1")])}, set(),
                                     lambda d, i: traced.get((d, i), (None, [])))
        self.assertEqual([(f["a"], f["kind"]) for f in out], [("sw1 Et5", "intra"), ("sw1 Et7", "backbone")])
        self.assertIn("C9", out[1]["message"])
        # a link riding a Map: Exclude circuit is out of scope
        out = checks.fabric_findings(lldp, devices, set(), {"C9"},
                                     lambda d, i: traced.get((d, i), (("sw2", "Et1"), []) if i == "Et1" else (None, [])))
        self.assertEqual([f["a"] for f in out], ["sw1 Et5"])


class HistoryAndMetricsTests(TestCase):
    def test_record_changes(self):
        from .models import CircuitEvent
        from .tasks import record_changes
        def snap(status, results):
            return {"circuits": [{"id": 7, "status": status,
                                  "checks": [{"check": k, "status": v, "message": "m"} for k, v in results.items()]}]}
        # first run: only what is not passing
        self.assertEqual(record_changes(None, snap("active", {"lldp": "pass", "sflow": "fail"})), 1)
        # unchanged: nothing; changed check and status: one each
        self.assertEqual(record_changes(snap("active", {"lldp": "pass", "sflow": "fail"}),
                                        snap("active", {"lldp": "pass", "sflow": "fail"})), 0)
        self.assertEqual(record_changes(snap("active", {"lldp": "pass", "sflow": "fail"}),
                                        snap("offline", {"lldp": "fail", "sflow": "fail"})), 2)
        kinds = list(CircuitEvent.objects.filter(circuit_id=7).values_list("kind", "name", "old", "new"))
        self.assertIn(("status", "", "active", "offline"), kinds)
        self.assertIn(("check", "lldp", "pass", "fail"), kinds)

    def test_metrics(self):
        from .metrics import CircuitsCollector
        with override_settings(CIRCUITS_SNAPSHOT_PATH=FIXTURE, LG_USE_FIXTURES=False):
            fams = {f.name: f for f in CircuitsCollector().collect()}
        failing = {s.labels["check"]: s.value for s in fams["sfmix_circuit_checks_failing"].samples}
        self.assertEqual(failing["terminations"], 3)  # 107 is provisioning: a turn-up warning
        self.assertEqual(failing["on_map"], 0)  # warnings are not failures
        fabric = {s.labels["kind"]: s.value for s in fams["sfmix_circuit_fabric_findings"].samples}
        self.assertEqual(fabric, {"backbone": 1, "intra": 0})
        self.assertIn("sfmix_circuit_snapshot_timestamp_seconds", fams)


class SheetCssTests(SimpleTestCase):
    def test_narrow_sheet_fills_the_screen_so_it_scrolls(self):
        # The aside carries Tailwind's self-start for the desktop grid; browsers apply it to fixed
        # boxes too, shrinking the sheet to its content height so the bottom was unreachable.
        from django.conf import settings
        import re
        css = open(os.path.join(settings.BASE_DIR, "static", "css", "tailwind.css")).read()
        rule = re.search(r"\.cx-sheet\{([^}]*)\}", css).group(1)
        self.assertIn("position:fixed", rule)
        self.assertRegex(rule, r"place-self:stretch|align-self:stretch")
        self.assertIn("max-height:100dvh", rule)
