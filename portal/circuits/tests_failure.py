"""The backbone failure model (doc 021, "Failure model"): topology, routing,
failures, the job, metrics and the page. Synthetic switches and demand only."""
import copy
import datetime
import json
import os
import re
import tempfile
import time
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings

from . import failure, tasks
from .models import SharedRisk
from .snapshot import backbone_links
from .tests_routes import ADMIN, FIXTURE, PARTICIPANT, SNAP, VOLUNTEER

G = 1e9


def link(a, ai, z, zi, gbps, path=(), lldp=True):
    return {"a": {"device": a, "ifname": ai}, "z": {"device": z, "ifname": zi},
            "speed_bps": gbps * G, "path": list(path), "lldp": lldp}


def snap_of(backbone, circuits=()):
    return {"generated_at": "2026-12-21T12:00:00+00:00", "backbone": backbone,
            "circuits": [{"id": i, "cid": cid, "status": "active"} for i, cid in circuits]}


class FakeProm:
    """Answers the model's three queries from fixed numbers."""

    def __init__(self, demand, loss=None, counters=None):
        self.demand, self.loss, self.counters = demand, loss or {}, counters or {}

    def query(self, q):
        if q == failure.DEMAND_QUERY:
            return [{"metric": {"src": s, "dst": d}, "value": [0, str(bps)]} for (s, d), bps in self.demand.items()]
        if q == failure.LOSS_QUERY:
            return [{"metric": {"switch": s}, "value": [0, str(v)]} for s, v in self.loss.items()]
        out = []
        for (host, ifn), bps in self.counters.items():
            if 'host="%s",ifname="%s"' % (host, ifn) in q:
                out.append({"metric": {"host": host, "ifname": ifn}, "value": [0, str(bps)]})
        return out


# A ring a-b-c-d with a 400G a-b, two parallel 100G b-c, 100G c-d and d-a.
RING = [
    link("sw1.a", "Et1", "sw1.b", "Et1", 400, ["C-AB"]),
    link("sw1.b", "Et2", "sw1.c", "Et2", 100, ["C-BC"]),
    link("sw1.b", "Et3", "sw1.c", "Et3", 100, ["C-BC"]),
    link("sw1.c", "Et4", "sw1.d", "Et4", 100, ["C-CD"]),
    link("sw1.a", "Et5", "sw1.d", "Et5", 100, ["C-DA"]),
]
CIRCUITS = [(1, "C-AB"), (2, "C-BC"), (3, "C-CD"), (4, "C-DA")]


class TopologyTests(SimpleTestCase):
    def test_cost_is_auto_cost_from_speed(self):
        self.assertEqual((failure.cost(400 * G), failure.cost(100 * G), failure.cost(10 * G)), (8, 32, 320))
        self.assertEqual(failure.cost(0), 65535)

    def test_cost_set_in_netbox_wins_per_direction(self):
        l = link("sw1.a", "Et1", "sw1.b", "Et1", 100)
        l["a"]["ospf_cost"], l["z"]["ospf_cost"] = 50, None
        used, _ = failure.topology(snap_of([l]))
        self.assertEqual(used[0]["cost"], {"a_to_z": 50, "z_to_a": 32})

    def test_links_down_by_lldp_or_without_speed_are_left_out(self):
        snap = snap_of(RING + [link("sw1.a", "Et9", "sw1.c", "Et9", 100, lldp=False),
                               link("sw1.b", "Et9", "sw1.d", "Et9", 0, lldp=None)], CIRCUITS)
        used, left = failure.topology(snap)
        self.assertEqual(len(used), 5)
        self.assertEqual(sorted(l["reason"] for l in left), ["no LLDP neighbour", "no speed in NetBox"])
        self.assertEqual(used[0]["circuits"], [1])

    def test_snapshot_backbone_skips_transit_and_reads_lldp(self):
        topo = {"links": {
            "1": {"node1": "switch01.b", "port1": "Et1", "node2": "switch01.a", "port2": "Et1", "cost1": 50, "cost2": 40},
            "2": {"node1": "switch01.a", "port1": "Et2", "node2": "ar1.a.transit", "port2": "xe-0/0/1"},
            "3": {"node1": "switch01.a", "port1": "Et3", "node2": "switch01.c", "port2": "Et3"},
            "4": {"node1": "switch01.d", "port1": "Et4", "node2": "switch01.e", "port2": "Et4"}}}
        speeds = {("switch01.a", "Et1"): 400e9}
        lldp = {("switch01.a", "Et1"): ("switch01.b", "Et1"), ("switch01.c", "Et9"): ("switch01.x", "Et9")}
        out = backbone_links(topo, speeds, {("switch01.a", "Et1"): [{"id": 7, "cid": "X-1"}]},
                             lldp, {"switch01.a", "switch01.c"})
        self.assertEqual([(l["a"]["device"], l["z"]["device"], l["lldp"]) for l in out],
                         [("switch01.a", "switch01.b", True), ("switch01.a", "switch01.c", False),
                          ("switch01.d", "switch01.e", None)])
        self.assertEqual((out[0]["speed_bps"], out[0]["path"]), (400e9, ["X-1"]))
        self.assertEqual([(l["a"]["ospf_cost"], l["z"]["ospf_cost"]) for l in out], [(40, 50), (None, None), (None, None)])


class RoutingTests(SimpleTestCase):
    def setUp(self):
        self.links, _ = failure.topology(snap_of(RING, CIRCUITS))
        self.key = {l["cids"][0] + l["a"]["ifname"]: l["key"] for l in self.links}

    def test_shortest_path_and_ecmp_over_parallel_links(self):
        load, cut = failure.simulate(self.links, {("sw1.a", "sw1.c"): 60 * G})
        # a-b-c costs 8+32 = 40, a-d-c 64: all of it via b, split over the two b-c links
        self.assertAlmostEqual(load[(self.key["C-ABEt1"], "a_to_z")], 60 * G)
        self.assertAlmostEqual(load[(self.key["C-BCEt2"], "a_to_z")], 30 * G)
        self.assertAlmostEqual(load[(self.key["C-BCEt3"], "a_to_z")], 30 * G)
        self.assertAlmostEqual(load[(self.key["C-DAEt5"], "a_to_z")], 0)
        self.assertEqual(cut, 0)

    def test_raised_cost_moves_traffic_to_the_other_path(self):
        ring = copy.deepcopy(RING)
        for l in ring[1:3]:  # a-b-c becomes 8+60 = 68, over a-d-c's 64
            l["a"]["ospf_cost"] = 60
        links, _ = failure.topology(snap_of(ring, CIRCUITS))
        load, _ = failure.simulate(links, {("sw1.a", "sw1.c"): 60 * G, ("sw1.c", "sw1.a"): 10 * G})
        self.assertAlmostEqual(load[(self.key["C-DAEt5"], "a_to_z")], 60 * G)
        self.assertAlmostEqual(load[(self.key["C-ABEt1"], "z_to_a")], 10 * G)  # the way back keeps its cost

    def test_direction_follows_the_traffic(self):
        load, _ = failure.simulate(self.links, {("sw1.b", "sw1.a"): 5 * G})
        self.assertAlmostEqual(load[(self.key["C-ABEt1"], "z_to_a")], 5 * G)
        self.assertAlmostEqual(load[(self.key["C-ABEt1"], "a_to_z")], 0)

    def test_failure_reroutes(self):
        load, cut = failure.simulate(self.links, {("sw1.a", "sw1.c"): 60 * G}, [self.key["C-ABEt1"]])
        self.assertAlmostEqual(load[(self.key["C-DAEt5"], "a_to_z")], 60 * G)
        self.assertAlmostEqual(load[(self.key["C-CDEt4"], "z_to_a")], 60 * G)
        self.assertEqual(cut, 0)

    def test_traffic_with_no_path_is_cut(self):
        both = [self.key["C-ABEt1"], self.key["C-DAEt5"]]
        _, cut = failure.simulate(self.links, {("sw1.a", "sw1.c"): 60 * G, ("sw1.b", "sw1.c"): 1 * G}, both)
        self.assertAlmostEqual(cut, 60 * G)

    def test_switch_failure_drops_its_own_traffic(self):
        b = [l["key"] for l in self.links if "sw1.b" in (l["a"]["device"], l["z"]["device"])]
        load, cut = failure.simulate(self.links, {("sw1.a", "sw1.b"): 9 * G, ("sw1.a", "sw1.c"): 60 * G},
                                     b, down_switch="sw1.b")
        self.assertEqual(cut, 0)
        self.assertAlmostEqual(load[(self.key["C-DAEt5"], "a_to_z")], 60 * G)

    def test_models_do_not_share_state(self):
        for _ in range(3):
            load, _ = failure.simulate(self.links, {("sw1.a", "sw1.c"): 10 * G})
            self.assertAlmostEqual(load[(self.key["C-ABEt1"], "a_to_z")], 10 * G)


class RunTests(SimpleTestCase):
    def prom(self, **kw):
        counters = {("sw1.a.sfmix.org", "Et1"): 61 * G, ("sw1.b.sfmix.org", "Et2"): 30 * G,
                    ("sw1.b.sfmix.org", "Et3"): 30 * G}
        return FakeProm({("sw1.a", "sw1.c"): 60 * G, ("sw1.a", "sw1.a"): 5 * G}, counters=counters, **kw)

    def test_cases_cover_links_circuits_groups_and_switches(self):
        res = failure.run(snap_of(RING, CIRCUITS), [("srlg-001", "route", [1, 4])], self.prom())
        names = [c["name"] for c in res["cases"]]
        self.assertEqual(names[0], "none")
        self.assertEqual(sum(n.startswith("link:") for n in names), 5)
        self.assertEqual([n for n in names if n.startswith("circuit:")],
                         ["circuit:C-AB", "circuit:C-BC", "circuit:C-CD", "circuit:C-DA"])
        self.assertEqual(sum(n.startswith("switch:") for n in names), 4)
        srlg = next(c for c in res["cases"] if c["name"] == "srlg:srlg-001")
        self.assertEqual(len(srlg["links"]), 2)
        self.assertEqual(srlg["cut_bps"], 60 * G)  # a is cut off
        bc = next(c for c in res["cases"] if c["name"] == "circuit:C-BC")
        self.assertEqual(len(bc["links"]), 2)

    def test_limit_and_worst_link(self):
        res = failure.run(snap_of(RING, CIRCUITS), [], self.prom())
        none = res["cases"][0]
        self.assertEqual(none["worst"]["ratio"], 0.3)
        self.assertFalse(none["over"])
        ab = next(c for c in res["cases"] if c["name"] == "circuit:C-AB")
        self.assertEqual(ab["worst"]["ratio"], 0.6)  # 60G over a 100G
        self.assertNotIn(ab["links"][0], ab["util"])  # a failed link has no load
        res = failure.run(snap_of(RING, CIRCUITS), [], FakeProm({("sw1.a", "sw1.c"): 90 * G}))
        self.assertTrue(next(c for c in res["cases"] if c["name"] == "circuit:C-AB")["over"])

    def test_predicted_against_actual(self):
        res = failure.run(snap_of(RING, CIRCUITS), [], self.prom())
        self.assertEqual(res["demand"]["total_bps"], 60 * G)  # traffic within one switch never counts
        self.assertEqual(res["model_error"], {"abs_bps": 1 * G, "actual_bps": 121 * G, "ratio": round(1 / 121, 4)})

    def test_demand_is_scaled_up_for_loss_at_the_counting_switch(self):
        res = failure.run(snap_of(RING, CIRCUITS), [], self.prom(loss={"sw1.c": 0.25, "sw1.a": 0.9}))
        self.assertEqual(res["demand"]["total_bps"], 80 * G)
        self.assertEqual(res["demand"]["loss"], {"sw1.c": 0.25})  # 90% is not worth correcting

    def test_demand_at_a_switch_with_no_link_is_unplaced(self):
        res = failure.run(snap_of(RING, CIRCUITS), [], FakeProm({("sw1.a", "sw1.z"): 3 * G}))
        self.assertEqual(res["demand"]["unplaced_bps"], 3 * G)
        self.assertEqual(res["cases"][0]["cut_bps"], 3 * G)

    def test_results_name_no_routes(self):
        res = failure.run(snap_of(RING, CIRCUITS), [], self.prom())
        self.assertNotIn("path", json.dumps(res["links"]))


class JobTests(TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.snap_path = os.path.join(self.dir, "snapshot.json")
        self.out = os.path.join(self.dir, "failures.json")
        with open(self.snap_path, "w") as f:
            json.dump(snap_of(RING, CIRCUITS), f)

    def test_job_reads_groups_and_writes_results(self):
        SharedRisk.objects.create(key="k", kind="route", members=[1, 4], fingerprint="f")
        SharedRisk.objects.create(key="k2", kind="route", members=[2, 3], fingerprint="f",
                                  decision=SharedRisk.CLEARED, decided_fingerprint="f")
        with override_settings(CIRCUITS_SNAPSHOT_PATH=self.snap_path, CIRCUITS_FAILURES_PATH=self.out,
                               LG_USE_FIXTURES=False):
            with mock.patch("dashboard.prom_client.PrometheusClient", lambda *a, **k: RunTests.prom(None)):
                summary = tasks.run_failure_model()
            res = failure.load(fixtures=False)
        self.assertEqual(summary["links"], 5)
        self.assertEqual([c["name"] for c in res["cases"] if c["kind"] == "srlg"],
                         ["srlg:proposal-%d" % SharedRisk.objects.get(key="k").id])

    def test_job_needs_backbone_links(self):
        with open(self.snap_path, "w") as f:
            json.dump({"circuits": []}, f)
        with override_settings(CIRCUITS_SNAPSHOT_PATH=self.snap_path, LG_USE_FIXTURES=False):
            with self.assertRaises(RuntimeError):
                tasks.run_failure_model()

    def test_schedule_registered(self):
        from django_q.models import Schedule
        tasks.ensure_schedule()
        s = Schedule.objects.get(name=tasks.FAILURE_SCHEDULE)
        self.assertEqual((s.func, s.minutes), (tasks.FAILURE_FUNC, 5))


DEV_FAILURES = os.path.join(os.path.dirname(__file__), "devmock", "failures.json")


@override_settings(CIRCUITS_SNAPSHOT_PATH=FIXTURE, CIRCUITS_FAILURES_PATH=DEV_FAILURES, LG_USE_FIXTURES=False,
                   STORAGES={"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}})
class PageTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("op@example.org", "op@example.org")

    def login(self, groups):
        self.client.force_login(self.user)
        s = self.client.session
        s["oidc_groups"] = groups
        s["oidc_is_ix_admin"] = "IX Administrators" in groups
        s["oidc_id_token_expiration"] = time.time() + 3600
        s.save()

    def test_roles(self):
        page, run = "/admin/circuits/failures/", "/admin/circuits/failures/run/"
        self.assertEqual(self.client.get(page).status_code, 302)
        self.login(PARTICIPANT)
        self.assertEqual(self.client.get(page).status_code, 403)
        self.assertEqual(self.client.post(run).status_code, 403)
        self.login(VOLUNTEER)
        r = self.client.get(page)
        self.assertEqual((r.status_code, r["Cache-Control"]), (200, "no-store"))
        self.assertContains(r, "switch01.pop1 Ethernet1/1 - switch01.pop2 Ethernet1/1")
        self.assertNotContains(r, "Run now")
        self.assertEqual(self.client.post(run).status_code, 403)

    def test_names_link_to_what_they_name(self):
        rec = SharedRisk.objects.create(name="srlg-001", kind="route", members=[101, 104],
                                        decision=SharedRisk.GROUPED)
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/failures/")
        circuit = '<a href="/admin/circuits/?circuit=101" class="text-blue-600 hover:underline">EXF-1001</a>'
        self.assertContains(r, circuit, count=3)  # its own failure, the group's members, its link
        self.assertContains(r, 'href="/admin/circuits/shared-risk/%d/"' % rec.id)
        self.assertContains(r, 'href="https://netbox.example.net/dcim/devices/?name=switch01.pop1"')
        self.assertContains(r, "/dcim/interfaces/?device=switch01.pop1&amp;name=Ethernet1%2F1")
        page = r.content.decode()
        rows = re.findall(r'<tr id="(link-[^"]+)"', page)
        self.assertEqual(len(rows), len(set(rows)))
        self.assertEqual(set(re.findall(r'href="#(link-[^"]+)"', page)), set(rows))

    def test_a_group_gone_since_the_run_is_plain_text(self):
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/failures/")
        self.assertContains(r, "srlg-001 (route: EXF-1001, SMP-2002)")
        self.assertNotRegex(r.content.decode(), r"/admin/circuits/shared-risk/\d")

    def test_admin_can_run(self):
        self.login(ADMIN)
        self.assertContains(self.client.get("/admin/circuits/failures/"), "Run now")
        with mock.patch("django_q.tasks.async_task") as task:
            r = self.client.post("/admin/circuits/failures/run/")
        self.assertEqual(r.status_code, 302)
        task.assert_called_once_with(tasks.FAILURE_FUNC, group="circuits")

    def test_untrusted_model_is_flagged(self):
        res = json.load(open(DEV_FAILURES))
        res["model_error"]["ratio"] = 0.2
        path = os.path.join(tempfile.mkdtemp(), "f.json")
        with open(path, "w") as f:
            json.dump(res, f)
        self.login(VOLUNTEER)
        with self.settings(CIRCUITS_FAILURES_PATH=path):
            self.assertContains(self.client.get("/admin/circuits/failures/"), "Do not trust the failure results")

    def test_no_results_yet(self):
        self.login(VOLUNTEER)
        with self.settings(CIRCUITS_FAILURES_PATH="/nonexistent/failures.json"):
            self.assertContains(self.client.get("/admin/circuits/failures/"), "has not run yet")

    def test_metrics(self):
        from .metrics import CircuitsCollector
        fams = {f.name: f for f in CircuitsCollector().failures()}
        ratio = fams["sfmix_backbone_failure_utilization_ratio"]
        self.assertTrue(all(set(s.labels) == {"failure", "link", "direction"} for s in ratio.samples))
        self.assertIn("none", {s.labels["failure"] for s in ratio.samples})
        self.assertIn("sfmix_backbone_model_error_ratio", fams)
        self.assertIn("sfmix_backbone_failure_cut_bps", fams)


def make_dev_fixture():
    """Regenerate devmock/failures.json from the synthetic snapshot:
    python manage.py shell -c 'from circuits.tests_failure import make_dev_fixture; make_dev_fixture()'"""
    snap = copy.deepcopy(SNAP)
    demand = {("switch01.pop1", "switch01.pop4"): 70 * G, ("switch01.pop4", "switch01.pop1"): 40 * G,
              ("switch01.pop2", "switch02.pop1"): 120 * G, ("switch02.pop1", "switch01.pop3"): 35 * G,
              ("switch01.pop3", "switch01.pop2"): 50 * G}
    counters = {}
    links, _ = failure.topology(snap)
    base, _ = failure.simulate(links, demand)
    for l in links:
        for end, d in (("a", "a_to_z"), ("z", "z_to_a")):
            counters[(l[end]["device"] + ".sfmix.org", l[end]["ifname"])] = base[(l["key"], d)] * 1.01
    res = failure.run(snap, [("srlg-001", "route", [101, 104])], FakeProm(demand, {"switch01.pop4": 0.02}, counters),
                      now=datetime.datetime(2026, 12, 21, 12, 5, tzinfo=datetime.timezone.utc))
    res["seconds"] = 0.4
    with open(DEV_FAILURES, "w") as f:
        json.dump(res, f, indent=1)
        f.write("\n")
