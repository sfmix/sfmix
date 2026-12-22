"""Shared risk (doc 020, "Shared risk"): the geometry, the job, decisions, and
who may see and change what. Synthetic routes only."""
import copy
import json
import math
import re
import time
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings

from . import risk_geom as G
from . import shared_risk, tasks
from .models import CircuitEvent, CircuitRoute, SharedRisk
from .tests_routes import ADMIN, FIXTURE, PARTICIPANT, SNAP, VOLUNTEER

SITES = SNAP["sites"]


def pt(slug):
    return (SITES[slug]["lon"], SITES[slug]["lat"])


def line(a, b, offset_m=0.0, n=200, t0=0.0, t1=1.0):
    """A straight route from a to b (lon, lat), shifted sideways by offset_m,
    between fractions t0 and t1 of the way."""
    (ax, ay), (bx, by) = G.to_xy(*a), G.to_xy(*b)
    dx, dy = bx - ax, by - ay
    length = math.hypot(dx, dy)
    nx, ny = -dy / length, dx / length
    out = []
    for k in range(n + 1):
        t = t0 + (t1 - t0) * k / n
        out.append(G.to_lonlat(ax + dx * t + nx * offset_m, ay + dy * t + ny * offset_m))
    return out


def detour(a, b, offset_m, t0, t1, n=400):
    """From a to b, running offset_m to the side between fractions t0 and t1."""
    (ax, ay), (bx, by) = G.to_xy(*a), G.to_xy(*b)
    dx, dy = bx - ax, by - ay
    length = math.hypot(dx, dy)
    nx, ny = -dy / length, dx / length
    out = []
    for k in range(n + 1):
        t = k / n
        o = 0.0 if t0 <= t <= t1 else offset_m
        out.append(G.to_lonlat(ax + dx * t + nx * o, ay + dy * t + ny * o))
    return out


class GeometryTests(SimpleTestCase):
    A, B = pt("pop1"), pt("pop3")  # about 58 km apart

    def route(self, cid, path):
        return G.Route(cid, path, [path[0], path[-1]])

    def test_parallel_routes_share_all_but_the_site_ends(self):
        r1 = self.route(1, line(self.A, self.B))
        r2 = self.route(2, line(self.A, self.B, offset_m=30))
        pairs, groups = G.find([r1, r2])
        self.assertEqual(set(groups), {frozenset({1, 2})})
        g = groups[frozenset({1, 2})]
        self.assertAlmostEqual(g["length_m"], r1.length - 2 * G.SITE_RADIUS_M, delta=100)
        self.assertEqual(pairs[(1, 2)]["m25"], 0)
        self.assertAlmostEqual(pairs[(1, 2)]["closest"], 30, delta=1)
        self.assertEqual({p["band"] for p in g["geometry"]}, {50})

    def test_routes_150_m_apart_are_separate(self):
        pairs, groups = G.find([self.route(1, line(self.A, self.B)),
                                self.route(2, line(self.A, self.B, offset_m=150))])
        self.assertEqual((pairs, groups), ({}, {}))

    def test_between_50_and_100_m_is_close_but_not_a_group(self):
        pairs, groups = G.find([self.route(1, line(self.A, self.B)),
                                self.route(2, line(self.A, self.B, offset_m=80))])
        self.assertEqual(groups, {})
        self.assertGreater(pairs[(1, 2)]["m100"], 50000)
        self.assertEqual(pairs[(1, 2)]["m50"], 0)

    def test_short_stretches_do_not_count(self):
        # runs alongside only between t0 and t1, 400 m off elsewhere. Where it
        # turns away it crosses within 50 m too: about 50 m more at each end.
        far = 400
        r1 = self.route(1, line(self.A, self.B, n=2000))
        span = 80 / r1.length
        _p, groups = G.find([r1, self.route(2, detour(self.A, self.B, far, 0.5, 0.5 + span, n=4000))])
        self.assertEqual(groups, {})
        span = 400 / r1.length
        _p, groups = G.find([r1, self.route(2, detour(self.A, self.B, far, 0.5, 0.5 + span, n=4000))])
        self.assertEqual(set(groups), {frozenset({1, 2})})
        self.assertAlmostEqual(groups[frozenset({1, 2})]["length_m"], 500, delta=40)

    def test_only_near_the_shared_site_is_nothing(self):
        # both leave pop1 together, then split within 300 m
        r1 = self.route(1, line(self.A, self.B))
        r2 = self.route(2, detour(self.A, pt("pop2"), 0, 0, 0))  # straight to pop2: diverges at once
        _p, groups = G.find([r1, r2])
        self.assertEqual(groups, {})

    def test_groups_by_stretch_not_by_chaining_pairs(self):
        # 1 runs beside 2 on the first third; 2 beside 3 on the last third
        r2 = self.route(2, line(self.A, self.B, n=1000))
        r1 = self.route(1, detour(self.A, self.B, 500, 0.1, 0.3, n=1000))
        r3 = self.route(3, detour(self.A, self.B, -500, 0.7, 0.9, n=1000))
        _p, groups = G.find([r1, r2, r3])
        self.assertEqual(set(groups), {frozenset({1, 2}), frozenset({2, 3})})

    def test_a_pair_keeps_a_stretch_of_its_own(self):
        r1 = self.route(1, line(self.A, self.B, n=1000))
        r2 = self.route(2, line(self.A, self.B, offset_m=20, n=1000))
        r3 = self.route(3, detour(self.A, self.B, 500, 0.4, 0.6, n=1000))  # joins for the middle fifth
        _p, groups = G.find([r1, r2, r3])
        self.assertEqual(set(groups), {frozenset({1, 2}), frozenset({1, 2, 3})})

    def test_three_together_are_one_group(self):
        rs = [self.route(i, line(self.A, self.B, offset_m=o)) for i, o in ((1, 0), (2, 20), (3, -20))]
        _p, groups = G.find(rs)
        self.assertEqual(set(groups), {frozenset({1, 2, 3})})  # no pairs of their own
        self.assertEqual({p["band"] for p in groups[frozenset({1, 2, 3})]["geometry"]}, {25})


@override_settings(CIRCUITS_SNAPSHOT_PATH=FIXTURE, LG_USE_FIXTURES=False)
class JobTests(TestCase):
    def setUp(self):
        self.snap = copy.deepcopy(SNAP)

    def accept(self, cid, path, trust="as-built"):
        CircuitRoute.objects.update_or_create(circuit_id=cid, defaults={
            "trust": trust, "path": path, "decided_by": "op@example.org"})

    def parallel(self):
        # 104 runs pop5 -> pop4 and 107 pop4 -> pop5: the same corridor, 20 m apart
        self.accept(104, line(pt("pop5"), pt("pop4")))
        self.accept(107, line(pt("pop4"), pt("pop5"), offset_m=20))
        return shared_risk.sync(self.snap)

    def test_sync_proposes_and_keeps_geometry_out_of_results(self):
        stats = self.parallel()
        self.assertEqual((stats["found"], stats["new"]), (1, 1))
        rec = SharedRisk.objects.get()
        self.assertEqual((rec.key, rec.kind, rec.members, rec.state), ("104,107", "route", [104, 107], "waiting"))
        self.assertTrue(rec.geometry)
        self.assertNotRegex(json.dumps(rec.evidence), r"-?1\d\d\.\d{3}")
        self.assertNotRegex(json.dumps(stats), r"-?1\d\d\.\d{3}")
        # idempotent
        self.assertEqual(shared_risk.sync(self.snap)["new"], 0)
        self.assertEqual(SharedRisk.objects.count(), 1)

    def test_out_of_scope_circuits_are_left_out(self):
        self.accept(108, line(pt("pop2"), pt("pop3")))  # deprovisioning
        self.accept(106, line(pt("pop2"), pt("pop3"), offset_m=10))  # planned: in scope
        shared_risk.sync(self.snap)
        self.assertFalse(SharedRisk.objects.exists())

    def test_group_names_events_and_reopening(self):
        self.parallel()
        rec = SharedRisk.objects.get()
        with self.assertRaises(ValueError):
            shared_risk.decide(rec, SharedRisk.GROUPED, "  ", "admin@example.org")
        rec = shared_risk.decide(rec, SharedRisk.GROUPED, "Same duct on the levee", "admin@example.org")
        self.assertEqual((rec.name, rec.state, rec.is_open), ("srlg-001", "grouped", False))
        self.assertEqual(CircuitEvent.objects.filter(kind="risk", new="grouped").count(), 2)
        # unchanged inputs: stays decided
        shared_risk.sync(self.snap)
        self.assertFalse(SharedRisk.objects.get().is_open)
        # a member's route changes: reopened, name kept
        self.accept(107, line(pt("pop4"), pt("pop5"), offset_m=25))
        self.assertEqual(shared_risk.sync(self.snap)["reopened"], 1)
        rec = SharedRisk.objects.get()
        self.assertEqual((rec.state, rec.name), ("reopened", "srlg-001"))
        self.assertTrue(CircuitEvent.objects.filter(kind="risk", new="reopened").exists())
        shared_risk.decide(rec, SharedRisk.GROUPED, "Still the same duct", "admin@example.org")
        self.assertEqual(SharedRisk.objects.get().name, "srlg-001")

    def test_vanished_proposals(self):
        self.parallel()
        self.accept(107, line(pt("pop4"), pt("pop5"), offset_m=400))
        self.assertEqual(shared_risk.sync(self.snap)["dropped"], 1)  # never decided: dropped
        self.parallel()
        rec = shared_risk.decide(SharedRisk.objects.get(), SharedRisk.GROUPED, "Same duct", "a@example.org")
        self.accept(107, line(pt("pop4"), pt("pop5"), offset_m=400))
        shared_risk.sync(self.snap)
        rec = SharedRisk.objects.get()
        self.assertTrue(rec.gone)
        self.assertEqual((rec.state, rec.geometry), ("reopened", []))
        # keeping it makes it a hand-added group the job leaves alone
        rec = shared_risk.decide(rec, SharedRisk.GROUPED, "Carrier says same duct", "a@example.org")
        self.assertEqual((rec.key, rec.gone, rec.is_open, rec.name), (None, False, False, "srlg-001"))
        shared_risk.sync(self.snap)
        self.assertFalse(SharedRisk.objects.get().is_open)

    def test_clearing_a_vanished_proposal_deletes_it(self):
        self.parallel()
        shared_risk.decide(SharedRisk.objects.get(), SharedRisk.CLEARED, "Separate ducts", "a@example.org")
        self.accept(107, line(pt("pop4"), pt("pop5"), offset_m=400))
        shared_risk.sync(self.snap)
        rec = SharedRisk.objects.get()
        self.assertEqual(rec.state, "reopened")
        self.assertIsNone(shared_risk.decide(rec, SharedRisk.CLEARED, "Moved", "a@example.org"))
        self.assertFalse(SharedRisk.objects.exists())

    def test_cores_of_one_fiber_are_proposed_without_routes(self):
        snap = self.snap
        core = copy.deepcopy(next(c for c in snap["circuits"] if c["id"] == 101))
        snap["circuits"] = [dict(c, cid="EXF-2026-0001-1") if c["id"] == 101 else c for c in snap["circuits"]]
        snap["circuits"].append(dict(core, id=201, cid="EXF-2026-0001-2"))
        shared_risk.sync(snap)
        rec = SharedRisk.objects.get()
        self.assertEqual((rec.kind, rec.members, rec.evidence["fiber"]), ("fiber", [101, 201], True))

    def test_hand_groups(self):
        with self.assertRaises(ValueError):
            shared_risk.add(SharedRisk.ROUTE, [101, 102], "x", "a@example.org")
        with self.assertRaises(ValueError):
            shared_risk.add(SharedRisk.ENTRANCE, [101], "x", "a@example.org")
        rec = shared_risk.add(SharedRisk.ENTRANCE, [102, 101], "Both through the north vault", "a@example.org")
        self.assertEqual((rec.key, rec.members, rec.name, rec.is_open), (None, [101, 102], "srlg-001", False))
        shared_risk.sync(self.snap)
        self.assertTrue(SharedRisk.objects.filter(id=rec.id).exists())

    def test_coverage_and_what_the_model_counts(self):
        self.parallel()
        counts, unknown, _near = shared_risk.coverage(self.snap)
        # in scope: 101-107 (7 circuits, 21 pairs); 104 and 107 have routes
        self.assertEqual(sum(counts.values()), 21)
        self.assertEqual((counts["open"], counts["apart"], counts["unknown"]), (1, 0, 20))
        self.assertEqual(unknown, [101, 102, 103, 105, 106])
        self.assertEqual([m for _n, _k, m in shared_risk.counted()], [[104, 107]])  # open counts
        shared_risk.decide(SharedRisk.objects.get(), SharedRisk.CLEARED, "Separate ducts", "a@example.org")
        self.assertEqual(shared_risk.counted(), [])
        self.assertEqual(shared_risk.coverage(self.snap)[0]["cleared"], 1)

    def test_task_after_snapshot_reports_counts_only(self):
        self.parallel()
        result = tasks.find_shared_risk(self.snap)
        self.assertEqual(set(result), {"found", "new", "reopened", "dropped", "seconds", "circuits", "with_route"})


@override_settings(CIRCUITS_SNAPSHOT_PATH=FIXTURE, LG_USE_FIXTURES=False,
                   STORAGES={"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}})
class PageTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("op@example.org", "op@example.org")
        for cid, off in ((104, 0), (107, 20)):
            CircuitRoute.objects.create(circuit_id=cid, trust="planned", path=line(pt("pop5"), pt("pop4"), offset_m=off),
                                        decided_by="op@example.org")
        shared_risk.sync(SNAP)
        self.rec = SharedRisk.objects.get()

    def login(self, groups):
        self.client.force_login(self.user)
        s = self.client.session
        s["oidc_groups"] = groups
        s["oidc_is_ix_admin"] = "IX Administrators" in groups
        s["oidc_id_token_expiration"] = time.time() + 3600
        s.save()

    def urls(self):
        views = ["/admin/circuits/shared-risk/", "/admin/circuits/shared-risk/%d/" % self.rec.id]
        actions = ["/admin/circuits/shared-risk/run/", "/admin/circuits/shared-risk/add/",
                   "/admin/circuits/shared-risk/%d/decide/" % self.rec.id]
        return views, actions

    def test_roles(self):
        views, actions = self.urls()
        for url in views + actions:
            r = self.client.get(url) if url in views else self.client.post(url)
            self.assertEqual(r.status_code, 302, url)
            self.assertNotIn(b"coordinates", r.content)
        self.login(PARTICIPANT)
        for url in views + actions:
            r = self.client.get(url) if url in views else self.client.post(url)
            self.assertEqual((r.status_code, r.content), (403, b"SFMIX operators only."), url)
        self.login(VOLUNTEER)
        for url in views:
            r = self.client.get(url)
            self.assertEqual((r.status_code, r["Cache-Control"]), (200, "no-store"), url)
        for url in actions:
            self.assertEqual(self.client.post(url, {"decision": "grouped", "note": "x"}).status_code, 403, url)
        self.assertFalse(SharedRisk.objects.get().decision)

    def test_pages_load_only_our_own_assets(self):
        self.login(ADMIN)
        for url in self.urls()[0]:
            html = self.client.get(url).content.decode()
            for ref in re.findall(r'<(?:script|link)\b[^>]*(?:src|href)="([^"]+)"', html):
                self.assertTrue(ref.startswith("/static/"), "%s loads %s" % (url, ref))

    def test_list_holds_no_geometry(self):
        self.login(ADMIN)
        html = self.client.get("/admin/circuits/shared-risk/").content.decode()
        self.assertIn("SMP-2002", html)
        self.assertNotRegex(html, r"-12\d\.\d{4}")

    def test_admin_decides_and_circuits_page_shows_the_group(self):
        self.login(ADMIN)
        url = "/admin/circuits/shared-risk/%d/decide/" % self.rec.id
        r = self.client.post(url, {"decision": "grouped", "note": ""})
        self.assertFalse(SharedRisk.objects.get().decision)
        self.assertContains(self.client.get(r["Location"]), "a note is required")
        r = self.client.post(url, {"decision": "grouped", "note": "Same corridor"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(SharedRisk.objects.get().name, "srlg-001")
        self.assertContains(self.client.get("/admin/circuits/"), "srlg-001")
        self.assertContains(self.client.get("/admin/circuits/?circuit=104"), "srlg-001")

    def test_admin_adds_a_hand_group(self):
        self.login(ADMIN)
        r = self.client.post("/admin/circuits/shared-risk/add/",
                             {"kind": "entrance", "circuit": ["101", "102", "999"], "note": "North vault"})
        rec = SharedRisk.objects.get(key=None)
        self.assertRedirects(r, "/admin/circuits/shared-risk/%d/" % rec.id, fetch_redirect_response=False)
        self.assertEqual(rec.members, [101, 102])

    def test_run_now_queues_the_job(self):
        self.login(ADMIN)
        with mock.patch("django_q.tasks.async_task") as task:
            self.client.post("/admin/circuits/shared-risk/run/")
        task.assert_called_once_with(tasks.RISK_FUNC, group="circuits")

    def test_map_data_steps_through_stretches(self):
        from .risk_views import _zones
        a, b, c, d = [-122.40, 37.70], [-122.39, 37.70], [-122.38, 37.70], [-122.30, 37.75]
        pieces, zones = _zones([{"band": 25, "path": [a, b]}, {"band": 50, "path": [b, c]},
                                {"band": 25, "path": [d, [-122.30, 37.76]]}])
        self.assertEqual([p["zone"] for p in pieces], [0, 0, 1])
        self.assertEqual(len(zones), 2)
        self.assertEqual(zones[0]["bounds"], [[-122.40, 37.70], [-122.38, 37.70]])
        self.assertAlmostEqual(zones[0]["length_m"], 2 * 0.01 * G.KX, delta=1)
        self.assertAlmostEqual(zones[1]["length_m"], 0.01 * G.KY, delta=1)
        self.assertEqual(_zones([]), ([], []))

        self.login(VOLUNTEER)
        html = self.client.get("/admin/circuits/shared-risk/%d/" % self.rec.id).content.decode()
        data = json.loads(re.search(r'<script id="risk-data" type="application/json">(.*?)</script>', html, re.S).group(1))
        self.assertEqual([m["cid"] for m in data["members"]], ["SMP-2002", "SMP-2003"])
        self.assertTrue(all(m["sites"] for m in data["members"]))
        self.assertEqual(len(data["zones"]), 1)
        self.assertTrue(all(s["zone"] == 0 for s in data["stretches"]))
        self.assertTrue(all(set(o) == {"cid", "path"} for o in data["others"]))
        self.assertIn('id="risk-layers"', html)
        self.assertIn('id="risk-zones"', html)

    def test_metrics_are_counts_only(self):
        from prometheus_client import generate_latest
        from prometheus_client.core import CollectorRegistry
        from .metrics import CircuitsCollector
        reg = CollectorRegistry()
        reg.register(CircuitsCollector())
        text = generate_latest(reg).decode()
        self.assertIn('sfmix_circuit_shared_risk{state="waiting"} 1.0', text)
        self.assertNotIn("104", text.split("sfmix_circuit_shared_risk")[1])
