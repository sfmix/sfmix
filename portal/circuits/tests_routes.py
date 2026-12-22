"""Route files: the refusal tests doc 020 requires before any real upload, and
the upload, mining and accept flow. Synthetic routes only."""
import json
import os
import pathlib
import re
import shutil
import stat
import tempfile
import time
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings

from . import checks, routes, tasks
from . import kmz as K
from .models import CircuitEvent, CircuitRoute, RouteFile, RouteFileCircuit, RouteProposal
from .tests_kmz import _line, kml_doc, kmz_bytes

FIXTURE = os.path.join(os.path.dirname(__file__), "devmock", "snapshot.json")
ADMIN = ["IX Administrators"]
VOLUNTEER = ["IX Volunteers"]
PARTICIPANT = ["as64496"]

SNAP = json.load(open(FIXTURE))
POP1 = (SNAP["sites"]["pop1"]["lon"], SNAP["sites"]["pop1"]["lat"])
POP2 = (SNAP["sites"]["pop2"]["lon"], SNAP["sites"]["pop2"]["lat"])
CIRCUIT = 101  # EXF-1001, pop1 to pop2, in the synthetic fixture


def good_kmz(name="EXF-1001 route"):
    return kmz_bytes(kml_doc([(name, _line(POP1, POP2, n=40))]))


class RouteTestCase(TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.routes_dir = os.path.join(self.tmp, "routes")
        o = override_settings(
            CIRCUITS_SNAPSHOT_PATH=FIXTURE, CIRCUITS_ROUTES_DIR=self.routes_dir, LG_USE_FIXTURES=False,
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

    def stored(self):
        rf, _c, _w = routes.store(good_kmz(), "exf-1001.kmz", RouteFile.AS_BUILT, "op@example.org", [CIRCUIT])
        return rf

    def proposal(self):
        rf = self.stored()
        routes.propose([CIRCUIT], SNAP)
        return RouteProposal.objects.get(circuit_id=CIRCUIT, file=rf)


class RefusalTests(RouteTestCase):
    """Doc 020: route files and exact routes are for SFMIX operators only."""

    def urls(self):
        rf = self.stored()
        p = self.proposal()
        views = [("get", "/admin/circuits/%d/route/" % CIRCUIT),
                 ("get", "/admin/circuits/routes/files/%d/" % rf.id)]
        actions = [("get", "/admin/circuits/routes/upload/"),
                   ("post", "/admin/circuits/routes/upload/"),
                   ("post", "/admin/circuits/%d/route/accept/%d/" % (CIRCUIT, p.id)),
                   ("post", "/admin/circuits/%d/route/none/" % CIRCUIT),
                   ("post", "/admin/circuits/%d/route/mine/" % CIRCUIT)]
        return views, actions

    def test_anonymous_gets_nothing(self):
        views, actions = self.urls()
        for method, url in views + actions:
            r = getattr(self.client, method)(url)
            self.assertEqual(r.status_code, 302, url)
            self.assertIn("/login/", r["Location"])
            self.assertNotIn(b"coordinates", r.content)

    def test_participant_gets_nothing(self):
        views, actions = self.urls()
        self.login(PARTICIPANT)
        for method, url in views + actions:
            r = getattr(self.client, method)(url)
            self.assertEqual(r.status_code, 403, url)
            self.assertEqual(r["Cache-Control"], "no-store")
            self.assertEqual(r.content, b"SFMIX operators only.")

    def test_volunteer_views_but_cannot_act(self):
        views, actions = self.urls()
        self.login(VOLUNTEER)
        for method, url in views:
            r = getattr(self.client, method)(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertEqual(r["Cache-Control"], "no-store")
        for method, url in actions:
            self.assertEqual(getattr(self.client, method)(url).status_code, 403, url)
        self.assertFalse(CircuitRoute.objects.exists())

    def test_download_is_the_file_as_uploaded(self):
        rf = self.stored()
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/routes/files/%d/" % rf.id)
        self.assertEqual(b"".join(r.streaming_content), good_kmz())
        self.assertIn("attachment", r["Content-Disposition"])
        self.assertEqual(r["X-Content-Type-Options"], "nosniff")

    def test_files_are_private_and_outside_anything_served(self):
        rf = self.stored()
        path = pathlib.Path(routes.file_path(rf)).resolve()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        # nginx serves collectstatic output and the map-public bind mount (/app/mappublic)
        served = [settings.STATIC_ROOT, pathlib.Path(settings.BASE_DIR, "mappublic")] + \
            [d[1] if isinstance(d, tuple) else d for d in settings.STATICFILES_DIRS]
        default = pathlib.Path(settings.BASE_DIR, "db", "circuits", "routes")
        for d in filter(None, served):
            d = pathlib.Path(d).resolve()
            self.assertFalse(path.is_relative_to(d), d)
            self.assertFalse(default.is_relative_to(d), d)

    def test_public_map_build_never_reads_routes(self):
        mapbuild = pathlib.Path(settings.BASE_DIR, "mapbuild")
        for f in mapbuild.rglob("*.py"):
            text = f.read_text()
            for needle in ("circuits.routes", "from circuits", "RouteFile", "CircuitRoute",
                           "RouteProposal", "CIRCUITS_ROUTES_DIR"):
                self.assertNotIn(needle, text, "%s mentions %s" % (f, needle))

    def test_route_pages_load_only_our_own_assets(self):
        self.proposal()
        self.login(ADMIN)
        for url in ("/admin/circuits/%d/route/" % CIRCUIT, "/admin/circuits/routes/upload/"):
            html = self.client.get(url).content.decode()
            for ref in re.findall(r'<(?:script|link)\b[^>]*(?:src|href)="([^"]+)"', html):
                self.assertTrue(ref.startswith("/static/"), "%s loads %s" % (url, ref))

    def test_no_geometry_in_task_results_or_events(self):
        self.stored()
        with override_settings(LG_USE_FIXTURES=False):
            result = tasks.mine_routes([CIRCUIT])
        self.assertEqual(set(result), {"circuits", "paths_found"})
        for e in CircuitEvent.objects.all():
            self.assertNotRegex(e.message, r"-?1\d\d\.\d{3}")

    def test_policy_lets_us_narrow_routes_to_administrators(self):
        from . import policy
        self.stored()
        self.login(VOLUNTEER)
        with mock.patch.object(policy, "ROUTE_VIEWERS", frozenset({"IX Administrators"})):
            # the decorator captured the set at import; can_view_routes reads it live
            self.assertNotContains(self.client.get("/admin/circuits/?circuit=%d" % CIRCUIT), "Route map")


class UploadTests(RouteTestCase):
    def post(self, data, name="exf-1001.kmz", circuits=(CIRCUIT,), kind="as-built"):
        self.login(ADMIN)
        with mock.patch("django_q.tasks.async_task") as task:
            r = self.client.post("/admin/circuits/routes/upload/", {
                "file": SimpleUploadedFile(name, data), "kind": kind,
                "circuit": [str(c) for c in circuits]})
        return r, task

    def test_refuses_what_is_not_a_route_file(self):
        cases = [
            (b"", "empty"),
            (b"hello", "Not a KMZ or KML"),
            (kml_doc([]).encode(), "no lines"),
            (kml_doc([("far", _line((-118.3, 34.0), (-118.2, 34.1)))]).encode(), "Bay Area"),
            (b'<?xml version="1.0"?><!DOCTYPE kml [<!ENTITY x "y">]><kml>&x;</kml>', "entities"),
        ]
        for data, why in cases:
            r, task = self.post(data, name="bad.kml")
            self.assertEqual(r.status_code, 400, why)
            self.assertContains(r, why, status_code=400)
            task.assert_not_called()
        self.assertFalse(RouteFile.objects.exists())
        self.assertFalse(os.path.exists(self.routes_dir) and os.listdir(self.routes_dir))

    def test_refuses_too_large(self):
        with mock.patch.object(routes, "MAX_UPLOAD_BYTES", 100):
            r, _t = self.post(good_kmz())
        self.assertContains(r, "larger than", status_code=400)

    def test_needs_kind_and_circuits(self):
        r, _t = self.post(good_kmz(), circuits=())
        self.assertContains(r, "Choose the circuits", status_code=400)
        r, _t = self.post(good_kmz(), kind="rumour")
        self.assertContains(r, "as-built or proposed", status_code=400)
        r, _t = self.post(good_kmz(), circuits=(999999,))  # not a circuit
        self.assertContains(r, "Choose the circuits", status_code=400)

    def test_upload_stores_links_and_mines(self):
        r, task = self.post(good_kmz())
        self.assertRedirects(r, "/admin/circuits/%d/route/" % CIRCUIT, fetch_redirect_response=False)
        rf = RouteFile.objects.get()
        self.assertEqual((rf.name, rf.kind, rf.uploaded_by), ("exf-1001.kmz", "as-built", "op@example.org"))
        self.assertEqual(list(RouteFileCircuit.objects.values_list("circuit_id", flat=True)), [CIRCUIT])
        task.assert_called_once_with(tasks.MINE_FUNC, [CIRCUIT], group="circuits")
        self.assertTrue(CircuitEvent.objects.filter(circuit_id=CIRCUIT, kind="route").exists())

    def test_same_bytes_again_reuse_the_file(self):
        self.post(good_kmz())
        r, _t = self.post(good_kmz(), name="copy.kmz", circuits=(CIRCUIT, 102))
        self.assertEqual(r.status_code, 302)
        self.assertEqual(RouteFile.objects.count(), 1)
        self.assertEqual(RouteFileCircuit.objects.count(), 2)

    def test_outside_lines_are_a_warning(self):
        kml = kml_doc([("EXF-1001", _line(POP1, POP2)), ("elsewhere", _line((-118.3, 34.0), (-118.2, 34.1)))])
        r, _t = self.post(kmz_bytes(kml))
        self.assertEqual(r.status_code, 302)
        page = self.client.get(r["Location"])
        self.assertContains(page, "1 of 2 lines lie outside the Bay Area")


class ReviewTests(RouteTestCase):
    def test_mining_proposes_and_admin_accepts(self):
        p = self.proposal()
        self.assertEqual(p.method, "named")
        self.assertLess(p.a_gap_m, 50)
        self.login(ADMIN)
        page = self.client.get("/admin/circuits/%d/route/" % CIRCUIT)
        self.assertContains(page, 'id="route-data"')
        self.assertContains(page, "Accept")
        r = self.client.post("/admin/circuits/%d/route/accept/%d/" % (CIRCUIT, p.id))
        self.assertEqual(r.status_code, 302)
        route = CircuitRoute.objects.get(circuit_id=CIRCUIT)
        self.assertEqual((route.trust, route.file_id, route.decided_by), ("as-built", p.file_id, "op@example.org"))
        self.assertEqual(routes.summary()[CIRCUIT], {"trust": "as-built", "files": 1, "waiting": 0})

    def test_graph_routes_are_derived(self):
        p = self.proposal()
        p.method = "graph"
        p.save()
        routes.accept(p, "op@example.org", SNAP)
        self.assertEqual(CircuitRoute.objects.get().trust, "derived")

    def _upload_with_context(self, name="exf-1001 network.kmz", route_name="EXF-1001 route", seed=1):
        far = [(POP1[0] + 0.08, POP1[1] + 0.05), (POP2[0] + 0.09, POP2[1] + 0.06)]
        data = kmz_bytes(kml_doc([(route_name, _line(POP1, POP2, n=40, seed=seed)),
                                  ("Someone else's ring", far)]))
        rf, _c, _w = routes.store(data, name, RouteFile.AS_BUILT, "op@example.org", [CIRCUIT])
        routes.propose([CIRCUIT], SNAP)
        return rf, RouteProposal.objects.get(circuit_id=CIRCUIT, file=rf)

    def test_accept_keeps_the_original_and_a_canonical_trimmed_file(self):
        original, p = self._upload_with_context()
        self.login(ADMIN)
        r = self.client.post("/admin/circuits/%d/route/accept/%d/" % (CIRCUIT, p.id), follow=True)
        self.assertContains(r, "Canonical file")
        route = CircuitRoute.objects.get(circuit_id=CIRCUIT)
        canon = route.canonical
        self.assertEqual((route.file, canon.trimmed_from, canon.kind), (original, original, original.kind))
        self.assertTrue(canon.name.startswith("EXF-1001"))
        for rf in (original, canon):  # both kept, both private
            self.assertEqual(stat.S_IMODE(os.stat(routes.file_path(rf)).st_mode), 0o600)
        kml = K.kml_from_bytes(routes.read(canon))
        self.assertIn("EXF-1001 route", kml)
        self.assertNotIn("Someone else", kml)
        self.assertIn("Someone else", K.kml_from_bytes(routes.read(original)))
        dl = self.client.get("/admin/circuits/routes/files/%d/" % canon.id)
        self.assertEqual(b"".join(dl.streaming_content), routes.read(canon))
        # The canonical file is not a second carrier file, and is never mined.
        self.assertEqual(routes.summary()[CIRCUIT], {"trust": "as-built", "files": 1, "waiting": 0})
        routes.propose([CIRCUIT], SNAP)
        self.assertFalse(RouteProposal.objects.filter(file=canon).exists())
        self.assertIn("Canonical file: %s" % canon.name, CircuitEvent.objects.filter(name="route").first().message)

    def test_a_new_decision_replaces_the_trimmed_file_but_not_originals(self):
        first, p1 = self._upload_with_context()
        routes.accept(p1, "op@example.org", SNAP)
        old = CircuitRoute.objects.get().canonical
        second, p2 = self._upload_with_context("exf-1001 v2.kmz", "EXF-1001 reroute", seed=7)
        with self.captureOnCommitCallbacks(execute=True):
            routes.accept(p2, "op@example.org", SNAP)
        new = CircuitRoute.objects.get().canonical
        self.assertEqual(new.trimmed_from, second)
        self.assertFalse(RouteFile.objects.filter(id=old.id).exists())
        self.assertFalse(os.path.exists(os.path.join(self.routes_dir, old.sha256)))
        for rf in (first, second):
            self.assertTrue(os.path.exists(routes.file_path(rf)))

    def test_mark_none_drops_the_trimmed_file(self):
        original, p = self._upload_with_context()
        routes.accept(p, "op@example.org", SNAP)
        canon = CircuitRoute.objects.get().canonical
        with self.captureOnCommitCallbacks(execute=True):
            routes.mark_none(CIRCUIT, "op@example.org", "carrier wave")
        self.assertFalse(RouteFile.objects.filter(id=canon.id).exists())
        self.assertFalse(os.path.exists(os.path.join(self.routes_dir, canon.sha256)))
        self.assertTrue(RouteFile.objects.filter(id=original.id).exists())

    def test_a_trim_that_changes_the_route_is_not_kept(self):
        _original, p = self._upload_with_context()
        with mock.patch.object(routes.trim, "trim_checked", return_value=(None, {}, 400.0)):
            self.login(ADMIN)
            r = self.client.post("/admin/circuits/%d/route/accept/%d/" % (CIRCUIT, p.id), follow=True)
        self.assertContains(r, "no canonical file: the trimmed file mines to a different route (400 m off)")
        self.assertContains(r, "Accept again")
        route = CircuitRoute.objects.get()
        self.assertEqual((route.trust, route.canonical), ("as-built", None))
        self.assertEqual(RouteFile.objects.count(), 1)

    def test_mark_none(self):
        self.login(ADMIN)
        self.client.post("/admin/circuits/%d/route/none/" % CIRCUIT, {"note": "carrier wave, no file"})
        self.assertEqual(CircuitRoute.objects.get().trust, "none")
        self.assertContains(self.client.get("/admin/circuits/%d/route/" % CIRCUIT), "carrier wave, no file")

    def test_route_check(self):
        c = next(c for c in SNAP["circuits"] if c["id"] == CIRCUIT)

        def status():
            ctx = checks.Context(lldp={}, lldp_devices=set(), sflow_ports=set(), map_tokens=set(),
                                 routes=routes.summary())
            return next(r for r in checks.run(c, ctx) if r["check"] == "route")
        self.assertIn("No route on file", status()["message"])
        p = self.proposal()
        self.assertEqual((status()["status"], status()["message"]), ("warn", "1 proposal(s) waiting for review."))
        routes.accept(p, "op@example.org", SNAP)
        self.assertEqual(status()["status"], "pass")

    def test_circuits_page_shows_route_state(self):
        self.proposal()
        self.login(VOLUNTEER)
        r = self.client.get("/admin/circuits/?circuit=%d" % CIRCUIT)
        self.assertContains(r, "1 to review")
        self.assertContains(r, "Route map")
        self.assertNotContains(r, "Upload a route file")


class BasemapTests(RouteTestCase):
    """Street-level basemap tiles: public OSM data, but served by the portal to
    route viewers only, and never with tile coordinates in a log."""

    CHECK = "/admin/circuits/basemap/check/"

    def test_check_answers_nginx_auth_request_without_redirects(self):
        r = self.client.get(self.CHECK)
        self.assertEqual(r.status_code, 401)  # auth_request takes 2xx, 401 or 403 only
        self.login(PARTICIPANT)
        self.assertEqual(self.client.get(self.CHECK).status_code, 403)
        self.login(VOLUNTEER)
        r = self.client.get(self.CHECK)
        self.assertEqual((r.status_code, r["Cache-Control"]), (204, "no-store"))

    def _extract(self):
        root = os.path.join(self.tmp, "basemap")
        os.makedirs(os.path.join(root, "20261221", "14", "2621"))
        with open(os.path.join(root, "20261221", "14", "2621", "6333.mvt"), "wb") as f:
            f.write(b"\x1f\x8b tile")
        with open(os.path.join(root, "20261221", "tiles.json"), "w") as f:
            f.write('{"tilejson": "3.0.0"}')
        return root

    def test_dev_tiles_only_in_debug_and_only_tile_paths(self):
        root = self._extract()
        tile = "/admin/circuits/basemap/tiles/20261221/14/2621/6333.mvt"
        self.login(VOLUNTEER)
        with override_settings(CIRCUITS_BASEMAP_DEV_DIR=root, DEBUG=False):
            self.assertEqual(self.client.get(tile).status_code, 404)
        with override_settings(CIRCUITS_BASEMAP_DEV_DIR=root, DEBUG=True):
            r = self.client.get(tile)
            self.assertEqual((r.status_code, r["Content-Encoding"]), (200, "gzip"))
            self.assertEqual(b"".join(r.streaming_content), b"\x1f\x8b tile")
            for bad in ("20261221/../20261221/tiles.json", "20261221/14/2621/x.mvt", "latest/tiles.json",
                        "20261221/14/2621/6333.mvt.bak"):
                self.assertEqual(self.client.get("/admin/circuits/basemap/tiles/" + bad).status_code, 404, bad)
            self.login(PARTICIPANT)
            self.assertEqual(self.client.get(tile).status_code, 403)

    def test_route_page_offers_tiles_only_when_there_is_a_build(self):
        self.login(VOLUNTEER)
        page = "/admin/circuits/%d/route/" % CIRCUIT
        self.stored()
        routes.propose([CIRCUIT], SNAP)
        self.assertContains(self.client.get(page), 'data-tiles=""')
        with override_settings(CIRCUITS_BASEMAP_BUILD="20261221"):
            self.assertContains(self.client.get(page),
                                'data-tiles="/admin/circuits/basemap/tiles/20261221/tiles.json"')

    def test_nginx_serves_tiles_behind_the_check_and_without_an_access_log(self):
        conf = (pathlib.Path(settings.BASE_DIR).parent / "ansible" / "roles" / "ixp_portal" / "templates"
                / "nginx-portal.conf.j2").read_text()
        block = conf[conf.index("location /admin/circuits/basemap/tiles/"):]
        block = block[:block.index("\n    }\n")]
        for line in ("auth_request /admin/circuits/basemap/check/;", "access_log off;", 'Cache-Control "no-store"'):
            self.assertIn(line, block)
        check = conf[conf.index("location = /admin/circuits/basemap/check/"):]
        self.assertIn("internal;", check[:check.index("}")])


class VendoredAssetTests(TestCase):
    def test_vendored_files_reference_no_missing_source_maps(self):
        # collectstatic's manifest step (production storage) fails on a dangling map reference
        static = pathlib.Path(settings.BASE_DIR, "static")
        for f in static.rglob("vendor/*"):
            for ref in re.findall(r"sourceMappingURL=(\S+?)(?:\s|\*/|$)", f.read_text(errors="replace")):
                self.assertTrue((f.parent / ref).exists(), "%s points at missing %s" % (f, ref))
