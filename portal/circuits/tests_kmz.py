"""KMZ parsing, coarsening and route mining. Synthetic routes only: never real
carrier geometry in tests or fixtures (doc 020)."""
import io
import random
import zipfile

from django.test import SimpleTestCase

from . import kmz as K
from . import mining

# Two made-up buildings about 6 km apart, and a made-up carrier file between them.
POP_A = (-122.40, 37.70)
POP_Z = (-122.34, 37.66)


def _line(a, b, n=20, wiggle=0.0005, seed=1):
    rng = random.Random(seed)
    return [(a[0] + (b[0] - a[0]) * i / n + (rng.uniform(-wiggle, wiggle) if 0 < i < n else 0),
             a[1] + (b[1] - a[1]) * i / n + (rng.uniform(-wiggle, wiggle) if 0 < i < n else 0))
            for i in range(n + 1)]


def kml_doc(lines, folders=None):
    """A KML string: lines = [(name, [(lon, lat), ...])]; folders wrap them by name."""
    def pm(name, pts):
        coords = " ".join("%.6f,%.6f,0" % p for p in pts)
        return ("<Placemark><name>%s</name><LineString><coordinates>%s</coordinates>"
                "</LineString></Placemark>" % (name, coords))
    body = "".join(pm(n, p) for n, p in lines)
    if folders:
        body = "".join("<Folder><name>%s</name>%s</Folder>" % (f, pm(n, p))
                       for f, (n, p) in zip(folders, lines))
    return ('<?xml version="1.0" encoding="UTF-8"?><kml xmlns="http://www.opengis.net/kml/2.2">'
            "<Document>%s</Document></kml>" % body)


def kmz_bytes(kml):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("doc.kml", kml)
    return buf.getvalue()


def hint(**kw):
    h = {"cid": "EXF-9001", "provider_slug": "example-fiber", "a_site": "pop1", "z_site": "pop2",
         "a_coords": POP_A, "z_coords": POP_Z, "match": ["EXF-9001"]}
    h.update(kw)
    return h


class CoarsenTests(SimpleTestCase):
    def setUp(self):
        rng = random.Random(1)
        self.route = [(-122.3997, 37.7003)]
        for _ in range(300):
            lon, lat = self.route[-1]
            self.route.append((lon + rng.uniform(-0.0005, 0.002), lat - rng.uniform(-0.0005, 0.0015)))

    def test_output_is_sparse_and_on_the_grid(self):
        out = K.coarsen(self.route)
        self.assertGreater(len(out), 10)
        self.assertLess(len(out), len(self.route) / 3)
        for p in out:
            for v in p:
                self.assertAlmostEqual(v / K.GRID_DEG, round(v / K.GRID_DEG), places=6)

    def test_no_input_point_survives(self):
        kept = {(round(x, 4), round(y, 4)) for x, y in self.route} & {tuple(p) for p in K.coarsen(self.route)}
        self.assertEqual(kept, set())

    def test_still_follows_the_corridor(self):
        for p in K.coarsen(self.route):
            self.assertLess(min(K.meters_between(p, q) for q in self.route), 500)

    def test_public_form_drops_everything_else(self):
        fc = K.public_fc([7, 3], "aaa01", "bbb01", "active", [("underground", self.route)])
        self.assertEqual(fc["circuit"], {"netbox_ids": [3, 7], "a_site": "aaa01",
                                         "z_site": "bbb01", "status": "active"})

    def test_short_route(self):
        self.assertGreaterEqual(len(K.coarsen([(-122.0, 37.4), (-121.99, 37.4)])), 2)


class ReadTests(SimpleTestCase):
    def test_kmz_and_kml(self):
        kml = kml_doc([("a", _line(POP_A, POP_Z))])
        self.assertEqual(K.kml_from_bytes(kmz_bytes(kml)), kml)
        self.assertEqual(K.kml_from_bytes(kml.encode()), kml)
        self.assertEqual(len(K.linestrings(kml)), 1)

    def test_kmz_without_kml(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("readme.txt", "hi")
        with self.assertRaisesRegex(ValueError, "no .kml"):
            K.kml_from_bytes(buf.getvalue())

    def test_folders(self):
        kml = kml_doc([("x", _line(POP_A, POP_Z)), ("y", _line(POP_Z, (-122.30, 37.62)))],
                      folders=["CONSTRUCTION COMPLETE - Aerial", "IN PROGRESS"])
        segs, _pts = K.parse_folders(kml)
        self.assertEqual([(m, b) for _p, m, b in segs], [("aerial", True), ("underground", False)])


class MiningTests(SimpleTestCase):
    def test_named_line_wins(self):
        decoy = _line((-122.45, 37.75), (-122.42, 37.72), seed=2)
        doc = mining.Doc("big.kmz", kml_doc([("other route", decoy), ("EXF-9001 lit", _line(POP_A, POP_Z))]))
        r = mining.mine(hint(provider_slug="big_fiber"), [doc])
        self.assertEqual(r["method"], "named")
        self.assertLess(r["a_gap_m"], 50)
        self.assertLess(r["z_gap_m"], 50)

    def test_fragments_are_chained_and_oriented(self):
        full = _line(POP_A, POP_Z, n=30)
        parts = [full[20:], full[:11][::-1], full[10:21]]  # out of order, one reversed
        doc = mining.Doc("zayo.kmz", kml_doc([("p%d" % i, p) for i, p in enumerate(parts)]))
        r = mining.mine(hint(provider_slug="zayo"), [doc])
        self.assertEqual(r["method"], "merged")
        self.assertEqual(r["path"][0], full[0])
        self.assertEqual(r["path"][-1], full[-1])

    def test_graph_route_through_a_waypoint(self):
        mid = (-122.37, 37.71)
        doc = mining.Doc("net.kmz", kml_doc([("leg 1", _line(POP_A, mid, wiggle=0)),
                                             ("leg 2", _line(mid, POP_Z, wiggle=0))]))
        r = mining.mine(hint(provider_slug="no-profile-carrier"), [doc])
        self.assertEqual(r["method"], "graph")
        self.assertTrue(any("routed over" in n for n in r["notes"]))

    def test_nothing_fits(self):
        far = _line((-122.10, 37.40), (-122.05, 37.35))
        r = mining.mine(hint(), [mining.Doc("x.kmz", kml_doc([("far", far)]))])
        self.assertIsNone(r["path"])
        self.assertTrue(r["notes"])

    def test_needs_site_coordinates(self):
        r = mining.mine(hint(z_coords=None), [mining.Doc("x.kmz", kml_doc([("a", _line(POP_A, POP_Z))]))])
        self.assertIsNone(r["path"])
        self.assertIn("no coordinates", r["notes"][0])

    def test_notes_never_hold_coordinates(self):
        far = _line((-122.10, 37.40), (-122.05, 37.35))
        r = mining.mine(hint(), [mining.Doc("x.kmz", kml_doc([("far", far)]))])
        self.assertNotRegex(" ".join(r["notes"]), r"-?1\d\d\.\d{3}|3\d\.\d{3}")

    def test_select_files_from_a_folder(self):
        paths = ["/k/Zayo/EXF-9001/route.kmz", "/k/Zayo/other.kmz", "/k/Zayo/external sales map.kmz"]
        self.assertEqual(mining.select_files(hint(provider_slug="zayo"), paths), ([paths[0]], True))
        self.assertEqual(mining.select_files(hint(provider_slug="zayo", match=["NOPE-1"]), paths),
                         ([paths[0], paths[1]], False))
