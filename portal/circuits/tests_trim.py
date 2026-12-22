"""Trimming a carrier file to one circuit. Synthetic routes only: never real
carrier geometry in tests or fixtures (doc 020)."""
import zipfile
import io

from django.test import SimpleTestCase

from . import kmz as K
from . import mining, routes, trim
from .tests_kmz import POP_A, POP_Z, _line, hint

KML_HEAD = ('<?xml version="1.0" encoding="UTF-8"?><kml xmlns="http://www.opengis.net/kml/2.2" '
            'xmlns:gx="http://www.google.com/kml/ext/2.2">')


def coords(pts, alt="0"):
    return " ".join("%.6f,%.6f,%s" % (p[0], p[1], alt) for p in pts)


def line_pm(name, pts, style="#lineMap", desc=""):
    return ("<Placemark><name>%s</name><description>%s</description><styleUrl>%s</styleUrl>"
            "<LineString><tessellate>1</tessellate><coordinates>%s</coordinates></LineString></Placemark>"
            % (name, desc, style, coords(pts)))


def point_pm(name, p):
    return ("<Placemark><name>%s</name><styleUrl>#pin</styleUrl><Point><coordinates>%s</coordinates>"
            "</Point></Placemark>" % (name, coords([p])))


STYLES = ('<Style id="lineN"><LineStyle><color>ff0000ff</color></LineStyle></Style>'
          '<Style id="lineH"><LineStyle><color>ff00ffff</color></LineStyle></Style>'
          '<StyleMap id="lineMap"><Pair><key>normal</key><styleUrl>#lineN</styleUrl></Pair>'
          '<Pair><key>highlight</key><styleUrl>#lineH</styleUrl></Pair></StyleMap>'
          '<Style id="pin"><IconStyle><scale>1</scale></IconStyle></Style>'
          '<Style id="unused"><LineStyle><color>ff00ff00</color></LineStyle></Style>')
LEGEND = ("<ScreenOverlay><name>Legend</name><Icon><href>files/legend.png</href></Icon></ScreenOverlay>")

SERVICE = _line(POP_A, POP_Z, n=30, seed=3)
FAR = [(-122.10, 37.40), (-122.05, 37.42), (-122.00, 37.45)]


def doc(body, name="Example carrier"):
    return KML_HEAD + "<Document><name>%s</name>%s%s%s</Document></kml>" % (name, STYLES, LEGEND, body)


def run(docs, path=SERVICE):
    return trim.trim(docs, path, POP_A, POP_Z, "EXF-9001 pop1 to pop2", "Test route.")


class TrimTests(SimpleTestCase):
    def test_keeps_the_route_and_its_sites_only(self):
        body = (line_pm("EXF-9001 service", SERVICE, desc="Fiber count 2")
                + line_pm("Someone else's ring", FAR)
                + line_pm("Proposed spur", _line((-122.30, 37.75), (-122.25, 37.78), seed=4))
                + point_pm("Building A", (POP_A[0] + 0.0003, POP_A[1]))
                + point_pm("Building Z", POP_Z)
                + point_pm("Faraway POP", FAR[1]))
        kml, rep = run([("carrier.kmz", doc(body))])
        self.assertEqual([n for _f, n, _m in rep["lines"]], ["EXF-9001 service"])
        self.assertEqual(sorted(n for _f, n in rep["points"]), ["Building A", "Building Z"])
        self.assertEqual(rep["dropped"], 3)
        self.assertNotIn("ScreenOverlay", kml)
        self.assertNotIn("Someone else", kml)
        self.assertIn("Fiber count 2", kml)  # the carrier's own description stays
        self.assertIn("Sources: carrier.kmz.", kml)
        # Every kept vertex is written exactly as the carrier wrote it.
        self.assertIn(coords(SERVICE), kml)

    def test_it_mines_back_to_the_same_route(self):
        body = line_pm("EXF-9001 service", SERVICE) + line_pm("Other", FAR)
        kml, _rep = run([("carrier.kmz", doc(body))])
        r = mining.mine(hint(), [mining.Doc("trimmed", kml)])
        self.assertEqual(r["method"], "named")
        self.assertLess(trim.hausdorff_m(SERVICE, r["path"]), 1)

    def test_only_the_styles_it_uses(self):
        kml, _rep = run([("carrier.kmz", doc(line_pm("EXF-9001", SERVICE) + point_pm("A", POP_A)))])
        for sid in ("lineMap", "lineN", "lineH", "pin"):
            self.assertIn('id="%s"' % sid, kml)
        self.assertNotIn('id="unused"', kml)

    def test_a_copy_in_a_second_file_is_kept_once(self):
        d = doc(line_pm("EXF-9001 service", SERVICE))
        _kml, rep = run([("newer.kmz", d), ("older.kmz", d)])
        self.assertEqual(len(rep["lines"]), 1)
        self.assertEqual(rep["files"], ["newer.kmz"])

    def test_a_cable_sharing_part_of_the_street_is_dropped(self):
        # Runs with the route for its first third, then turns away.
        third = SERVICE[:11]
        parallel = [(lon + 0.00005, lat) for lon, lat in third] + [(-122.30, 37.70), (-122.28, 37.72)]
        body = line_pm("Neighbour's cable", parallel) + line_pm("EXF-9001 service", SERVICE)
        _kml, rep = run([("carrier.kmz", doc(body))])
        self.assertEqual([n for _f, n, _m in rep["lines"]], ["EXF-9001 service"])

    def test_a_network_line_is_clipped_to_the_stretch_used(self):
        # A long network line that runs past both sites: keep only the middle.
        before = [(POP_A[0] - 0.02 * i, POP_A[1] + 0.015 * i) for i in (3, 2, 1)]
        after = [(POP_Z[0] + 0.02 * i, POP_Z[1] - 0.015 * i) for i in (1, 2, 3)]
        network = before + SERVICE + after
        kml, rep = run([("network.kmz", doc(line_pm("Trunk", network)))])
        self.assertEqual(len(rep["lines"]), 1)
        self.assertIn(coords(SERVICE), kml)
        for p in before + after:
            self.assertNotIn("%.6f,%.6f" % p, kml)

    def test_pieces_of_one_service_are_all_kept(self):
        # A service drawn in pieces that double back (into a building and out)
        # keeps every piece, even where they overlap.
        spur = SERVICE[10:14]
        mg = ("<Placemark><name></name><styleUrl>#lineMap</styleUrl><MultiGeometry>"
              + "".join("<LineString><coordinates>%s</coordinates></LineString>" % coords(p)
                        for p in (SERVICE[:15], list(reversed(spur)), SERVICE[14:]))
              + "</MultiGeometry></Placemark>")
        kml, rep = run([("service.kmz", doc(mg))], path=K.chain_segments([SERVICE[:15], spur, SERVICE[14:]]))
        self.assertEqual(len(rep["lines"]), 3)
        self.assertEqual(kml.count("<LineString>"), 3)

    def test_folders_survive_so_built_fiber_stays_built(self):
        body = ("<Folder><name>CONSTRUCTION COMPLETE</name><Folder><name>Underground</name>%s</Folder></Folder>"
                "<Folder><name>IN PROGRESS</name>%s</Folder>" % (
                    line_pm("Trunk", SERVICE), line_pm("Future", FAR)))
        kml, _rep = run([("network.kmz", doc(body))])
        segs, _pts = K.parse_folders(kml)
        self.assertEqual([(m, b) for _p, m, b in segs], [("underground", True)])
        self.assertNotIn("IN PROGRESS", kml)

    def test_the_site_point_is_the_building_the_route_ends_at(self):
        # Two of the carrier's buildings on one campus, both near the site.
        end = SERVICE[0]
        body = (line_pm("EXF-9001", SERVICE) + point_pm("Building 9", (POP_A[0] - 0.0015, POP_A[1]))
                + point_pm("Building 5", (end[0] + 0.0002, end[1])))
        _kml, rep = run([("carrier.kmz", doc(body))])
        self.assertEqual([n for _f, n in rep["points"]], ["Building 5"])

    def test_undeclared_prefixes_parse(self):
        kml = doc(line_pm("EXF-9001", SERVICE)).replace(
            "<Document>", '<Document xsi:schemaLocation="http://www.opengis.net/kml/2.2 x">', 1)
        out, rep = run([("zayo.kmz", kml)])
        self.assertEqual(len(rep["lines"]), 1)
        self.assertIn("<kml xmlns=", out)

    def test_refuses_entities(self):
        bad = '<?xml version="1.0"?><!DOCTYPE kml [<!ENTITY x "y">]><kml><Document/></kml>'
        with self.assertRaises(ValueError):
            trim.parse(bad)

    def test_output_is_a_valid_route_file_with_stable_bytes(self):
        kml, _rep = run([("carrier.kmz", doc(line_pm("EXF-9001", SERVICE)))])
        data = trim.kmz_bytes(kml)
        self.assertEqual(data, trim.kmz_bytes(kml))
        self.assertEqual(zipfile.ZipFile(io.BytesIO(data)).namelist(), ["doc.kml"])
        _kml, warnings = routes.validate(data)
        self.assertEqual(warnings, [])
