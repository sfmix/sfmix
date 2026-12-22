#!/usr/bin/env python3
"""Turn an NDA'd provider KMZ into a committable, COARSENED cable-atlas GeoJSON.

The provider KMZ files are shared under NDA and must never enter the repo, nor
may their exact path points be revealed. This tool reads a local KMZ and emits a
deliberately generalized approximation (circuits/kmz.coarsen), so the committed shape
reads as "roughly this corridor", not the engineering route. Run it only on a
laptop where the KMZ lives; commit only the output, under portal/mapbuild/data/atlas/.

Usage:
  # See the LineString placemarks in a KMZ (multi-route master files have many):
  scripts/map_trace_path.py "Some Provider Map.kmz" --list

  # Convert one route to an atlas file:
  scripts/map_trace_path.py "Some.kmz" --placemark "A to B" \
      --netbox-ids 123 --a-site sfo02 --z-site fmt01 \
      > portal/mapbuild/data/atlas/123.geojson

If --placemark is omitted and the KMZ has exactly one LineString, that one is
used; otherwise the longest is used and a note is printed to stderr.

See network-map/README.md for the atlas format and the hand-draw workflow for
circuits that have no KMZ (Hurricane Electric, Digital Realty).
"""
import argparse
import math
import re
import os
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "portal"))
from circuits import kmz as K  # noqa: E402  coarsening + committed format

# Public site coordinates (lon, lat) — for orienting merged paths A->Z. Same values as NetBox site lat/lon.
SITE_COORDS = {
    "sfo01": (-122.390168, 37.788971), "sfo02": (-122.398125, 37.723214),
    "fmt01": (-121.920111, 37.471810), "sjc01": (-121.782426, 37.242351),
    "sjc02": (-121.891649, 37.334147), "scl01": (-121.978378, 37.393803),
    "scl02": (-121.970597, 37.376301), "scl04": (-121.955940, 37.378800),
    "scl05": (-121.947955, 37.372597),
}


def _dist(a, b):
    return math.hypot(a[0] - b[0], a[1] - b[1])


def chain_segments(segs):
    """Greedily order+orient LineString segments into one connected path by
    joining nearest endpoints. Grows from BOTH ends of the path, so the starting
    segment can be a middle piece — extending only the tail (as a naive chain does)
    folds the route back on itself when the KMZ lists segments out of path order
    (e.g. [middle, spur, start] -> a big back-and-forth loop). Approximate but
    connected — fine for a coarsened atlas."""
    segs = [s[:] for s in segs if len(s) >= 2]
    if not segs:
        return []
    path = segs.pop(0)
    while segs:
        head, tail = path[0], path[-1]
        best = None  # (dist, index, where, oriented_segment)
        for i, s in enumerate(segs):
            for d, where, seg in (
                (_dist(tail, s[0]), "tail", s),          # append, seg start meets tail
                (_dist(tail, s[-1]), "tail", s[::-1]),   # append reversed
                (_dist(head, s[-1]), "head", s),         # prepend, seg end meets head
                (_dist(head, s[0]), "head", s[::-1]),    # prepend reversed
            ):
                if best is None or d < best[0]:
                    best = (d, i, where, seg)
        _, i, where, seg = best
        segs.pop(i)
        path = (path + seg) if where == "tail" else (seg + path)
    return path


def read_kml(path):
    if path.lower().endswith(".kmz"):
        with zipfile.ZipFile(path) as z:
            name = next((n for n in z.namelist() if n.lower().endswith(".kml")), None)
            if not name:
                sys.exit("no .kml inside %s" % path)
            return z.read(name).decode("utf-8", "replace")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


_PM_RE = re.compile(r"<Placemark\b.*?</Placemark>", re.S | re.I)
_NAME_RE = re.compile(r"<name>(.*?)</name>", re.S | re.I)
_LS_RE = re.compile(r"<LineString\b.*?</LineString>", re.S | re.I)
_COORD_RE = re.compile(r"<coordinates>(.*?)</coordinates>", re.S | re.I)


def _parse_coords(text):
    pts = []
    for tok in text.split():
        parts = tok.split(",")
        if len(parts) >= 2:
            try:
                pts.append((float(parts[0]), float(parts[1])))
            except ValueError:
                pass
    return pts


def linestrings(kml):
    """Return [(name, [(lon,lat), ...]), ...] for every LineString placemark.

    Regex-based, not XML — these provider KMLs use undeclared namespace prefixes
    that a strict parser rejects.
    """
    out = []
    for pm in _PM_RE.findall(kml):
        m = _NAME_RE.search(pm)
        name = re.sub(r"<.*?>", "", m.group(1)).strip() if m else "(unnamed)"
        for ls in _LS_RE.findall(pm):
            cm = _COORD_RE.search(ls)
            if not cm:
                continue
            pts = _parse_coords(cm.group(1))
            if len(pts) >= 2:
                out.append((name, pts))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("kmz")
    ap.add_argument("--list", action="store_true", help="list LineString placemarks and exit")
    ap.add_argument("--placemark", help="name (substring, case-insensitive) of the route to use")
    ap.add_argument("--merge", action="store_true",
                    help="concatenate ALL LineStrings into one path (single-circuit KMZs)")
    ap.add_argument("--netbox-ids", default="0",
                    help="comma-separated NetBox circuit id(s) this route belongs to")
    ap.add_argument("--a-site", default="")
    ap.add_argument("--z-site", default="")
    ap.add_argument("--status", default="active", choices=["active", "retired"])
    ap.add_argument("--medium", default="underground",
                    help="default medium for the single emitted segment; split/tag by hand after")
    args = ap.parse_args()

    lss = linestrings(read_kml(args.kmz))
    if not lss:
        sys.exit("no LineStrings found in %s" % args.kmz)

    if args.list:
        for i, (name, pts) in enumerate(lss):
            print("%2d  %-48s %d pts" % (i, name[:48], len(pts)))
        return 0

    if args.merge:
        segs = [p for _, p in lss]
        pts = chain_segments(segs)
        print("merged %d segments into one path (%d pts)" % (len(segs), len(pts)), file=sys.stderr)
    elif args.placemark:
        q = args.placemark.lower()
        cand = [(n, p) for n, p in lss if q in n.lower()]
        if not cand:
            sys.exit("no placemark matching %r; use --list" % args.placemark)
        if len(cand) > 1:
            print("warning: %d placemarks match %r; using the longest"
                  % (len(cand), args.placemark), file=sys.stderr)
        name, pts = max(cand, key=lambda np: len(np[1]))
    elif len(lss) == 1:
        name, pts = lss[0]
    else:
        name, pts = max(lss, key=lambda np: len(np[1]))
        print("note: %d LineStrings; using the longest. Use --merge, or --list/--placemark."
              % len(lss), file=sys.stderr)

    # orient A->Z using site coords (nearest end to the a-site becomes the start)
    a_ll = SITE_COORDS.get(args.a_site)
    if a_ll and _dist(pts[0], a_ll) > _dist(pts[-1], a_ll):
        pts = pts[::-1]

    fc = K.public_fc([int(i) for i in args.netbox_ids.split(",")], args.a_site, args.z_site,
                     args.status, [(args.medium, pts)])
    coords = fc["features"][0]["geometry"]["coordinates"]
    print("kept %d points after coarsening" % len(coords), file=sys.stderr)

    import json
    print(json.dumps(fc, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
