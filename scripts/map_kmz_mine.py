#!/usr/bin/env python3
"""Tier 1: mine an EXACT per-circuit cable path out of NDA provider KMZs, using
NetBox as the hint source, and write it to the GITIGNORED network-map/atlas_precise/.

NetBox now holds, per transport circuit: provider, and A/Z (+ any passive) site
buildings with lat/long + street address. Those are exactly the anchors needed to
(a) pick the right KMZ + the right objects inside it (provider maps often carry a
whole regional network for context), and (b) stitch fragmented segments into a
complete A->Z path. This tool turns those hints into an exact path; the separate
Tier-2 coarsener (map_coarsen.py) is the ONLY thing that may derive a committed,
published-safe geometry from it.

    # exact path for one circuit (writes network-map/atlas_precise/<CID>.geojson):
    scripts/map_kmz_mine.py --kmz-dir ~/Downloads/sfmix --cid FID-2023-0409

    # show NetBox geometry hints for all transport circuits (no KMZ needed):
    scripts/map_kmz_mine.py --hints

The mining itself lives in the portal (portal/circuits/mining.py), which runs
the same heuristics on uploaded files; this is its laptop front end.

Run only on a machine where the NDA KMZs live. The exact output is gitignored;
never commit network-map/atlas_precise/.  NetBox creds: SFMIX_OPERATOR_CONFIG_FILE
(yaml, like netbox_ix_lint.py) or NETBOX_API_ENDPOINT / NETBOX_API_TOKEN env.
"""
import argparse
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "portal"))
from circuits import kmz as K  # noqa: E402
from circuits import mining  # noqa: E402
from mapbuild.circuits import circuit_hints, get_netbox  # noqa: E402  shared with the map builder

PRECISE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "network-map", "atlas_precise",
)


def discover_kmz(kmz_dir):
    return sorted(glob.glob(os.path.join(kmz_dir, "**", "*.kmz"), recursive=True)
                  + glob.glob(os.path.join(kmz_dir, "**", "*.kml"), recursive=True))


def mine_circuit(hint, kmz_files):
    """(path, used_files, matched_by_path) for one circuit."""
    paths, by_path = mining.select_files(hint, kmz_files)
    if not paths:
        print("  ! no KMZ for %s (%s): wave or hand-draw?" % (hint["cid"], hint["provider_slug"]),
              file=sys.stderr)
        return None, [], False
    docs = []
    for f in paths:
        try:
            docs.append(mining.Doc(f, K.read_kml(f)))
        except Exception as e:
            print("  ! %s: %s" % (os.path.basename(f), e), file=sys.stderr)
    r = mining.mine(hint, docs)
    for n in r["notes"]:
        print("  · %s: %s" % (hint["cid"], n), file=sys.stderr)
    return r["path"], paths, by_path


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kmz-dir", default=os.path.expanduser("~/Downloads/sfmix"),
                    help="directory of NDA KMZ files (laptop only)")
    ap.add_argument("--cid", action="append", help="limit to these circuit id(s)")
    ap.add_argument("--hints", action="store_true",
                    help="print NetBox geometry hints and exit (no KMZ needed)")
    args = ap.parse_args()

    nb = get_netbox()
    hints = circuit_hints(nb, set(args.cid) if args.cid else None)

    if args.hints:
        for h in sorted(hints, key=lambda x: x["cid"]):
            print("%-22s %-16s %s(%s)->%s(%s)  match=%s" % (
                h["cid"], h["provider_slug"] or "-",
                h["a_site"], "geo" if h["a_coords"] else "NO-GEO",
                h["z_site"], "geo" if h["z_coords"] else "NO-GEO",
                ",".join(h["match"])))
        return 0

    kmz_files = discover_kmz(args.kmz_dir)
    print("found %d KMZ/KML under %s" % (len(kmz_files), args.kmz_dir), file=sys.stderr)
    os.makedirs(PRECISE_DIR, exist_ok=True)
    # one geometry per leased-fibre group; mine using any core's hint
    by_group = {}
    for h in hints:
        by_group.setdefault(h["geom_cid"], h)
    n = 0
    for geom_cid, h in sorted(by_group.items()):
        path, used, by_path = mine_circuit(h, kmz_files)
        if not path:
            print("SKIP %s (no path mined)" % geom_cid)
            continue
        fc = K.precise_fc(h, [[lon, lat] for lon, lat in path])
        safe = re.sub(r"[^A-Za-z0-9._-]", "-", geom_cid)  # FBDK/1721530/ZFS -> FBDK-1721530-ZFS
        out = os.path.join(PRECISE_DIR, "%s.geojson" % safe)
        json.dump(fc, open(out, "w"), indent=2)
        src = ("path-matched:" + ";".join(os.path.basename(f) for f in used)) if by_path \
            else ("same-provider across %d files" % len(used))
        da = K.meters_between(path[0], h["a_coords"])
        dz = K.meters_between(path[-1], h["z_coords"])
        warn = "  !! ENDPOINTS OFF A=%.0fm Z=%.0fm" % (da, dz) if (da > 1500 or dz > 1500) else ""
        print("MINED %-22s %d pts exact -> %s  [%s]%s"
              % (geom_cid, len(path), os.path.basename(out), src, warn))
        n += 1
    print("\n%d exact path(s) written to %s. Next: map_coarsen.py -> committed atlas." % (n, PRECISE_DIR))
    return 0


if __name__ == "__main__":
    sys.exit(main())
