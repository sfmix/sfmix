#!/usr/bin/env python3
"""Tier 2: coarsen an EXACT mined path (network-map/atlas_precise/, gitignored)
into a committable atlas file (portal/mapbuild/data/atlas/).

This is the one-way privacy gate: circuits/kmz.coarsen() smooths the exact NDA path and
resamples it onto a coarse grid, and circuits/kmz.public_fc() drops the carrier and
circuit id. It is the ONLY sanctioned way to derive a committed geometry from a
mined one. No input point appears in the output.

    # coarsen every mined path into the committed atlas:
    scripts/map_coarsen.py

    # one circuit:
    scripts/map_coarsen.py --cid FID-2023-0409
"""
import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "portal"))
from circuits import kmz as K  # noqa: E402  coarsening + committed format

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRECISE_DIR = os.path.join(ROOT, "network-map", "atlas_precise")
ATLAS_DIR = os.path.join(ROOT, "portal", "mapbuild", "data", "atlas")


def coarsen_fc(precise):
    c = precise["circuit"]
    return K.public_fc(c["netbox_ids"], c["a_site"], c["z_site"], c["status"],
                       [(f["properties"]["medium"], [(x[0], x[1]) for x in f["geometry"]["coordinates"]])
                        for f in precise["features"]])


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cid", action="append", help="limit to these circuit id(s)")
    ap.add_argument("--precise-dir", default=PRECISE_DIR)
    ap.add_argument("--atlas-dir", default=ATLAS_DIR)
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.precise_dir, "*.geojson")))
    if not files:
        sys.exit("no precise paths in %s (run map_kmz_mine.py first)" % args.precise_dir)
    os.makedirs(args.atlas_dir, exist_ok=True)
    n = 0
    for f in files:
        fc = json.load(open(f))
        cid = fc["circuit"]["circuit_id"]
        if args.cid and cid not in args.cid:
            continue
        coarse = coarsen_fc(fc)
        before = sum(len(ft["geometry"]["coordinates"]) for ft in fc["features"])
        after = sum(len(ft["geometry"]["coordinates"]) for ft in coarse["features"])
        out = os.path.join(args.atlas_dir, "%d.geojson" % coarse["circuit"]["netbox_ids"][0])
        with open(out, "w") as fh:
            json.dump(coarse, fh, indent=2)
            fh.write("\n")
        print("COARSENED %-22s %d -> %d pts -> %s" % (cid, before, after, out))
        n += 1
    print("\n%d atlas file(s) written (committable)." % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
