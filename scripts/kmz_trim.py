#!/usr/bin/env python3
"""Trim NDA carrier KMZs to one file per circuit, ready to upload to the portal
(design doc 020, "Route files").

For each circuit (one per leased-fibre group), mine its route from the carrier
files the way the portal does (portal/circuits/mining.py), then keep only the
carrier's lines along that route and its points at the two sites
(portal/circuits/trim.py). Each output is re-mined and must give back the same
route, or it is not written.

    scripts/kmz_trim.py --kmz-dir ~/Downloads/sfmix --out ~/Downloads/sfmix/trimmed
    scripts/kmz_trim.py --kmz-dir ~/Downloads/sfmix --out /tmp/t --cid FID-2025-0742

Run only on a machine where the NDA KMZs live, and keep --out outside the repo:
the trimmed files are still the carrier's data. Prints names and distances,
never coordinates. NetBox creds: SFMIX_OPERATOR_CONFIG_FILE or
NETBOX_API_ENDPOINT / NETBOX_API_TOKEN.
"""
import argparse
import datetime
import glob
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "portal"))
from circuits import kmz as K  # noqa: E402
from circuits import mining, trim  # noqa: E402
from mapbuild.circuits import circuit_hints, get_netbox  # noqa: E402

SAME_ROUTE_M = 30  # a re-mined route must stay this close to the original


def _length_km(path):
    return sum(K.meters_between(path[i], path[i + 1]) for i in range(len(path) - 1)) / 1000


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kmz-dir", required=True, help="directory of NDA carrier KMZs (searched recursively)")
    ap.add_argument("--out", required=True, help="where to write trimmed KMZs (outside the repo)")
    ap.add_argument("--cid", action="append", help="limit to these circuit ids")
    args = ap.parse_args()

    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = os.path.abspath(os.path.expanduser(args.out))
    if out == repo or out.startswith(repo + os.sep):
        sys.exit("--out must be outside the repository: trimmed files are still NDA data")
    os.makedirs(out, mode=0o700, exist_ok=True)

    kdir = os.path.expanduser(args.kmz_dir)
    files = sorted(glob.glob(os.path.join(kdir, "**", "*.km[zl]"), recursive=True))
    files = [f for f in files if not os.path.abspath(f).startswith(out + os.sep)]
    print("%d carrier files under %s" % (len(files), kdir), file=sys.stderr)

    hints = circuit_hints(get_netbox(), set(args.cid) if args.cid else None)
    groups = {}
    for h in hints:
        groups.setdefault(h["geom_cid"], []).append(h)
    today = datetime.date.today().isoformat()
    written = 0
    for geom_cid, members in sorted(groups.items()):
        h = members[0]
        paths, by_path = mining.select_files(h, files)
        if not paths:
            print("\n%s: no carrier file (a wave, or draw by hand)" % geom_cid)
            continue
        label = {f: "%s (sha256 %s)" % (os.path.basename(f), _sha(f)[:16]) for f in paths}
        docs = [(label[f], K.read_kml(f)) for f in paths]
        r = mining.mine(h, [mining.Doc(f, kml) for f, kml in docs])
        if not r["path"]:
            print("\n%s: nothing mined: %s" % (geom_cid, "; ".join(r["notes"])))
            continue
        ids = sorted({i for m in members for i in m["netbox_ids"]})
        title = "%s %s to %s" % (geom_cid, h["a_site"], h["z_site"])
        kml, rep = trim.trim(
            docs, r["path"], h["a_coords"], h["z_coords"], title,
            "Route of %s, trimmed from the carrier's file(s) on %s. Kept: the carrier's lines along this "
            "route and its points at the two sites; every vertex is the carrier's own. Carrier data under "
            "NDA: SFMIX operators only." % (", ".join(sorted(m["cid"] for m in members)), today))
        used = [f for f in paths if label[f] in rep["files"]]
        r2 = mining.mine(h, [mining.Doc("trimmed", kml)])
        drift = trim.hausdorff_m(r["path"], r2["path"]) if r2["path"] else None
        ok = drift is not None and drift <= SAME_ROUTE_M
        size_in = sum(os.path.getsize(f) for f in used)
        print("\n%s  %s->%s  netbox ids %s  [%s, %.1f km]" % (
            geom_cid, h["a_site"], h["z_site"], ",".join(map(str, ids)), r["method"], _length_km(r["path"])))
        for f in used:
            print("  from %s" % os.path.relpath(f, kdir))
        for fname, name, m in rep["lines"]:
            print("    line  %-55.55s %6.2f km" % (name or "(unnamed)", m / 1000))
        for fname, name in rep["points"]:
            print("    point %s" % (name or "(unnamed)"))
        print("    dropped %d placemark(s); re-mined: %s, %s" % (
            rep["dropped"], r2["method"] or "nothing",
            "same route (within %.0f m)" % drift if ok else "DIFFERENT (%s m)" % (
                "%.0f" % drift if drift is not None else "-")))
        if not ok:
            print("    NOT WRITTEN: the trimmed file does not give back the route")
            continue
        data = trim.kmz_bytes(kml)
        name = "%s.kmz" % re.sub(r"[^A-Za-z0-9._-]+", "-", geom_cid).strip("-")
        dest = os.path.join(out, name)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        print("    -> %s (%.0f KB, from %.0f KB)" % (name, len(data) / 1024, size_in / 1024))
        written += 1
    print("\n%d trimmed file(s) in %s" % (written, out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
