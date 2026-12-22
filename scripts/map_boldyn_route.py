#!/usr/bin/env python3
"""Chain a Boldyn BART-right-of-way path into a coarsened cable-atlas GeoJSON.

Boldyn's fiber rides BART (and other) rights-of-way, so their KMZ is not one path
per circuit — it's a network of segments named by BART line (RTE100xxx /
"BART R-Line") plus short "Lateral to <DC>" spurs and datacenter Points. A given
SFMIX circuit is the *chain of segments* between two datacenters. This tool:

  1. builds a graph from every segment vertex (snapped to a ~20 m grid, so
     segments that touch share a node) and stitches near-miss nodes (<=STITCH m)
     to bridge laterals that join a line mid-span;
  2. Dijkstra-routes between the graph nodes nearest the two datacenters;
  3. coarsens the chained polyline and emits the committed atlas format
     (circuits/kmz.public_fc).

The KMZ is NDA; only the coarsened output is committable.

Usage:
  scripts/map_boldyn_route.py "Customer Facing Boldyn Fiber Network 11.13.25.kmz" \
      --a-site fmt01 --z-site sjc02 --netbox-ids 123,124 \
      > portal/mapbuild/data/atlas/123.geojson

  # list the datacenter Points in the KMZ (to pick --a-name/--z-name):
  scripts/map_boldyn_route.py "…Boldyn….kmz" --list
"""
import argparse
import json
import os
import sys

import map_trace_path as mtp  # SITE_COORDS (same scripts/ dir)

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "portal"))
from circuits import kmz as K  # noqa: E402  parsing, graph routing, coarsening (one copy)

SITE_DC_NAME = {
    "sfo01": "365 Main", "sfo02": "200 Paul", "fmt01": "48233 Warm Springs",
    "sjc02": "55 South Market", "scl05": "2805 Lafayette", "sjc01": "11 Great Oaks",
    "scl04": "3223 Kenneth", "scl01": "2807",  # best-effort
}
# Fallback: route by the real site coordinate (nearest graph node) when the DC
# has no matching named Point in the KMZ. Same public coords as map_trace_path.
SITE_COORDS = mtp.SITE_COORDS


def resolve_dc(points, site, name):
    """Find the datacenter coord: explicit --a-name/--z-name substring, else the
    site code's known Boldyn DC-Point name, else the site's real coordinate."""
    key = (name or SITE_DC_NAME.get(site, "")).lower()
    if key:
        if key in points:
            return points[key]
        for nm, c in points.items():  # substring match
            if key in nm:
                return c
    return SITE_COORDS.get(site)  # fall back to routing by the site coordinate


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("kmz")
    ap.add_argument("--list", action="store_true", help="list datacenter Points and exit")
    ap.add_argument("--a-site", default="")
    ap.add_argument("--z-site", default="")
    ap.add_argument("--a-name", help="datacenter Point name (substring) if not derivable from --a-site")
    ap.add_argument("--z-name", help="datacenter Point name (substring)")
    ap.add_argument("--netbox-ids", default="0",
                    help="comma-separated NetBox circuit id(s) this route belongs to")
    ap.add_argument("--status", default="active", choices=["active", "retired"])
    ap.add_argument("--stitch", type=float, help="override stitch distance in metres "
                    "(raise for dense DC clusters whose ring fragments are far apart)")
    ap.add_argument("--grid", type=float, help="override vertex-snap grid in degrees")
    args = ap.parse_args()
    kml = K.read_kml(args.kmz)
    segments, points = K.parse_folders(kml)

    if args.list:
        for nm in sorted(points):
            print("  %-28s %s" % (nm, points[nm]))
        return 0

    a = resolve_dc(points, args.a_site, args.a_name)
    z = resolve_dc(points, args.z_site, args.z_name)
    if not a or not z:
        sys.exit("could not resolve endpoints; use --list then --a-name/--z-name")

    node_xy, adj, emeta = K.build_graph(segments, grid_deg=args.grid or K.GRAPH_GRID_DEG,
                                        stitch_m=args.stitch or K.STITCH_M)
    sa, da = K.nearest_node(node_xy, a)
    sz, dz = K.nearest_node(node_xy, z)
    print("nearest-node offsets: a=%.0fm z=%.0fm" % (da, dz), file=sys.stderr)
    path, cost = K.dijkstra(adj, sa, sz)
    if not path:
        sys.exit("no BART-corridor path between endpoints (disconnected in this KMZ); "
                 "try a different Boldyn KMZ or a larger --stitch")

    # walk the path edges, grouping consecutive same-medium runs into segments,
    # bracketed by the short connectors from the datacenter points to the graph
    verts = [a, node_xy[sa]]
    edge_medium = ["underground"]  # a -> first graph node connector
    real_m = 0.0
    for i in range(len(path) - 1):
        e = emeta.get((path[i], path[i + 1]), {})
        verts.append(node_xy[path[i + 1]])
        edge_medium.append(e.get("medium", "underground"))
        real_m += e.get("m", 0.0)
    verts.append(z)
    edge_medium.append(edge_medium[-1])  # last graph node -> z connector

    straight = K.meters(a, z)
    print("routed %.1f km over %d hops (straight %.1f km)"
          % (real_m / 1000, len(path), straight / 1000), file=sys.stderr)

    features = []
    run_start = 0
    for i in range(1, len(edge_medium) + 1):
        if i == len(edge_medium) or edge_medium[i] != edge_medium[run_start]:
            features.append((edge_medium[run_start], verts[run_start:i + 1]))
            run_start = i
    fc = K.public_fc([int(i) for i in args.netbox_ids.split(",")], args.a_site, args.z_site,
                     args.status, features)
    print(json.dumps(fc, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
