"""KMZ reading and route geometry (design doc 020, "Route files").

Carrier route files are under NDA. This module only parses and computes; it
stores nothing. The portal's route store (circuits/routes.py) and the laptop
atlas scripts both use it, so there is one copy:

  portal        upload -> circuits/mining.py proposes each circuit's exact path
  scripts/map_kmz_mine.py   the same mining over a laptop folder of KMZs
  scripts/kmz_trim.py       a laptop folder of carrier KMZs -> one trimmed KMZ per
                            circuit to upload (circuits/trim.py; still NDA data)
                            -> network-map/atlas_precise/ (GITIGNORED)
  scripts/map_coarsen.py    exact path -> COARSENED atlas
                            (portal/mapbuild/data/atlas/<NetBox id>.geojson, committed)
  portal/mapbuild           the map builder reads the coarse atlas by NetBox circuit id

Nothing here reveals NDA data on its own; the coarsening in `coarsen()` is the
one-way privacy gate and must be the only path from an exact point to a
committed one. Regex-based KML parsing (not XML): provider KMLs use undeclared
namespace prefixes that a strict parser rejects.
"""
import heapq
import io
import math
import re
import xml.etree.ElementTree as ET
import zipfile

# Coarsening (Tier 2). Only `coarsen()` may be used to derive committed geometry.
SMOOTH_M = 600     # moving-average window: rounds off individual turns
SPACING_M = 800    # distance between published points
GRID_DEG = 0.002   # published points are corners of this grid (~175 x 220 m)

# ---------------------------------------------------------------------------
# KML / KMZ reading
# ---------------------------------------------------------------------------
MAX_KML_BYTES = 200 * 1024 * 1024  # unpacked; refuses zip bombs


def kml_from_bytes(data: bytes) -> str:
    """The KML text of a KMZ (zip) or plain KML file's bytes."""
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            info = next((i for i in z.infolist() if i.filename.lower().endswith(".kml")), None)
            if not info:
                raise ValueError("no .kml inside the KMZ")
            if info.file_size > MAX_KML_BYTES:
                raise ValueError("the KML inside is too large (%d MB)" % (info.file_size >> 20))
            return z.read(info).decode("utf-8", "replace")
    return data.decode("utf-8", "replace")


def read_kml(path: str) -> str:
    with open(path, "rb") as fh:
        return kml_from_bytes(fh.read())


_PM_RE = re.compile(r"<Placemark\b.*?</Placemark>", re.S | re.I)
_NAME_RE = re.compile(r"<name>(.*?)</name>", re.S | re.I)
_DESC_RE = re.compile(r"<description>(.*?)</description>", re.S | re.I)
_LS_RE = re.compile(r"<LineString\b.*?</LineString>", re.S | re.I)
_PT_RE = re.compile(r"<Point\b.*?</Point>", re.S | re.I)
_COORD_RE = re.compile(r"<coordinates>(.*?)</coordinates>", re.S | re.I)


def _strip_tags(s: str) -> str:
    return re.sub(r"<.*?>", "", s or "").strip()


def _parse_coords(text: str):
    pts = []
    for tok in text.split():
        parts = tok.split(",")
        if len(parts) >= 2:
            try:
                pts.append((float(parts[0]), float(parts[1])))
            except ValueError:
                pass
    return pts


def linestrings(kml: str):
    """[(name, description, [(lon,lat), ...]), ...] for every LineString placemark."""
    out = []
    for pm in _PM_RE.findall(kml):
        m = _NAME_RE.search(pm)
        name = _strip_tags(m.group(1)) if m else "(unnamed)"
        dm = _DESC_RE.search(pm)
        desc = _strip_tags(dm.group(1)) if dm else ""
        for ls in _LS_RE.findall(pm):
            cm = _COORD_RE.search(ls)
            if not cm:
                continue
            pts = _parse_coords(cm.group(1))
            if len(pts) >= 2:
                out.append((name, desc, pts))
    return out


def points(kml: str):
    """[(name, description, (lon,lat)), ...] for every Point placemark.

    Provider KMZs mark datacenters / handoff sites as Points; matching these to
    NetBox site coordinates is how the miner anchors a circuit's endpoints.
    """
    out = []
    for pm in _PM_RE.findall(kml):
        m = _NAME_RE.search(pm)
        name = _strip_tags(m.group(1)) if m else "(unnamed)"
        dm = _DESC_RE.search(pm)
        desc = _strip_tags(dm.group(1)) if dm else ""
        for pt in _PT_RE.findall(pm):
            cm = _COORD_RE.search(pt)
            if not cm:
                continue
            cs = _parse_coords(cm.group(1))
            if cs:
                out.append((name, desc, cs[0]))
    return out


# ---------------------------------------------------------------------------
# Geometry
# ---------------------------------------------------------------------------
def dist(a, b) -> float:
    return math.hypot(a[0] - b[0], a[1] - b[1])


# Rough deg->meter at Bay Area latitude (~37.5N); good enough for snap/stitch
# thresholds and reporting. 1 deg lat ~111.2 km; 1 deg lon ~88.3 km.
_M_PER_DEG_LAT = 111_200.0
_M_PER_DEG_LON = 88_300.0


def meters_between(a, b) -> float:
    dx = (a[0] - b[0]) * _M_PER_DEG_LON
    dy = (a[1] - b[1]) * _M_PER_DEG_LAT
    return math.hypot(dx, dy)


def chain_segments(segs):
    """Greedily order+orient LineString segments into one connected path by
    joining nearest endpoints. Grows from BOTH ends of the path, so the starting
    segment can be a middle piece — extending only the tail (as a naive chain does)
    folds the route back on itself when the KMZ lists segments out of path order.
    Approximate but connected."""
    segs = [s[:] for s in segs if len(s) >= 2]
    if not segs:
        return []
    path = segs.pop(0)
    while segs:
        head, tail = path[0], path[-1]
        best = None  # (dist, index, where, oriented_segment)
        for i, s in enumerate(segs):
            for d, where, seg in (
                (dist(tail, s[0]), "tail", s),
                (dist(tail, s[-1]), "tail", s[::-1]),
                (dist(head, s[-1]), "head", s),
                (dist(head, s[0]), "head", s[::-1]),
            ):
                if best is None or d < best[0]:
                    best = (d, i, where, seg)
        _, i, where, seg = best
        segs.pop(i)
        path = (path + seg) if where == "tail" else (seg + path)
    return path


def orient_a_to_z(pts, a_ll, z_ll):
    """Reverse pts if it starts nearer the z end than the a end."""
    if a_ll and pts and dist(pts[0], a_ll) > dist(pts[-1], a_ll):
        return pts[::-1]
    if not a_ll and z_ll and pts and dist(pts[0], z_ll) < dist(pts[-1], z_ll):
        return pts[::-1]
    return pts


def _resample(xy, step):
    """Points at an even spacing of about `step` along a polyline, ends included."""
    along = [0.0]
    for a, b in zip(xy, xy[1:]):
        along.append(along[-1] + math.dist(a, b))
    n = max(2, round(along[-1] / step))
    out, j = [], 0
    for k in range(n + 1):
        want = along[-1] * k / n
        while j < len(along) - 2 and along[j + 1] < want:
            j += 1
        span = along[j + 1] - along[j]
        f = (want - along[j]) / span if span else 0.0
        out.append(tuple(p + f * (q - p) for p, q in zip(xy[j], xy[j + 1])))
    return out


def coarsen(pts):
    """The privacy gate: smooth the route, then resample it onto a coarse grid.

    No output point is an input point. Line simplifiers such as Douglas-Peucker
    must not be used here: they return a subset of the real points."""
    fine = _resample([(lon * _M_PER_DEG_LON, lat * _M_PER_DEG_LAT) for lon, lat in pts], 50)
    half = SMOOTH_M // 100
    smooth = []
    for k in range(len(fine)):
        w = min(half, k, len(fine) - 1 - k)
        near = fine[k - w:k + w + 1]
        smooth.append((sum(p[0] for p in near) / len(near), sum(p[1] for p in near) / len(near)))
    out = []
    for x, y in _resample(smooth, SPACING_M):
        c = [round(round(x / _M_PER_DEG_LON / GRID_DEG) * GRID_DEG, 4),
             round(round(y / _M_PER_DEG_LAT / GRID_DEG) * GRID_DEG, 4)]
        if not out or out[-1] != c:
            out.append(c)
    return out


# ---------------------------------------------------------------------------
# Folder-aware parse and network routing (carrier maps that are a network,
# not one path per circuit: Boldyn's BART rights-of-way, off-ring sites)
# ---------------------------------------------------------------------------
GRAPH_GRID_DEG = 0.0002   # ~22 m vertex-snap grid
STITCH_M = 70.0           # bridge laterals/gaps within this many metres
PLANNED_PENALTY = 4.0     # prefer built fiber; use in-progress only to bridge
_LAT = 37.6               # Bay Area reference latitude for the metric approximation


def meters(a, b):
    dx = (a[0] - b[0]) * math.cos(math.radians(_LAT)) * 111320.0
    dy = (a[1] - b[1]) * 111320.0
    return math.hypot(dx, dy)


def _localname(t):
    return t.rsplit("}", 1)[-1]


def _folder_medium_status(folders):
    """(medium, built) from a placemark's folder names. Boldyn files the built
    network under CONSTRUCTION COMPLETE with Underground / Aerial / Elevated Bart
    layers, and proposed routes under IN PROGRESS."""
    joined = " / ".join(folders).lower()
    built = "construction complete" in joined
    medium = "aerial" if ("elevated bart" in joined or "aerial" in joined) else "underground"
    return medium, built


def parse_folders(kml):
    """Folder-aware parse: (segments, points), segments [(coords, medium, built)],
    points {name_lower: (lon, lat)}. Namespace prefixes are stripped first, since
    carrier KMLs declare gx: and others inconsistently. Callers must refuse files
    with entity declarations (routes.validate does) before this runs."""
    raw = re.sub(r"<(/?)(\w+):", r"<\1", kml)
    root = ET.fromstring(raw)
    segments, pts_by_name = [], {}

    def name_of(el):
        for c in el:
            if _localname(c.tag) == "name":
                return (c.text or "").strip()
        return ""

    def walk(el, folders):
        for ch in el:
            tag = _localname(ch.tag)
            if tag in ("Folder", "Document"):
                nm = name_of(ch)
                walk(ch, folders + ([nm] if tag == "Folder" and nm else []))
            elif tag == "Placemark":
                nm = name_of(ch)
                for g in ch.iter():
                    gt = _localname(g.tag)
                    if gt not in ("LineString", "Point"):
                        continue
                    for cc in g.iter():
                        if _localname(cc.tag) != "coordinates":
                            continue
                        pts = _parse_coords(cc.text or "")
                        if gt == "LineString" and len(pts) >= 2:
                            segments.append((pts, *_folder_medium_status(folders)))
                        elif gt == "Point" and pts and nm:
                            pts_by_name[nm.lower()] = pts[0]
            else:
                walk(ch, folders)

    walk(root, [])
    return segments, pts_by_name


def build_graph(segments, grid_deg=GRAPH_GRID_DEG, stitch_m=STITCH_M):
    """Snap every segment vertex to a ~20 m grid, so touching segments share a
    node, and stitch near-miss nodes (<= stitch_m) to join laterals mid-span.
    Returns (node_xy, adj, emeta); emeta[(u, v)] = {m, medium, built}."""
    def snap(p):
        return (round(p[0] / grid_deg), round(p[1] / grid_deg))
    node_xy, adj, emeta = {}, {}, {}

    def add(u, v, medium, built):
        adj.setdefault(u, {})
        dm = meters(node_xy[u], node_xy[v])
        cost = dm * (1.0 if built else PLANNED_PENALTY)
        if v not in adj[u] or cost < adj[u][v]:
            adj[u][v] = cost
            emeta[(u, v)] = {"m": dm, "medium": medium, "built": built}
    for seg, medium, built in segments:
        prev = None
        for p in seg:
            s = snap(p)
            node_xy[s] = p
            if prev is not None and s != prev:
                add(prev, s, medium, built)
                add(s, prev, medium, built)
            prev = s
    # a stitch counts as built, so it doesn't distort the built/planned choice
    cx_deg = stitch_m / (111320.0 * math.cos(math.radians(_LAT)))
    cy_deg = stitch_m / 111320.0
    buck = {}
    for s, xy in node_xy.items():
        buck.setdefault((int(xy[0] / cx_deg), int(xy[1] / cy_deg)), []).append(s)
    for s, xy in node_xy.items():
        bx, by = int(xy[0] / cx_deg), int(xy[1] / cy_deg)
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for t in buck.get((bx + dx, by + dy), []):
                    if t > s and 0 < meters(xy, node_xy[t]) <= stitch_m:
                        add(s, t, "underground", True)
                        add(t, s, "underground", True)
    return node_xy, adj, emeta


def nearest_node(node_xy, coord):
    best, bd = None, 1e18
    for s, xy in node_xy.items():
        d = meters(xy, coord)
        if d < bd:
            bd, best = d, s
    return best, bd


def dijkstra(adj, src, dst):
    dist_ = {src: 0.0}
    prev, pq = {}, [(0.0, src)]
    while pq:
        d, u = heapq.heappop(pq)
        if u == dst:
            break
        if d > dist_.get(u, 1e18):
            continue
        for v, w in adj.get(u, {}).items():
            nd = d + w
            if nd < dist_.get(v, 1e18):
                dist_[v] = nd
                prev[v] = u
                heapq.heappush(pq, (nd, v))
    if dst not in dist_:
        return None, None
    path = [dst]
    while path[-1] != src:
        path.append(prev[path[-1]])
    path.reverse()
    return path, dist_[dst]


# ---------------------------------------------------------------------------
# Atlas files
# ---------------------------------------------------------------------------
def precise_fc(hint, coords):
    """EXACT route plus what NetBox knows about it. Gitignored output only."""
    return {
        "type": "FeatureCollection",
        "circuit": {
            "circuit_id": hint["geom_cid"], "provider": hint["provider"],
            "netbox_ids": hint["netbox_ids"], "a_site": hint["a_site"],
            "z_site": hint["z_site"], "status": hint["status"],
        },
        "features": [{
            "type": "Feature",
            "properties": {"seq": 0, "medium": "underground"},
            "geometry": {"type": "LineString", "coordinates": coords},
        }],
    }


def public_fc(netbox_ids, a_site, z_site, status, features):
    """The committed form: coarse shape, sites and NetBox ids. No carrier, no
    circuit id, nothing copied through from the KMZ. `features` is
    [(medium, exact points), ...]."""
    return {
        "type": "FeatureCollection",
        "circuit": {"netbox_ids": sorted(netbox_ids), "a_site": a_site,
                    "z_site": z_site, "status": status},
        "features": [{
            "type": "Feature",
            "properties": {"seq": i, "medium": medium},
            "geometry": {"type": "LineString", "coordinates": coarsen(pts)},
        } for i, (medium, pts) in enumerate(features)],
    }
