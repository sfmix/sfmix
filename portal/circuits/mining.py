"""Find one circuit's exact path in carrier route files (design doc 020, "Route files").

Carrier files are untidy: one file often holds a whole regional network for
context, and a circuit's path may be split into fragments or spread across
folders. ``mine`` anchors on the circuit's two sites from NetBox and applies the
carrier's profile:

- ``merge``: the file is one service; chain every line into one path (Zayo).
- ``named``: pick the line named for the circuit, else the one line spanning
  both sites; if none does, route over the carrier's own lines (BIG, DRT, HE,
  and any carrier without a profile).
- ``graph``: the file is a network; always route over it, preferring built
  fiber (Boldyn's BART rights-of-way).

Used by the portal on upload and by scripts/map_kmz_mine.py on a laptop folder.
It never logs coordinates: notes name files and sites only.
"""
import re
from dataclasses import dataclass

from . import kmz as K

ENDPOINT_TOL_M = 2000     # a graph route's ends must be within ~2 km of the sites
SINGLE_SPAN_TOL_M = 700   # each end of a single-line route must be this close to its
# OWN site. Tighter than inter-site spacing (~1.3 km), so a line ending at a
# neighbouring datacenter (scl04 when we want scl02) is rejected and routed instead.
REMOTE_END_M = 500        # doc 020: warn if neither end comes within 500 m of its site


@dataclass
class Doc:
    """One route file: ``name`` is its file name or laptop path, ``kml`` its text."""
    name: str
    kml: str


def _linestrings(docs, notes):
    out = []
    for d in docs:
        try:
            out += K.linestrings(d.kml)
        except Exception as e:  # one bad file must not hide the others
            notes.append("%s: %s" % (d.name, e))
    return out


def _span_score(pts, a, z):
    """Best (A end + Z end) fit of a line to the circuit's sites, in metres."""
    e0, e1 = pts[0], pts[-1]
    return min(K.meters_between(e0, a) + K.meters_between(e1, z),
               K.meters_between(e1, a) + K.meters_between(e0, z))


def _endpoint_gap(pts, a, z):
    """The worse of the two end distances, in the better orientation, so both ends
    must land near their own site (a sum can hide one bad end)."""
    e0, e1 = pts[0], pts[-1]
    return min(max(K.meters_between(e0, a), K.meters_between(e1, z)),
               max(K.meters_between(e1, a), K.meters_between(e0, z)))


def graph_route(docs, hint, notes, folder_aware=False):
    """Route A to Z over the carrier's own lines (Dijkstra between the graph nodes
    nearest the sites). Derives a chain through a waypoint from real segments
    rather than assuming it. None if a site is off the network or it is split."""
    a, z = hint["a_coords"], hint["z_coords"]
    segs = []
    for d in docs:
        try:
            if folder_aware:
                segs += K.parse_folders(d.kml)[0]
            else:
                segs += [(pts, "underground", True) for _n, _d, pts in K.linestrings(d.kml)]
        except Exception as e:
            notes.append("%s: %s" % (d.name, e))
    if not segs:
        return None
    node_xy, adj, _emeta = K.build_graph(segs)
    sa, da = K.nearest_node(node_xy, a)
    sz, dz = K.nearest_node(node_xy, z)
    if da > ENDPOINT_TOL_M or dz > ENDPOINT_TOL_M:
        notes.append("the carrier's lines pass %.0f m from %s and %.0f m from %s"
                     % (da, hint["a_site"], dz, hint["z_site"]))
        return None
    path, _cost = K.dijkstra(adj, sa, sz)
    if not path:
        notes.append("the carrier's lines do not connect %s to %s" % (hint["a_site"], hint["z_site"]))
        return None
    return [a] + [node_xy[s] for s in path] + [z]


def profile_merge(docs, hint, notes):
    lss = _linestrings(docs, notes)
    if not lss:
        return None, None
    path = K.chain_segments([pts for _, _, pts in lss])
    return K.orient_a_to_z(path, hint["a_coords"], hint["z_coords"]), "merged"


def profile_named(docs, hint, notes):
    a, z = hint["a_coords"], hint["z_coords"]
    lss = _linestrings(docs, notes)
    if not lss:
        return None, None
    toks = [t.lower() for t in hint.get("match", []) if t]
    named = [(n, d, p) for (n, d, p) in lss if any(t in (n + " " + d).lower() for t in toks)]
    # One best-spanning line, preferring lines named for the circuit. Never chain
    # duplicates. Accept it only if both ends land near their own site.
    best = min(named or lss, key=lambda it: _span_score(it[2], a, z))
    if _endpoint_gap(best[2], a, z) <= SINGLE_SPAN_TOL_M:
        return K.orient_a_to_z(best[2], a, z), ("named" if named else "single")
    routed = graph_route(docs, hint, notes)
    if routed:
        notes.append("no single line spans %s to %s; routed over the carrier's lines"
                     % (hint["a_site"], hint["z_site"]))
    return routed, ("graph" if routed else None)


def profile_graph(docs, hint, notes):
    routed = graph_route(docs, hint, notes, folder_aware=True)
    return routed, ("graph" if routed else None)


PROFILES = {
    "zayo": profile_merge,
    "big_fiber": profile_named,
    "digital-realty": profile_named,
    "hurricane-electric": profile_named,
    "boldyn-networks": profile_graph,
}
DEFAULT_PROFILE = profile_named


def mine(hint, docs):
    """Propose a circuit's path from route files.

    ``hint``: {cid, provider_slug, a_site, z_site, a_coords, z_coords, match}
    (coords are (lon, lat)). Returns {path, method, a_gap_m, z_gap_m, notes};
    path is None when nothing fits, and notes say why. ``method`` is how the
    path was found: merged, named, single or graph. A graph route is derived
    from the carrier's network, not drawn for this circuit."""
    notes = []
    result = {"path": None, "method": None, "a_gap_m": None, "z_gap_m": None, "notes": notes}
    if not (hint.get("a_coords") and hint.get("z_coords")):
        notes.append("NetBox has no coordinates for %s or %s" % (hint.get("a_site"), hint.get("z_site")))
        return result
    if not docs:
        notes.append("no route files")
        return result
    profile = PROFILES.get(hint.get("provider_slug"), DEFAULT_PROFILE)
    path, method = profile(docs, hint, notes)
    if not path:
        notes.append("no line in %d file(s) spans %s to %s" % (len(docs), hint["a_site"], hint["z_site"]))
        return result
    path = [(float(x), float(y)) for x, y in path]
    a_gap, z_gap = K.meters_between(path[0], hint["a_coords"]), K.meters_between(path[-1], hint["z_coords"])
    if a_gap > REMOTE_END_M and z_gap > REMOTE_END_M:
        notes.append("neither end comes within %d m of its site" % REMOTE_END_M)
    result.update(path=path, method=method, a_gap_m=round(a_gap), z_gap_m=round(z_gap))
    return result


# ── Picking files from a folder (laptop miner) ──────────────────────────────
# In the portal an administrator links each file to its circuits, so these are
# only for scripts/map_kmz_mine.py walking a folder of carrier files.

def _norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _digits(s):
    return re.sub(r"\D", "", s or "")


def path_matches(path, hint):
    """True if a file path carries the circuit's ID or order number. Carrier
    folders are named by circuit, so the path is the most reliable selector.
    Matches the alphanumeric token, or a run of 6+ digits (FBDK/1721530/ZFS vs
    FBDK-1721530-ZFS, SO-00000231-0000 vs a '00000231-0000' folder)."""
    np_, dp = _norm(path), _digits(path)
    for tok in hint.get("match", []):
        if not tok:
            continue
        if _norm(tok) and _norm(tok) in np_:
            return True
        dt = _digits(tok)
        if len(dt) >= 6 and dt in dp:
            return True
    return False


# provider slug -> substring naming that carrier's folder; the fallback never
# mines across carriers (that fabricates routes).
PROVIDER_FOLDER = {"big_fiber": "BIG Fiber", "zayo": "Zayo", "boldyn-networks": "Boldyn"}
# A carrier's whole-footprint sales maps: context, not service maps. Left out of
# the fallback so a far-away segment can't shortcut a local route.
_OVERVIEW_PATTERNS = ("external-sales", "external sales", "sales map")


def provider_folder_ok(path, slug):
    sub = PROVIDER_FOLDER.get(slug)
    return bool(sub) and sub.lower() in path.lower()


def is_overview(path):
    p = path.lower()
    return any(pat in p for pat in _OVERVIEW_PATTERNS)


def boldyn_network_files(paths):
    """Boldyn's BART network: the newest 'Customer Facing Boldyn Fiber Network
    <M.D.YY>' map, else the access-points map, else whatever is given."""
    net = [f for f in paths if "customer facing boldyn fiber network" in f.lower()]
    if net:
        def datekey(f):
            m = re.search(r"(\d{1,2})\.(\d{1,2})\.(\d{2})", f.rsplit("/", 1)[-1])
            return (int(m.group(3)), int(m.group(1)), int(m.group(2))) if m else (0, 0, 0)
        return [max(net, key=datekey)]
    ap = [f for f in paths if "boldyn fiber route" in f.lower()]
    return ap or paths


def select_files(hint, paths):
    """(paths, by_path) for one circuit from a folder: files whose path names the
    circuit, else that carrier's other service maps."""
    cand = [f for f in paths if path_matches(f, hint)]
    if cand:
        return cand, True
    cand = [f for f in paths if provider_folder_ok(f, hint["provider_slug"]) and not is_overview(f)]
    if hint["provider_slug"] == "boldyn-networks":
        cand = boldyn_network_files(cand)
    return cand, False
