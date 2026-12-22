"""Trim a carrier route file down to one circuit (design doc 020, "Route files").

Carrier files often carry far more than the circuit: a whole regional network,
other customers' proposals, cancelled paths, legends. ``trim`` keeps only

- the carrier's own lines along the circuit's route (clipped to the stretch the
  route uses, de-duplicated across layers and files), and
- the carrier's point nearest each of the circuit's two sites,

with their names, descriptions, styles and folders, so the trimmed file still
mines to the same route (``mining.mine``). Every kept vertex is the carrier's
own, copied as written; nothing is redrawn or coarsened. Legends, overlays and
everything else are dropped.

The output is still under NDA (policy.py): it is the carrier's data, only less
of it. This module only parses and computes, and never logs coordinates.
"""
import copy
import io
import math
import re
import xml.etree.ElementTree as ET
import zipfile

from . import kmz as K
from . import mining

KML_NS = "http://www.opengis.net/kml/2.2"
# Prefixes carrier files use without always declaring them.
KNOWN_NS = {
    "gx": "http://www.google.com/kml/ext/2.2",
    "kml": KML_NS,
    "atom": "http://www.w3.org/2005/Atom",
    "xal": "urn:oasis:names:tc:ciq:xsdschema:xAL:2.0",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
}
_OLD_KML_NS = ("http://earth.google.com/kml/2.0", "http://earth.google.com/kml/2.1",
               "http://earth.google.com/kml/2.2")

ON_PATH_M = 25       # a carrier vertex this close to the route is on it
EXACT_M = 1          # ... and this close, it is one the route was mined from
MIN_RUN_M = 30       # shorter stretches are crossings, not the route
NEW_COVER_M = 50     # a stretch is kept if it adds this much route not yet covered
SITE_POINT_M = 300   # the point kept for a site must be this close to it
SAME_ROUTE_M = 30    # a trimmed file must mine back to within this of the route

_GEOM = {"LineString", "Point", "Polygon", "MultiGeometry", "LinearRing", "Track", "MultiTrack", "Model"}


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _ns(tag):
    return tag[1:].split("}", 1)[0] if tag.startswith("{") else ""


def parse(kml):
    """The KML's root element, namespaced like a well-formed KML 2.2 document.

    Refuses DOCTYPE and entity declarations. Declares the prefixes carrier files
    use without declaring (``xsi:``, ``gx:``), and moves un-namespaced and older
    KML namespaces to KML 2.2."""
    if re.search(r"<!(DOCTYPE|ENTITY)", kml, re.I):
        raise ValueError("the KML declares a DOCTYPE or entities")
    m = re.search(r"<kml\b[^>]*>", kml)
    if not m:
        raise ValueError("no <kml> element")
    head = m.group(0)
    declared = set(re.findall(r"xmlns:(\w+)\s*=", kml[:m.end()]))
    used = set(re.findall(r"</?(\w+):\w", kml)) | set(re.findall(r"\s(\w+):[\w.-]+\s*=", kml))
    used.discard("xmlns")
    missing = sorted(used - declared)
    if missing:
        decl = "".join(' xmlns:%s="%s"' % (p, KNOWN_NS.get(p, "urn:x-undeclared:" + p)) for p in missing)
        kml = kml[:m.end() - 1] + decl + kml[m.end() - 1:]
        head = head[:-1] + decl + ">"
    root = ET.fromstring(kml)
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        ns = _ns(el.tag)
        if ns == "" or ns in _OLD_KML_NS:
            el.tag = "{%s}%s" % (KML_NS, _local(el.tag))
    return root


def _child(el, name):
    for c in el:
        if _local(c.tag) == name:
            return c
    return None


def _name(el):
    c = _child(el, "name")
    return (c.text or "").strip() if c is not None else ""


# ── Route geometry, in local metres ─────────────────────────────────────────

class _Route:
    """The route as segments in a local metric frame, bucketed for lookups."""

    CELL_M = 250.0

    def __init__(self, path):
        lat0 = sum(p[1] for p in path) / len(path)
        self.kx = 111320.0 * math.cos(math.radians(lat0))
        self.ky = 111320.0
        self.lon0, self.lat0 = path[0]
        xy = [self.xy(p) for p in path]
        self.segs, self.s0 = [], []
        s = 0.0
        for a, b in zip(xy, xy[1:]):
            self.segs.append((a, b))
            self.s0.append(s)
            s += math.hypot(b[0] - a[0], b[1] - a[1])
        self.length = s
        self.cells = {}
        pad = ON_PATH_M
        for i, (a, b) in enumerate(self.segs):
            x0, x1 = sorted((a[0], b[0]))
            y0, y1 = sorted((a[1], b[1]))
            for cx in range(int((x0 - pad) // self.CELL_M), int((x1 + pad) // self.CELL_M) + 1):
                for cy in range(int((y0 - pad) // self.CELL_M), int((y1 + pad) // self.CELL_M) + 1):
                    self.cells.setdefault((cx, cy), []).append(i)

    def xy(self, p):
        return ((p[0] - self.lon0) * self.kx, (p[1] - self.lat0) * self.ky)

    def locate(self, p):
        """(distance in m, distance along the route in m) of the route's nearest
        point to p, or (None, None) if the route is further than ON_PATH_M."""
        x, y = self.xy(p)
        best = (None, None)
        for i in self.cells.get((int(x // self.CELL_M), int(y // self.CELL_M)), ()):
            (ax, ay), (bx, by) = self.segs[i]
            dx, dy = bx - ax, by - ay
            ll = dx * dx + dy * dy
            t = 0.0 if ll == 0 else max(0.0, min(1.0, ((x - ax) * dx + (y - ay) * dy) / ll))
            d = math.hypot(x - (ax + t * dx), y - (ay + t * dy))
            if d <= ON_PATH_M and (best[0] is None or d < best[0]):
                best = (d, self.s0[i] + t * math.sqrt(ll))
        return best


def _tokens(coord_el):
    """The coordinate tokens as written, and their (lon, lat)."""
    toks, pts = [], []
    for tok in (coord_el.text or "").split():
        parts = tok.split(",")
        if len(parts) < 2:
            continue
        try:
            pts.append((float(parts[0]), float(parts[1])))
        except ValueError:
            continue
        toks.append(tok)
    return toks, pts


def _runs(pts, route):
    """[(first, last, s_min, s_max, worst m)]: stretches of consecutive vertices
    on the route, and how far the furthest of them is from it."""
    out, cur = [], None
    for i, p in enumerate(pts):
        d, s = route.locate(p)
        if s is None:
            if cur:
                out.append(cur)
            cur = None
            continue
        if cur is None:
            cur = [i, i, s, s, d]
        else:
            cur[1], cur[2], cur[3], cur[4] = i, min(cur[2], s), max(cur[3], s), max(cur[4], d)
    if cur:
        out.append(cur)
    return [tuple(r) for r in out if r[1] > r[0] and r[3] - r[2] >= MIN_RUN_M]


def _merge(ivs):
    out = []
    for a, b in sorted(ivs):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _uncovered(covered, a, b):
    """Metres of [a, b] not in the covered intervals (disjoint, as _merge makes them)."""
    left = b - a
    for c0, c1 in covered:
        left -= max(0.0, min(b, c1) - max(a, c0))
    return left


# ── Trimming ────────────────────────────────────────────────────────────────

def _walk(el, folders, out):
    """Placemarks in document order, with the containers above them."""
    for ch in el:
        tag = _local(ch.tag)
        if tag in ("Folder", "Document"):
            _walk(ch, folders + [ch], out)
        elif tag == "Placemark":
            out.append((folders, ch))


def _built(folders):
    joined = " / ".join(_name(f) for f in folders).lower()
    return "construction complete" in joined


def trim(docs, path, a_ll, z_ll, title, description=""):
    """Trim route files to one route.

    ``docs``: [(name, kml text)], most trusted first (duplicates keep the first).
    The names of the files used are listed in the output's description.
    ``path``: the route, [(lon, lat)] from A to Z, as mining found it.
    ``a_ll``, ``z_ll``: the circuit's two sites, (lon, lat).
    Returns (kml text, report). report: {"lines": [(file, name, metres)],
    "points": [(file, name)], "files": [file names used], "dropped": n}."""
    route = _Route([tuple(p) for p in path])
    parsed = []
    for name, kml in docs:
        root = parse(kml)
        pms = []
        _walk(root, [], pms)
        parsed.append((name, root, pms))

    # Every on-route stretch of every line, then keep the ones that add route.
    cands = []
    for di, (_n, _root, pms) in enumerate(parsed):
        for pi, (folders, pm) in enumerate(pms):
            for li, ls in enumerate(e for e in pm.iter() if _local(e.tag) == "LineString"):
                ce = _child(ls, "coordinates")
                if ce is None:
                    continue
                toks, pts = _tokens(ce)
                for (i0, i1, s0, s1, worst) in _runs(pts, route):
                    cands.append({"doc": di, "pm": pi, "ls": li, "i0": i0, "i1": i1, "s0": s0, "s1": s1,
                                  "exact": worst <= EXACT_M, "built": _built(folders), "toks": toks})
    # The lines the route was mined from come first (their vertices are the
    # route's), then built fiber, then the longest stretch, then file order. A
    # stretch that adds little new route is a parallel cable or a copy of one
    # already kept. Stretches of one placemark never shadow each other: a
    # carrier's service drawn in pieces may double back (into a building and out).
    cands.sort(key=lambda c: (not c["exact"], not c["built"], -(c["s1"] - c["s0"]), c["doc"]))
    covered, kept = {}, {}
    for c in cands:
        key = (c["doc"], c["pm"])
        others = [iv for k, ivs in covered.items() if k != key for iv in ivs]
        new = _uncovered(_merge(others), c["s0"], c["s1"])
        if new >= min(NEW_COVER_M, 0.5 * (c["s1"] - c["s0"])):
            kept.setdefault(key, []).append(c)
            covered.setdefault(key, []).append((c["s0"], c["s1"]))

    # Each site's point: of the carrier's points near the site, the one nearest
    # the route's end (a campus can hold several of the carrier's buildings).
    site_pts = {}
    for end, ll, tip in (("A", a_ll, path[0]), ("Z", z_ll, path[-1])):
        best = None
        for di, (_n, _root, pms) in enumerate(parsed):
            for pi, (_f, pm) in enumerate(pms):
                if any(_local(e.tag) in ("LineString", "Polygon") for e in pm.iter()):
                    continue
                pt = next((e for e in pm.iter() if _local(e.tag) == "Point"), None)
                ce = _child(pt, "coordinates") if pt is not None else None
                if ce is None:
                    continue
                _t, pts = _tokens(ce)
                if not pts:
                    continue
                if K.meters_between(pts[0], ll) > SITE_POINT_M:
                    continue
                d = K.meters_between(pts[0], tip)
                if best is None or d < best[0]:
                    best = (d, di, pi)
        if best:
            site_pts[(best[1], best[2])] = end

    # Build the output: one Document, the kept placemarks in their folders.
    out_root = ET.Element("{%s}kml" % KML_NS)
    doc = ET.SubElement(out_root, "{%s}Document" % KML_NS)
    ET.SubElement(doc, "{%s}name" % KML_NS).text = title
    desc_el = ET.SubElement(doc, "{%s}description" % KML_NS)
    style_slot = len(doc)
    report = {"lines": [], "points": [], "files": [], "dropped": 0}
    used_styles, containers = set(), {}

    def container_for(di, folders):
        parent, key = doc, (di,)
        for f in folders[1:] if folders and _local(folders[0].tag) == "Document" else folders:
            key = key + (id(f),)
            if key not in containers:
                c = ET.SubElement(parent, f.tag)
                nm = _name(f)
                if nm:
                    ET.SubElement(c, "{%s}name" % KML_NS).text = nm
                containers[key] = c
            parent = containers[key]
        return parent

    for di, (fname, root, pms) in enumerate(parsed):
        used_here = False
        for pi, (folders, pm) in enumerate(pms):
            runs = kept.get((di, pi))
            if runs is None and (di, pi) not in site_pts:
                report["dropped"] += 1
                continue
            new = copy.deepcopy(pm)
            if runs:
                proto = next(e for e in pm.iter() if _local(e.tag) == "LineString")
                for g in [c for c in new if _local(c.tag) in _GEOM]:
                    new.remove(g)
                lines = []
                for r in sorted(runs, key=lambda r: (r["ls"], r["i0"])):
                    ls = copy.deepcopy(proto)
                    _child(ls, "coordinates").text = " ".join(r["toks"][r["i0"]:r["i1"] + 1])
                    lines.append(ls)
                    report["lines"].append((fname, _name(pm), round(r["s1"] - r["s0"])))
                if len(lines) == 1:
                    new.append(lines[0])
                else:
                    mg = ET.SubElement(new, "{%s}MultiGeometry" % KML_NS)
                    mg.extend(lines)
            else:
                report["points"].append((fname, _name(pm)))
            for su in new.iter():
                if _local(su.tag) == "styleUrl" and (su.text or "").strip().startswith("#"):
                    used_styles.add((di, su.text.strip()[1:]))
            container_for(di, folders).append(new)
            used_here = True
        if used_here:
            report["files"].append(fname)
    desc_el.text = " ".join(t for t in (description, "Sources: " + "; ".join(report["files"]) + ".") if t)

    # Shared styles the kept placemarks use, following StyleMaps to their Styles.
    styles = []
    for di, (_n, root, _p) in enumerate(parsed):
        by_id = {e.get("id"): e for e in root.iter() if _local(e.tag) in ("Style", "StyleMap") and e.get("id")}
        want = [sid for (d, sid) in used_styles if d == di]
        seen = set()
        while want:
            sid = want.pop()
            if sid in seen or sid not in by_id:
                continue
            seen.add(sid)
            el = by_id[sid]
            styles.append(copy.deepcopy(el))
            for su in el.iter():
                if _local(su.tag) == "styleUrl" and (su.text or "").strip().startswith("#"):
                    want.append(su.text.strip()[1:])
    for i, s in enumerate(sorted(styles, key=lambda e: e.get("id"))):
        doc.insert(style_slot + i, s)

    ET.register_namespace("", KML_NS)
    for p, uri in KNOWN_NS.items():
        if p != "kml":
            ET.register_namespace(p, uri)
    ET.indent(out_root, space=" ")
    kml = ET.tostring(out_root, encoding="unicode", xml_declaration=False)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + kml + "\n", report


def trim_checked(docs, path, hint, title, description=""):
    """``trim`` for a circuit's mining hint, then mine the result as the portal
    would. Returns (kml, report, drift in m); kml is None when the trimmed file
    does not give back the route (drift None: nothing mined from it)."""
    kml, rep = trim(docs, path, hint["a_coords"], hint["z_coords"], title, description)
    again = mining.mine(hint, [mining.Doc("trimmed", kml)])
    drift = hausdorff_m([tuple(p) for p in path], again["path"]) if again["path"] else None
    return (kml if drift is not None and drift <= SAME_ROUTE_M else None), rep, drift


def kmz_bytes(kml):
    """A KMZ holding only doc.kml. Same KML, same bytes (the route store keys
    files by checksum)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("doc.kml", date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o600 << 16
        z.writestr(info, kml.encode("utf-8"))
    return buf.getvalue()


def hausdorff_m(p, q):
    """The larger of the two directed Hausdorff distances between paths, in m,
    over their vertices (enough to check a re-mined route against the original)."""
    def directed(a, b):
        rb = _Route(b)
        worst = 0.0
        for pt in a:
            x, y = rb.xy(pt)
            best = min(_seg_dist(x, y, s) for s in rb.segs) if rb.segs else 0.0
            worst = max(worst, best)
        return worst
    return max(directed(p, q), directed(q, p))


def _seg_dist(x, y, seg):
    (ax, ay), (bx, by) = seg
    dx, dy = bx - ax, by - ay
    ll = dx * dx + dy * dy
    t = 0.0 if ll == 0 else max(0.0, min(1.0, ((x - ax) * dx + (y - ay) * dy) / ll))
    return math.hypot(x - (ax + t * dx), y - (ay + t * dy))
