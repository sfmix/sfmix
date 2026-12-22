"""Shared-risk geometry (design doc 020, "Shared risk"): which circuit routes run
beside each other, and where. Pure Python, no Django; shared_risk.py stores
what this finds.

Routes are exact carrier paths under NDA (policy.py). Nothing here logs or
returns them except as ``geometry`` for the operator-only map; ``pairs`` and
``evidence`` hold lengths and circuit ids only.

Method:
1. Project to metres on a flat plane around the Bay Area (equirectangular at
   37.65° N: under 1% scale error across the region, half a metre at 50 m).
2. Sample each route every STEP_M metres. For every sample, find the nearest
   point on each other route (a grid of 100 m cells keeps this local).
3. Leave out a route's last SITE_RADIUS_M at each of its own sites, and the
   other route's likewise: everything meets at a site, and doc 021 fails sites
   on their own.
4. A pair shares a stretch where it stays within GROUP_BAND_M for longer than
   MIN_STRETCH_M (gaps up to GAP_M are bridged).
5. Group by stretch, not by chaining pairs: along each route, the set of routes
   beside it at each sample; a group is a set of routes that are all beside one
   route over one stretch. A beside B in one place and B beside C in another
   makes two groups, {A, B} and {B, C}, never {A, B, C}. A subset of a group is
   kept only where it also shares a stretch of its own.
"""
import math
from collections import defaultdict

R_EARTH = 6371008.8
LAT0 = 37.65
KX = R_EARTH * math.cos(math.radians(LAT0)) * math.pi / 180  # metres per degree of longitude
KY = R_EARTH * math.pi / 180                                  # metres per degree of latitude

STEP_M = 10
BANDS_M = (25, 50, 100)
GROUP_BAND_M = 50
MIN_STRETCH_M = 200
SITE_RADIUS_M = 500
GAP_M = 30
CELL_M = 100
_REACH = 2  # cells searched around a sample: covers 100 m with segments registered every 50 m


def to_xy(lon, lat):
    return (lon * KX, lat * KY)


def to_lonlat(x, y):
    return [round(x / KX, 6), round(y / KY, 6)]


class Route:
    """One circuit's route, sampled and indexed. ``ends`` are its own sites'
    (lon, lat); samples near them do not count as shared."""

    def __init__(self, circuit_id, path, ends=()):
        self.id = circuit_id
        pts = []
        for lon, lat in path:
            p = to_xy(float(lon), float(lat))
            if not pts or p != pts[-1]:
                pts.append(p)
        if len(pts) < 2:
            raise ValueError("a route needs two distinct points")
        self.pts = pts
        self.cum = [0.0]
        for i in range(1, len(pts)):
            self.cum.append(self.cum[-1] + math.dist(pts[i - 1], pts[i]))
        self.length = self.cum[-1]
        self.ends = [to_xy(float(lon), float(lat)) for lon, lat in ends]

        self.samples = []
        seg = 0
        for k in range(int(self.length // STEP_M) + 1):
            s = k * STEP_M
            while seg < len(pts) - 2 and self.cum[seg + 1] < s:
                seg += 1
            span = self.cum[seg + 1] - self.cum[seg]
            t = (s - self.cum[seg]) / span if span else 0.0
            (x0, y0), (x1, y1) = pts[seg], pts[seg + 1]
            self.samples.append((x0 + t * (x1 - x0), y0 + t * (y1 - y0)))
        self.near_site = [self.near_end(p) for p in self.samples]

        self.grid = defaultdict(list)
        for i in range(len(pts) - 1):
            (x0, y0), (x1, y1) = pts[i], pts[i + 1]
            n = max(1, int((self.cum[i + 1] - self.cum[i]) // 50) + 1)
            cells = {(int((x0 + (x1 - x0) * k / n) // CELL_M), int((y0 + (y1 - y0) * k / n) // CELL_M))
                     for k in range(n + 1)}
            for c in cells:
                self.grid[c].append(i)
        self.reach = {(cx + dx, cy + dy) for cx, cy in self.grid
                      for dx in range(-_REACH, _REACH + 1) for dy in range(-_REACH, _REACH + 1)}

    def near_end(self, p):
        return any(math.dist(p, e) <= SITE_RADIUS_M for e in self.ends)

    def nearest(self, x, y):
        """(distance, nearest point) from (x, y) to this route, searching only
        nearby cells: None when nothing is within about 100 m."""
        cx, cy = int(x // CELL_M), int(y // CELL_M)
        seen = set()
        best = None
        for dx in range(-_REACH, _REACH + 1):
            for dy in range(-_REACH, _REACH + 1):
                for i in self.grid.get((cx + dx, cy + dy), ()):
                    if i in seen:
                        continue
                    seen.add(i)
                    (x0, y0), (x1, y1) = self.pts[i], self.pts[i + 1]
                    vx, vy = x1 - x0, y1 - y0
                    l2 = vx * vx + vy * vy
                    t = 0.0 if not l2 else max(0.0, min(1.0, ((x - x0) * vx + (y - y0) * vy) / l2))
                    qx, qy = x0 + t * vx, y0 + t * vy
                    d = math.hypot(x - qx, y - qy)
                    if best is None or d < best[0]:
                        best = (d, (qx, qy))
        return best


def beside(a, b):
    """Per sample of ``a``: its distance to ``b`` where within the widest band
    and away from both routes' sites, else None."""
    out = [None] * len(a.samples)
    widest = BANDS_M[-1]
    for i, (x, y) in enumerate(a.samples):
        if a.near_site[i] or (int(x // CELL_M), int(y // CELL_M)) not in b.reach:
            continue
        hit = b.nearest(x, y)
        if hit is None or hit[0] > widest or b.near_end(hit[1]):
            continue
        out[i] = hit[0]
    return out


def pair_stats(dist):
    """{m25, m50, m100, closest} from beside(): length within each band (along
    the first route) and the closest approach, in whole metres."""
    stats = {"m%d" % band: sum(STEP_M for d in dist if d is not None and d <= band) for band in BANDS_M}
    near = [d for d in dist if d is not None]
    stats["closest"] = round(min(near)) if near else None
    return stats


def runs(flags, min_len=MIN_STRETCH_M):
    """[(i0, i1)] inclusive sample ranges where ``flags`` hold, bridging gaps of
    up to GAP_M, keeping runs longer than ``min_len``."""
    out = []
    gap = GAP_M // STEP_M
    start = last = None
    for i, f in enumerate(flags):
        if not f:
            continue
        if start is not None and i - last - 1 <= gap:
            last = i
            continue
        if start is not None:
            out.append((start, last))
        start = last = i
    if start is not None:
        out.append((start, last))
    return [(i0, i1) for i0, i1 in out if (i1 - i0 + 1) * STEP_M > min_len]


def find(routes):
    """Every shared stretch among ``routes`` (a list of Route).

    Returns (pairs, groups):
    - pairs: {(a id, b id): {m25, m50, m100, closest}} for each pair (a < b)
      with any sample within the widest band
    - groups: {frozenset of ids: {"along": the id the stretches are measured
      along, "length_m", "stretches": [length_m, ...],
      "geometry": [{"band": 25|50, "path": [[lon, lat], ...]}, ...]}}
    """
    by_id = {r.id: r for r in routes}
    dist = {}  # (a, b) -> beside(a, b), both orders
    pairs = {}
    for a in routes:
        for b in routes:
            if a.id == b.id:
                continue
            d = beside(a, b)
            if any(v is not None for v in d):
                dist[(a.id, b.id)] = d
                if a.id < b.id:
                    pairs[(a.id, b.id)] = pair_stats(d)

    # cover[a][i]: the routes within GROUP_BAND_M of a's sample i, over a stretch
    cover = {}
    for a in routes:
        cov = [set() for _ in a.samples]
        for (x, y), d in dist.items():
            if x != a.id:
                continue
            for i0, i1 in runs([v is not None and v <= GROUP_BAND_M for v in d]):
                for i in range(i0, i1 + 1):
                    cov[i].add(y)
        cover[a.id] = [frozenset(c) for c in cov]

    candidates = set()
    for a in routes:
        cov = cover[a.id]
        i = 0
        while i < len(cov):
            j = i
            while j + 1 < len(cov) and cov[j + 1] == cov[i]:
                j += 1
            if cov[i] and (j - i + 1) * STEP_M > MIN_STRETCH_M:
                candidates.add(cov[i] | {a.id})
            i = j + 1

    groups = {}
    for members in candidates:
        best = None
        for aid in sorted(members):
            others = members - {aid}
            cov = cover[aid]
            spans = runs([others <= c for c in cov], min_len=MIN_STRETCH_M)
            total = sum((i1 - i0 + 1) * STEP_M for i0, i1 in spans)
            if spans and (best is None or total > best[0]):
                best = (total, aid, spans)
        if best is None:
            continue
        total, aid, spans = best
        a = by_id[aid]
        geometry = []
        for i0, i1 in spans:
            piece = None
            for i in range(i0, i1 + 1):
                ds = [dist[(aid, o)][i] for o in members - {aid}]
                worst = max((v for v in ds if v is not None), default=GROUP_BAND_M)
                band = 25 if worst <= 25 else 50
                pt = to_lonlat(*a.samples[i])
                if piece is None or piece["band"] != band:
                    if piece is not None:
                        piece["path"].append(pt)  # pieces meet end to end
                    piece = {"band": band, "path": [pt]}
                    geometry.append(piece)
                else:
                    piece["path"].append(pt)
        geometry = [g for g in geometry if len(g["path"]) >= 2]
        groups[frozenset(members)] = {
            "along": aid,
            "length_m": total,
            "stretches": [(i1 - i0 + 1) * STEP_M for i0, i1 in spans],
            "geometry": geometry,
        }
    # A subset of a group with no stretch of its own (it shares no more than the
    # group does) adds nothing: B and C beside A also makes {A, B} and {A, C}
    # candidates from B's and C's side.
    return pairs, {m: g for m, g in groups.items()
                   if not any(m < o and g["length_m"] - h["length_m"] <= MIN_STRETCH_M
                              for o, h in groups.items())}
