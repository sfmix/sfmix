#!/usr/bin/env python3
"""Street-level basemap tiles for the portal's route map (design doc 020).

Copies the Bay Area out of a Protomaps OpenStreetMap basemap build (PMTiles v3,
https://docs.protomaps.com/basemaps/downloads) with HTTP range requests, and
writes a static tile directory the portal's nginx serves behind the route-viewer
check:

    <out>/<build>/tiles.json              TileJSON: bounds, zooms, layers, attribution
    <out>/<build>/{z}/{x}/{y}.mvt         gzip-compressed Mapbox Vector Tiles
    <out>/<build>/fonts/<stack>/<range>.pbf   label glyphs (Noto Sans, OFL)

    network-map/basemap/fetch_tiles.py --build 20261221 --out ~/.cache/sfmix-basemap
    network-map/basemap/fetch_tiles.py --build 20261221 --out ~/.cache/sfmix-basemap --check

Stdlib only. Run on a laptop, never on a production host; the Ansible role
copies the result (deploy_portal.playbook.yml). The tiles are public OSM data:
nothing in them is under NDA, but they are served by the portal so that no tile
provider sees which places an operator looks at.
"""
import argparse
import concurrent.futures
import gzip
import json
import math
import os
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request

BUILD_URL = "https://build.protomaps.com/%s.pmtiles"
# Noto Sans glyphs, as Protomaps publishes them for its basemap styles (OFL).
FONTS_URL = "https://raw.githubusercontent.com/protomaps/basemaps-assets/main/fonts/%s/%d-%d.pbf"
FONT_STACKS = ("Noto Sans Regular", "Noto Sans Medium", "Noto Sans Italic")
# The Bay Area, with room around every SFMIX site. routes.BAY_AREA is wider, for
# validating uploads; the map never needs Monterey.
BBOX = (-123.05, 36.95, -121.45, 38.35)
MAX_ZOOM = 15          # the build's own maximum; MapLibre overzooms past it
GAP = 64 * 1024        # fetch tiles less than this apart in one request
CHUNK = 8 * 1024 * 1024
UA = "sfmix-basemap-fetch (+https://sfmix.org)"
ATTRIBUTION = "© OpenStreetMap contributors · Protomaps"
CHECKS = {  # (lon, lat, z): a layer the tile there must have
    "downtown San Francisco": (-122.400, 37.790, 15, "buildings"),
    "the middle of the bay": (-122.300, 37.700, 13, "water"),
    "San Jose streets": (-121.890, 37.335, 14, "roads"),
}


# ── PMTiles v3 (https://github.com/protomaps/PMTiles/blob/main/spec/v3/spec.md) ──

def fetch(url, start=None, length=None):
    headers = {"User-Agent": UA}
    if start is not None:
        headers["Range"] = "bytes=%d-%d" % (start, start + length - 1)
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as r:
        if start is not None and r.status != 206:
            raise IOError("server ignored the range request (HTTP %d)" % r.status)
        data = r.read()
    if length is not None and len(data) != length:
        raise IOError("short read: %d of %d bytes" % (len(data), length))
    return data


def parse_header(b):
    if b[:7] != b"PMTiles" or b[7] != 3:
        raise ValueError("not a PMTiles v3 archive")
    keys = ("root_offset", "root_length", "metadata_offset", "metadata_length", "leaf_offset",
            "leaf_length", "data_offset", "data_length", "addressed_tiles", "tile_entries", "tile_contents")
    h = dict(zip(keys, struct.unpack_from("<11Q", b, 8)))
    (h["clustered"], h["internal_compression"], h["tile_compression"], h["tile_type"],
     h["min_zoom"], h["max_zoom"]) = struct.unpack_from("<6B", b, 96)
    return h


def decompress(data, kind):
    if kind == 1:
        return data
    if kind == 2:
        return gzip.decompress(data)
    raise ValueError("unsupported compression %d" % kind)


def varints(buf, pos, n):
    out = []
    for _ in range(n):
        v = shift = 0
        while True:
            c = buf[pos]
            pos += 1
            v |= (c & 0x7F) << shift
            if not c & 0x80:
                break
            shift += 7
        out.append(v)
    return out, pos


def parse_directory(buf):
    """[(tile_id, offset, length, run_length)]; run_length 0 is a leaf directory."""
    (n,), pos = varints(buf, 0, 1)
    ids, pos = varints(buf, pos, n)
    runs, pos = varints(buf, pos, n)
    lengths, pos = varints(buf, pos, n)
    offsets, pos = varints(buf, pos, n)
    out, tid = [], 0
    for i in range(n):
        tid += ids[i]
        off = out[-1][1] + out[-1][2] if (offsets[i] == 0 and i > 0) else offsets[i] - 1
        out.append((tid, off, lengths[i], runs[i]))
    return out


def zxy_to_tileid(z, x, y):
    acc = ((1 << (2 * z)) - 1) // 3
    d, s = 0, (1 << z) >> 1
    while s > 0:
        rx = 1 if x & s else 0
        ry = 1 if y & s else 0
        d += s * s * ((3 * rx) ^ ry)
        if ry == 0:
            if rx == 1:
                x, y = s - 1 - x, s - 1 - y
            x, y = y, x
        s >>= 1
    return acc + d


class Archive:
    def __init__(self, url):
        self.url = url
        self.h = parse_header(fetch(url, 0, 127))
        self.root = self._dir(self.h["root_offset"], self.h["root_length"])
        self.leaves = {}

    def _dir(self, off, length):
        return parse_directory(decompress(fetch(self.url, off, length), self.h["internal_compression"]))

    def metadata(self):
        return json.loads(decompress(fetch(self.url, self.h["metadata_offset"], self.h["metadata_length"]),
                                     self.h["internal_compression"]))

    def locate(self, tile_id):
        """(absolute offset, length) of a tile's data, or None."""
        entries = self.root
        for _ in range(4):
            lo, hi, hit = 0, len(entries) - 1, None
            while lo <= hi:
                mid = (lo + hi) // 2
                if entries[mid][0] <= tile_id:
                    hit, lo = entries[mid], mid + 1
                else:
                    hi = mid - 1
            if hit is None:
                return None
            tid, off, length, run = hit
            if run == 0:
                key = (off, length)
                if key not in self.leaves:
                    self.leaves[key] = self._dir(self.h["leaf_offset"] + off, length)
                entries = self.leaves[key]
                continue
            return (self.h["data_offset"] + off, length) if tile_id < tid + run else None
        return None


# ── Tiles in the box ────────────────────────────────────────────────────────

def tile_xy(lon, lat, z):
    n = 1 << z
    r = math.radians(lat)
    return (min(n - 1, int((lon + 180) / 360 * n)),
            min(n - 1, int((1 - math.log(math.tan(r) + 1 / math.cos(r)) / math.pi) / 2 * n)))


def tiles_in(bbox, z):
    w, s, e, n = bbox
    x0, y0 = tile_xy(w, n, z)
    x1, y1 = tile_xy(e, s, z)
    return [(z, x, y) for x in range(x0, x1 + 1) for y in range(y0, y1 + 1)]


def mvt_layers(data):
    """{layer name: feature count} from a (gzipped) vector tile."""
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)

    def fields(buf):
        pos = 0
        while pos < len(buf):
            (key,), pos = varints(buf, pos, 1)
            num, wire = key >> 3, key & 7
            if wire == 0:
                (v,), pos = varints(buf, pos, 1)
            elif wire == 2:
                (ln,), pos = varints(buf, pos, 1)
                v, pos = buf[pos:pos + ln], pos + ln
            elif wire == 5:
                v, pos = buf[pos:pos + 4], pos + 4
            elif wire == 1:
                v, pos = buf[pos:pos + 8], pos + 8
            else:
                raise ValueError("bad wire type %d" % wire)
            yield num, v
    out = {}
    for num, layer in fields(data):
        if num != 3:
            continue
        name, count = "", 0
        for n2, v in fields(layer):
            if n2 == 1:
                name = v.decode()
            elif n2 == 2:
                count += 1
        out[name] = count
    return out


def write_atomic(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def extract(build, out, max_zoom, workers):
    url = BUILD_URL % build
    a = Archive(url)
    h = a.h
    if h["tile_type"] != 1:
        sys.exit("build %s is not vector tiles (type %d)" % (build, h["tile_type"]))
    md = a.metadata()
    dest = os.path.join(out, build)
    total = 0
    for z in range(h["min_zoom"], min(max_zoom, h["max_zoom"]) + 1):
        want = []
        for t in tiles_in(BBOX, z):
            path = os.path.join(dest, str(t[0]), str(t[1]), "%d.mvt" % t[2])
            if os.path.exists(path):
                continue
            loc = a.locate(zxy_to_tileid(*t))
            if loc:
                want.append((loc[0], loc[1], path))
        want.sort()
        # Coalesce neighbouring tiles into one range request each.
        chunks, cur = [], []
        for item in want:
            if cur and (item[0] - (cur[-1][0] + cur[-1][1]) > GAP or item[0] + item[1] - cur[0][0] > CHUNK):
                chunks.append(cur)
                cur = []
            cur.append(item)
        if cur:
            chunks.append(cur)

        def get(chunk):
            start = chunk[0][0]
            end = max(off + ln for off, ln, _p in chunk)
            blob = fetch(url, start, end - start)
            n = 0
            for off, ln, path in chunk:
                data = blob[off - start:off - start + ln]
                if h["tile_compression"] == 1:
                    data = gzip.compress(data, mtime=0)
                elif h["tile_compression"] != 2:
                    raise ValueError("unsupported tile compression %d" % h["tile_compression"])
                write_atomic(path, data)
                n += ln
            return n
        with concurrent.futures.ThreadPoolExecutor(workers) as ex:
            got = sum(ex.map(get, chunks))
        total += got
        print("z%-2d %6d tiles, %4d requests, %7.1f MB" % (z, len(want), len(chunks), got / 1e6), file=sys.stderr)
    tilejson = {
        "tilejson": "3.0.0", "name": "SFMIX basemap %s" % build, "scheme": "xyz",
        "tiles": ["{z}/{x}/{y}.mvt"],  # relative to tiles.json; the page makes it absolute
        "minzoom": h["min_zoom"], "maxzoom": min(max_zoom, h["max_zoom"]),
        "bounds": list(BBOX), "attribution": ATTRIBUTION,
        "vector_layers": md.get("vector_layers", []),
        "source": url, "basemap_version": md.get("version") or md.get("planetiler:basemaps:version"),
    }
    write_atomic(os.path.join(dest, "tiles.json"), json.dumps(tilejson, indent=1).encode())
    print("tiles: %.1f MB new" % (total / 1e6), file=sys.stderr)
    return dest


def fetch_fonts(dest, workers):
    jobs = [(stack, lo) for stack in FONT_STACKS for lo in range(0, 65536, 256)]

    def get(job):
        stack, lo = job
        path = os.path.join(dest, "fonts", stack, "%d-%d.pbf" % (lo, lo + 255))
        if os.path.exists(path):
            return 0
        try:
            data = fetch(FONTS_URL % (urllib.parse.quote(stack), lo, lo + 255))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 0
            raise
        write_atomic(path, data)
        return len(data)
    with concurrent.futures.ThreadPoolExecutor(workers) as ex:
        n = sum(ex.map(get, jobs))
    print("fonts: %.1f MB new" % (n / 1e6), file=sys.stderr)


def check(dest):
    tj = json.load(open(os.path.join(dest, "tiles.json")))
    print("layers:", ", ".join(sorted(l["id"] for l in tj["vector_layers"])))
    ok = True
    for what, (lon, lat, z, layer) in CHECKS.items():
        x, y = tile_xy(lon, lat, z)
        path = os.path.join(dest, str(z), str(x), "%d.mvt" % y)
        layers = mvt_layers(open(path, "rb").read()) if os.path.exists(path) else {}
        good = layers.get(layer, 0) > 0
        ok &= good
        print("%-4s %s z%d: %s" % ("ok" if good else "FAIL", what, z,
                                    ", ".join("%s %d" % kv for kv in sorted(layers.items())) or "no tile"))
    n = sum(len(fs) for _d, _s, fs in os.walk(dest))
    size = sum(os.path.getsize(os.path.join(d, f)) for d, _s, fs in os.walk(dest) for f in fs)
    print("%d files, %.0f MB" % (n, size / 1e6))
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", required=True, help="Protomaps daily build, YYYYMMDD")
    ap.add_argument("--out", default=os.path.expanduser("~/.cache/sfmix-basemap"))
    ap.add_argument("--max-zoom", type=int, default=MAX_ZOOM)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--check", action="store_true", help="only check an existing extract")
    args = ap.parse_args()
    dest = os.path.join(os.path.expanduser(args.out), args.build)
    if not args.check:
        dest = extract(args.build, os.path.expanduser(args.out), args.max_zoom, args.workers)
        fetch_fonts(dest, args.workers)
    return 0 if check(dest) else 1


if __name__ == "__main__":
    sys.exit(main())
