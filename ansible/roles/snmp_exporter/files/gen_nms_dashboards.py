#!/usr/bin/env python3
"""Generate and push the SFMIX NMS Grafana dashboards.

Builds, from live NetBox + Prometheus data:
  * "Participant Traffic (counters)" — the participant-ASN-enriched SNMP
    series (sfmix:participant_bps:* / sfmix:participant_if_bps:*). Its sFlow
    twin, "Participant Traffic (sFlow)", lives in nms_peering_dashboards.py.
  * One "digital twin" dashboard per peering switch — a canvas faceplate of
    the front panel (ports colored by link state, laid out per hardware
    model) with health panels (CPU, memory, temps, fans, PSU, optics DOM,
    traffic, errors) below it.

Dashboards are pushed via the Grafana HTTP API into the "SFMIX NMS" folder
and are fully regenerated each run (ports/devices track NetBox + live SNMP).

Pure stdlib. Environment:
  NETBOX_API_ENDPOINT, NETBOX_API_TOKEN   — device list + models
  PROMETHEUS_URL     (default http://localhost:9090)
  GRAFANA_URL        (default http://localhost:3000)
  GRAFANA_TOKEN_FILE (default /home/sfmix/.grafana_weathermap_token)
"""
import json
import logging
import os
import re
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nms_alert_dashboards import alert_dashboards  # noqa: E402
from nms_node_dashboards import node_dashboards  # noqa: E402
from nms_telemetry_dashboards import telemetry_dashboards  # noqa: E402
from nms_backup_dashboards import backup_dashboards  # noqa: E402
from nms_peering_dashboards import peering_dashboards  # noqa: E402
from nms_environment_dashboards import environment_dashboards  # noqa: E402
from nms_backbone_dashboards import backbone_dashboards  # noqa: E402

log = logging.getLogger("nms-dashboards")
logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                    format="%(asctime)s %(name)s %(levelname)s %(message)s")

DOMAIN = "sfmix.org"
FOLDER_TITLE = "SFMIX NMS"
DASH_TAGS = ["sfmix-nms", "generated"]
DATASOURCE = {"type": "prometheus", "uid": "${DS_PROMETHEUS}"}

# Status colors (state, not identity — reserved semantics; every port cell
# also carries a text label and the faceplate has a swatch legend, so state
# is never encoded by color alone).
C_UP = "#3d9950"        # link up
C_DOWN = "#e0226e"      # link down (magenta-red: distinct from green under CVD)
C_ADMIN = "#565b64"     # administratively down
C_OTHER = "#c8821f"     # anything else (testing/dormant/lowerLayerDown/...)
C_EMPTY = "#2c2f36"     # notPresent — an empty cage, not an alarm
C_TEXT = "#e6e8ea"
C_CAGE = "#22252b"

# ifOperStatus + 10*(ifAdminStatus==2): 1=up 2=down 6=notPresent 11+=disabled
STATE_MAPPINGS = [
    {"type": "value", "options": {
        "1": {"color": C_UP, "text": "up", "index": 0},
        "2": {"color": C_DOWN, "text": "down", "index": 1},
        "6": {"color": C_EMPTY, "text": "empty", "index": 2},
    }},
    {"type": "range", "options": {
        "from": 11, "to": 18,
        "result": {"color": C_ADMIN, "text": "admin down", "index": 3}}},
    {"type": "range", "options": {
        "from": 3, "to": 8,
        "result": {"color": C_OTHER, "text": "other", "index": 4}}},
]

# ── HTTP helpers ─────────────────────────────────────────────────────


def _get_json(url, headers=None, timeout=90):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def _post_json(url, payload, headers, timeout=90):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def netbox_devices():
    base = os.environ["NETBOX_API_ENDPOINT"].rstrip("/")
    hdrs = {"Authorization": f"Token {os.environ['NETBOX_API_TOKEN']}"}
    url = (f"{base}/api/dcim/devices/?"
           + urllib.parse.urlencode({"role": "peering_switch",
                                     "status": "active", "limit": 100}))
    devices = []
    while url:
        page = _get_json(url, hdrs)
        devices.extend(page["results"])
        url = page.get("next")
    return [{
        "name": d["name"].strip(),
        "fqdn": d["name"].strip() + "." + DOMAIN,
        "site": (d.get("site") or {}).get("slug") or "",
        "model": d["device_type"]["model"],
        "manufacturer": d["device_type"]["manufacturer"]["name"],
    } for d in devices]


def prom_instant(expr):
    url = (os.environ.get("PROMETHEUS_URL", "http://localhost:9090")
           + "/api/v1/query?" + urllib.parse.urlencode({"query": expr}))
    out = _get_json(url)
    if out.get("status") != "success":
        raise RuntimeError(f"prometheus query failed: {expr}")
    return out["data"]["result"]


def live_ifnames(fqdn):
    res = prom_instant(f'count by (ifname) (ifOperStatus{{host="{fqdn}"}})')
    return sorted(r["metric"]["ifname"] for r in res if r["metric"].get("ifname"))


# ── Faceplate layout ─────────────────────────────────────────────────
#
# A faceplate is a list of cages; each cage has a grid position (col, row)
# and the list of interface names (lanes) that live in it. Breakout lanes
# subdivide the cage vertically.

ETH_RE = re.compile(r"^Ethernet(\d+)(?:/(\d+))?$")


def group_eos_ports(ifnames):
    """{base_port_number: [ifname, ...]} for front-panel EthernetN(/L)."""
    cages = {}
    for ifn in ifnames:
        m = ETH_RE.match(ifn)
        if not m:
            continue
        cages.setdefault(int(m.group(1)), []).append(ifn)
    for lanes in cages.values():
        lanes.sort(key=lambda s: [int(x) for x in re.findall(r"\d+", s)])
    return cages


# Cage geometry: SFP cages are square; QSFP/QSFP-DD cages carry the wider
# aspect ratio of the physical connector. Cells are (label, lanes, x_px,
# row, w_px); layouts compute pixel x so blocks/gaps mirror the real
# faceplate.
SFP_W, QSFP_W, CAGE_H, GAP = 30, 52, 30, 5
BLOCK_GAP = 26          # visual gap between port blocks


def _zigzag_block(cages, x0, w):
    """Place ports odd-on-top/even-below starting at x0; returns cells."""
    cells = []
    for i, (n, lanes) in enumerate(sorted(cages.items())):
        col, row = i // 2, i % 2
        cells.append((str(n), lanes, x0 + col * (w + GAP), row, w))
    return cells


def layout_eos(model, ifnames):
    """Vendor/model-specific faceplate mirroring Arista's physical layouts."""
    cages = group_eos_ports(ifnames)
    if "7280SR-48C6" in model:
        # two blocks of 24x SFP with the 2x3 QSFP block in the middle
        sfp_l = {n: v for n, v in cages.items() if n <= 24}
        qsfp = {n: v for n, v in cages.items() if n >= 49}
        sfp_r = {n: v for n, v in cages.items() if 25 <= n <= 48}
        x = 0
        cells = _zigzag_block(sfp_l, x, SFP_W)
        x += 12 * (SFP_W + GAP) - GAP + BLOCK_GAP
        cells += _zigzag_block(qsfp, x, QSFP_W)
        x += 3 * (QSFP_W + GAP) - GAP + BLOCK_GAP
        cells += _zigzag_block(sfp_r, x, SFP_W)
        return cells
    if "7280CR3-36S" in model:
        # 36x QSFP, equally spaced, 2 rows of 18
        return _zigzag_block(cages, 0, QSFP_W)
    # generic EOS: zigzag, QSFP-width when the port has breakout lanes
    w = QSFP_W if any(len(v) > 1 for v in cages.values()) else SFP_W
    return _zigzag_block(cages, 0, w)


NOKIA_RE = re.compile(r"^\d+/\d+/c(\d+)(?:/(\d+))?$")


def layout_generic(ifnames):
    """Non-EOS gear: physical-looking grid of whatever IF-MIB reports.

    Keeps only physical ports: Juniper ge-/xe-/et- (no logical .subunits),
    Nokia connectors N/N/cN (QSFP-DD-wide cages; lanes share the
    connector's cage like EOS breakouts).
    """
    juniper = [i for i in ifnames
               if re.match(r"^(ge-|xe-|et-)\d", i) and "." not in i]
    nokia = {}
    for i in ifnames:
        m = NOKIA_RE.match(i)
        if m:
            nokia.setdefault(int(m.group(1)), []).append(i)

    if nokia:
        for lanes in nokia.values():
            lanes.sort(key=lambda s: [int(x) for x in re.findall(r"\d+", s)])
        return _zigzag_block(nokia, 0, QSFP_W)

    phys = juniper or [i for i in ifnames if "." not in i][:48]
    cells = []
    for idx, ifn in enumerate(sorted(
            phys, key=lambda s: [int(x) for x in re.findall(r"\d+", s)])):
        label = re.sub(r"^(ge-|xe-|et-)0/0/", "", ifn)
        cells.append((label, [ifn], (idx // 2) * (SFP_W + GAP), idx % 2,
                      SFP_W))
    return cells


# ── Photo faceplates ─────────────────────────────────────────────────
#
# For calibrated models the faceplate is the real front-elevation photo
# (mirrored out of NetBox, served same-origin at /faceplates/) dimmed by a
# translucent overlay, with status boxes anchored over the actual port
# positions. Anchor tables are measured in image pixels.

FACEPLATES_DIR = os.environ.get("GRAFANA_FACEPLATES_DIR",
                                "/opt/grafana/faceplates")
# absolute: the image-renderer reaches Grafana on :3000 where a relative
# /faceplates/ would 404 (nginx serves it on the public vhost)
FACEPLATES_URL = os.environ.get("GRAFANA_PUBLIC_URL",
                                "https://grafana.sfmix.org") + "/faceplates"
JUNIPER_TAIL_RE = re.compile(r"^(?:ge|xe|et)-(\d+/\d+/\d+)$")


def _arista_48c6_anchors():
    a = {}
    for n in range(1, 49):
        x0 = 48 if n <= 24 else 1620
        col, row = ((n - 1) % 24) // 2, (n - 1) % 2
        a[n] = (x0 + col * 90.8, 86 if row == 0 else 176, 82, 84)
    for n in range(49, 55):
        col, row = (n - 49) // 2, (n - 49) % 2
        a[n] = (1180 + col * 139, 78 if row == 0 else 166, 122,
                74 if row == 0 else 76)
    return a


def _arista_36s_anchors():
    a = {}
    for n in range(1, 37):
        col, row = (n - 1) // 2, (n - 1) % 2
        pair, cage = col // 2, col % 2
        a[n] = (63 + pair * 288 + cage * 128, 85 if row == 0 else 176,
                120, 78)
    return a


def _nokia_24d_anchors():
    a = {}
    for conn in range(1, 25):
        g, i = (conn - 1) // 6, (conn - 1) % 6
        col, row = i // 2, i % 2
        a[conn] = (540 + g * 730 + col * 240, 410 if row == 0 else 512,
                   165, 88)
    return a


def _mx150_anchors():
    a = {}
    for p in range(8):
        a[f"0/0/{p}"] = (668 + (p // 2) * 59, 34 if p % 2 == 0 else 88,
                         50, 52)
    a["0/0/8"] = (925, 90, 56, 54)
    a["0/0/9"] = (1008, 90, 56, 54)
    a["0/0/10"] = (1090, 95, 55, 52)
    a["0/0/11"] = (1152, 95, 55, 52)
    a["0/1/0"] = (1258, 95, 55, 52)
    a["0/1/1"] = (1320, 95, 55, 52)
    return a


# model-substring -> (netbox media filename, (img_w, img_h), anchors)
FACEPLATE_CAL = [
    ("7280SR-48C6", "ARISTA-7280SR-48C6_Front.jpg", (2777, 282),
     _arista_48c6_anchors),
    ("7280CR3-36S", "Screenshot_2023-05-20_at_10.36.44_AM.png", (2820, 284),
     _arista_36s_anchors),
    ("7750 SR-1-24D", "nokia-7750-sr-1-24d-24qsfpdd-400ge.front.png",
     (3559, 694), _nokia_24d_anchors),
    ("MX150", "mx150-front.png", (1789, 174), _mx150_anchors),
]

_MIRRORED = set()   # media filenames available under FACEPLATES_DIR


def find_cal(model):
    for key, fname, size, anchors in FACEPLATE_CAL:
        if key in model:
            return fname, size, anchors()
    return None


def mirror_faceplate_images(models):
    """Copy needed front-elevation images out of NetBox (auth'd media)."""
    base = os.environ["NETBOX_API_ENDPOINT"].rstrip("/")
    hdrs = {"Authorization": f"Token {os.environ['NETBOX_API_TOKEN']}"}
    os.makedirs(FACEPLATES_DIR, exist_ok=True)
    for key, fname, _, _ in FACEPLATE_CAL:
        if not any(key in m for m in models):
            continue
        dest = os.path.join(FACEPLATES_DIR, fname)
        if not os.path.exists(dest):
            url = f"{base}/media/devicetype-images/" + urllib.parse.quote(fname)
            try:
                req = urllib.request.Request(url, headers=hdrs)
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = resp.read()
                with open(dest, "wb") as f:
                    f.write(data)
                os.chmod(dest, 0o644)
                log.info("mirrored faceplate image %s (%d bytes)",
                         fname, len(data))
            except Exception as e:  # noqa: BLE001
                log.warning("could not mirror %s (%s) — vector fallback", url, e)
                continue
        _MIRRORED.add(fname)


def _anchor_key(ifn):
    """Map a live ifname onto an anchor-table key."""
    m = ETH_RE.match(ifn)
    if m:
        return int(m.group(1))
    m = NOKIA_RE.match(ifn)
    if m:
        return int(m.group(1))
    m = JUNIPER_TAIL_RE.match(ifn)
    if m:
        return m.group(1)
    return None


# ── Canvas faceplate panel ───────────────────────────────────────────

FP_TOP = 34   # room for the model label + legend swatches


def canvas_element(name, field, text, x, y, w, h, bg_field=True, fixed_bg=None,
                   text_size=11, text_color=C_TEXT):
    bg = {"field": field} if bg_field else {"fixed": fixed_bg or C_CAGE}
    return {
        "type": "rectangle",
        "name": name,
        "background": {"color": bg},
        "border": {"color": {"fixed": C_CAGE}, "width": 1},
        "config": {
            "align": "center", "valign": "middle",
            "color": {"fixed": text_color},
            "size": text_size,
            "text": {"mode": "fixed", "fixed": text},
        },
        "constraint": {"horizontal": "left", "vertical": "top"},
        "placement": {"left": x, "top": y, "width": w, "height": h},
    }


def _header_elements(dev):
    els = [canvas_element(
        "model", None, f'{dev["manufacturer"]} {dev["model"]}',
        0, 2, 300, 22, bg_field=False, fixed_bg="rgba(0,0,0,0)",
        text_size=13)]
    for i, (color, lbl) in enumerate(
            [(C_UP, "up"), (C_DOWN, "down"), (C_ADMIN, "admin down"),
             (C_EMPTY, "empty"), (C_OTHER, "other")]):
        els.append(canvas_element(
            f"legend-{lbl}", None, lbl, 330 + i * 105, 4, 96, 18,
            bg_field=False, fixed_bg=color, text_size=10))
    return els


def _vector_elements(dev, ifnames):
    """Schematic faceplate for models without a calibrated photo."""
    if dev["manufacturer"].lower() == "arista":
        cells = layout_eos(dev["model"], ifnames)
    else:
        cells = layout_generic(ifnames)
    elements = []
    for label, lanes, x, row, cage_w in sorted(cells,
                                               key=lambda c: (c[3], c[2])):
        y = FP_TOP + row * (CAGE_H + GAP)
        # breakout lanes stack as full-width slices so the cage keeps the
        # connector's real footprint instead of squishing into slivers
        lane_h = CAGE_H // max(1, len(lanes))
        for li, lane in enumerate(lanes):
            txt = label if li == 0 else ""
            elements.append(canvas_element(
                lane, lane, txt, x, y + li * lane_h, cage_w,
                lane_h if li < len(lanes) - 1 else CAGE_H - li * lane_h,
                text_size=11 if len(lanes) == 1 else 8))
    return elements, FP_TOP + 2 * (CAGE_H + GAP)


def _photo_elements(cal, ifnames):
    """The real front panel, dimmed, with status boxes over the ports."""
    fname, (img_w, img_h), anchors = cal
    scale = 1400 / img_w
    ih = img_h * scale
    elements = [{
        "type": "rectangle",
        "name": "faceplate-photo",
        "background": {"image": {"mode": "fixed",
                                 "fixed": f"{FACEPLATES_URL}/{fname}"},
                       "size": "fill"},
        "border": {"color": {"fixed": "transparent"}, "width": 0},
        "config": {"align": "center", "valign": "middle",
                   "color": {"fixed": C_TEXT},
                   "text": {"mode": "fixed", "fixed": ""}},
        "constraint": {"horizontal": "left", "vertical": "top"},
        "placement": {"left": 0, "top": FP_TOP, "width": 1400,
                      "height": ih},
    }, canvas_element(   # grey-out wash over the photo
        "faceplate-dim", None, "", 0, FP_TOP, 1400, ih,
        bg_field=False, fixed_bg="rgba(13, 15, 18, 0.55)")]
    elements[-1]["border"] = {"color": {"fixed": "transparent"}, "width": 0}

    cages = {}
    for ifn in ifnames:
        key = _anchor_key(ifn)
        if key in anchors:
            cages.setdefault(key, []).append(ifn)
    for key, lanes in cages.items():
        lanes.sort(key=lambda s: [int(x) for x in re.findall(r"\d+", s)])
        ax, ay, aw, ah = anchors[key]
        x, y = ax * scale, FP_TOP + ay * scale
        w, h = aw * scale, ah * scale
        lane_h = h / max(1, len(lanes))
        for li, lane in enumerate(lanes):
            txt = str(key).split("/")[-1] if li == 0 else ""
            elements.append(canvas_element(
                lane, lane, txt, round(x), round(y + li * lane_h),
                round(w), round(lane_h),
                text_size=9 if len(lanes) == 1 else 7))
    return elements, FP_TOP + ih


def faceplate_panel(dev, ifnames, grid_y):
    cal = find_cal(dev["model"])
    if cal and cal[0] in _MIRRORED:
        body, height_px = _photo_elements(cal, ifnames)
    else:
        body, height_px = _vector_elements(dev, ifnames)
    elements = _header_elements(dev) + body
    grid_h = max(4, -(-int(height_px) // 30) + 1)   # ~30px per grid row

    return {
        "type": "canvas",
        "title": f"Front panel — {dev['name']}",
        "gridPos": {"h": grid_h, "w": 24, "x": 0, "y": grid_y},
        "datasource": DATASOURCE,
        "fieldConfig": {"defaults": {
            "color": {"mode": "thresholds"},
            "thresholds": {"mode": "absolute",
                           "steps": [{"color": C_OTHER, "value": None}]},
            "mappings": STATE_MAPPINGS,
        }, "overrides": []},
        "options": {
            "inlineEditing": False,
            "showAdvancedTypes": False,
            "panZoom": False,
            "infinitePan": False,
            "root": {
                "type": "frame", "name": "root",
                "background": {"color": {"fixed": "transparent"}},
                "border": {"color": {"fixed": "transparent"}},
                "constraint": {"horizontal": "left", "vertical": "top"},
                "placement": {"left": 0, "top": 0, "width": 1400,
                              "height": height_px},
                "elements": elements,
            },
        },
        "targets": [{
            "refId": "A",
            "datasource": DATASOURCE,
            "instant": True, "range": False,
            "expr": (f'ifOperStatus{{host="{dev["fqdn"]}"}}'
                     f' + 10 * (ifAdminStatus{{host="{dev["fqdn"]}"}} == bool 2)'),
            "legendFormat": "{{ifname}}",
        }],
    }


# ── Generic panel builders ───────────────────────────────────────────


def target(expr, legend="", refid="A", instant=False):
    t = {"refId": refid, "datasource": DATASOURCE, "expr": expr,
         "legendFormat": legend}
    if instant:
        t.update(instant=True, range=False, format="table")
    return t


def timeseries(title, targets, grid, unit="none", stack=False, min_val=None,
               legend_calcs=None, description=""):
    custom = {"lineWidth": 2, "fillOpacity": 8, "pointSize": 4,
              "showPoints": "never", "spanNulls": True}
    if stack:
        custom["stacking"] = {"mode": "normal", "group": "A"}
    defaults = {"unit": unit, "custom": custom,
                "color": {"mode": "palette-classic"}}
    if min_val is not None:
        defaults["min"] = min_val
    return {
        "type": "timeseries", "title": title, "description": description,
        "gridPos": grid, "datasource": DATASOURCE, "targets": targets,
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": {"legend": {"displayMode": "table", "placement": "bottom",
                               "calcs": legend_calcs or ["lastNotNull", "max"]},
                    "tooltip": {"mode": "multi", "sort": "desc"}},
    }


def stat(title, expr, grid, unit="none", decimals=None, thresholds=None,
         mappings=None, description=""):
    steps = thresholds or [{"color": "#3d9950", "value": None}]
    d = {"unit": unit, "color": {"mode": "thresholds"},
         "thresholds": {"mode": "absolute", "steps": steps},
         "mappings": mappings or []}
    if decimals is not None:
        d["decimals"] = decimals
    return {
        "type": "stat", "title": title, "description": description,
        "gridPos": grid, "datasource": DATASOURCE,
        "targets": [{"refId": "A", "datasource": DATASOURCE, "expr": expr,
                     "legendFormat": ""}],
        "fieldConfig": {"defaults": d, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["lastNotNull"]},
                    "graphMode": "area", "colorMode": "value"},
    }


def row(title, grid_y):
    return {"type": "row", "title": title, "collapsed": False,
            "gridPos": {"h": 1, "w": 24, "x": 0, "y": grid_y}}


def dashboard(uid, title, panels, templating=None, description=""):
    return {
        "uid": uid, "title": title, "tags": DASH_TAGS, "timezone": "browser",
        "description": description,
        "schemaVersion": 39, "refresh": "", "editable": True,
        "time": {"from": "now-6h", "to": "now"},
        "templating": {"list": templating or []},
        "panels": panels,
    }


# ── Switch View dashboard (single, $switch-variable-driven) ──────────

# Both sides collapse away job/instance: a scrape-job rename (e.g. the
# snmp-eos -> snmp-eos-health split) briefly leaves the same sensor series
# under two jobs, which a bare vector match rejects as duplicates.
SENSOR = ('max by (entPhysicalIndex, entPhysicalName, host) '
          '(entPhySensorValue{{host="{h}"{extra}}})')
TEMP_JOIN = ('* on (entPhysicalIndex, host) group_left () '
             'max by (entPhysicalIndex, host) '
             '(entPhySensorType_info{{entPhySensorType="{t}", host="{h}"}})')


def sensor(h, extra=""):
    return SENSOR.format(h=h, extra=extra)


def lit_gate(expr):
    """Keep only lanes whose OWNING interface is link-up.

    Expected-dark exclusion, mirroring the sfmix:optic_*_dbm:1h recording
    rules: a down/notconnect port reads the receiver floor (~-40 dBm), not
    absence. The owner is the interface with the lane's exact name
    (breakout / single-lane optic); lanes of a non-breakout multi-lane
    optic (sensors X/2..X/4 with no such interface) belong to X/1.
    `expr` must carry an ifname label.
    """
    return (
        f'(({expr}) and on (host, ifname) '
        f'(max by (host, ifname) (ifOperStatus) == 1)) or '
        f'label_replace(('
        f'label_replace(({expr}) unless on (host, ifname) ifOperStatus, '
        f'"parent", "$1/1", "ifname", "(.+)/[0-9]+") '
        f'and on (host, parent) (max by (host, parent) '
        f'(label_replace(ifOperStatus, "parent", "$1", "ifname", "(.+)")) '
        f'== 1)), "parent", "", "", "")')


def dom_dbm(h, dirn):
    """Per-lane DOM power in dBm for one host, expected-dark lanes gated."""
    inner = (
        'label_replace(10 * log10((max by (entPhysicalIndex, '
        'entPhysicalName, host) (entPhySensorValue{host="%s", '
        'entPhysicalName=~"DOM %s Power Sensor for .*"}) > 0) / 10000), '
        '"ifname", "$1", "entPhysicalName", "DOM %s Power Sensor for (.+)")'
        % (h, dirn, dirn))
    return lit_gate(inner)


def switch_view_dashboard():
    # Grafana interpolates ${switch} (the bare NetBox device name) before
    # the query reaches Prometheus; host labels are <device>.<DOMAIN>.
    h = "${switch}." + DOMAIN
    p = []
    y = 0

    # ── headline stats
    s = [
        ("Uptime", f'sysUpTime{{host="{h}"}} / 100', "s", 1, None, None),
        ("CPU", f'avg(hrProcessorLoad{{host="{h}"}})', "percent", 0,
         [{"color": "#3d9950", "value": None}, {"color": "#e8a33d", "value": 70},
          {"color": "#e0226e", "value": 90}], None),
        ("Memory", f'100 * hrStorageUsed{{host="{h}", hrStorageDescr="RAM"}}'
                   f' / hrStorageSize{{host="{h}", hrStorageDescr="RAM"}}',
         "percent", 0,
         [{"color": "#3d9950", "value": None}, {"color": "#e8a33d", "value": 80},
          {"color": "#e0226e", "value": 92}], None),
        ("Hottest sensor",
         f'max(({sensor(h)} / 10) '
         + TEMP_JOIN.format(t="celsius", h=h) + ')', "celsius", 1,
         [{"color": "#3d9950", "value": None}, {"color": "#e8a33d", "value": 65},
          {"color": "#e0226e", "value": 85}], None),
        ("Slowest fan",
         f'min({sensor(h)} '
         + TEMP_JOIN.format(t="rpm", h=h) + ')', "rotrpm", 0,
         [{"color": "#e0226e", "value": None}, {"color": "#3d9950", "value": 1500}],
         None),
        ("Ports up",
         f'count(ifOperStatus{{host="{h}", ifname=~"Ethernet.*|ge-.*|xe-.*|et-.*|\\\\d+/.*"}} == 1) or vector(0)',
         "none", 0, None, None),
        ("Throughput (in)",
         f'sum(rate(ifHCInOctets{{host="{h}"}}[3m])) * 8', "bps", None, None, None),
        ("Throughput (out)",
         f'sum(rate(ifHCOutOctets{{host="{h}"}}[3m])) * 8', "bps", None, None, None),
    ]
    for i, (t, e, u, dec, thr, mp) in enumerate(s):
        p.append(stat(t, e, {"h": 4, "w": 3, "x": 3 * i, "y": y}, unit=u,
                      decimals=dec, thresholds=thr, mappings=mp))
    y += 4

    # ── per-port link state over time (the variable-friendly counterpart
    #    of the Front Panels faceplate; that dashboard links here)
    # physical ports only — no LAGs/subinterfaces/mgmt in the timeline
    phys_re = r"Ethernet[0-9/]+|(ge-|xe-|et-)[0-9/]+|[0-9]+/[0-9]+/c[0-9/]+"
    p.append({
        "type": "state-timeline",
        "title": "Port link state",
        "gridPos": {"h": 18, "w": 24, "x": 0, "y": y},
        "datasource": DATASOURCE,
        "targets": [target(
            f'ifOperStatus{{host="{h}", ifname=~"{phys_re}"}}'
            f' + 10 * (ifAdminStatus{{host="{h}", ifname=~"{phys_re}"}} == bool 2)',
            "{{ifname}}")],
        # colors come from the value mappings alone — an explicit thresholds
        # base paints every state with it on this panel type
        "fieldConfig": {"defaults": {
            "mappings": STATE_MAPPINGS,
            "custom": {"fillOpacity": 82, "lineWidth": 0},
        }, "overrides": []},
        "options": {"showValue": "never", "rowHeight": 0.72,
                    "mergeValues": True,
                    "legend": {"displayMode": "list", "placement": "bottom"},
                    "tooltip": {"mode": "single"}},
    })
    y += 18

    # ── traffic
    p.append(row("Traffic", y)); y += 1
    p.append(timeseries(
        "Switch throughput", [
            target(f'sum(rate(ifHCInOctets{{host="{h}"}}[3m])) * 8', "in", "A"),
            target(f'sum(rate(ifHCOutOctets{{host="{h}"}}[3m])) * 8', "out", "B"),
        ], {"h": 8, "w": 12, "x": 0, "y": y}, unit="bps"))
    p.append(timeseries(
        "Busiest ports (in)",
        [target(f'topk(10, rate(ifHCInOctets{{host="{h}"}}[3m]) * 8)',
                "{{ifname}}")],
        {"h": 8, "w": 12, "x": 12, "y": y}, unit="bps"))
    y += 8
    p.append(timeseries(
        "Errors", [
            target(f'rate(ifInErrors{{host="{h}"}}[5m]) > 0',
                   "{{ifname}} in", "A"),
            target(f'rate(ifOutErrors{{host="{h}"}}[5m]) > 0',
                   "{{ifname}} out", "B"),
        ], {"h": 7, "w": 12, "x": 0, "y": y}, unit="pps",
        description="Only ports with a non-zero error rate appear."))
    p.append(timeseries(
        "Discards", [
            target(f'rate(ifInDiscards{{host="{h}"}}[5m]) > 0',
                   "{{ifname}} in", "A"),
            target(f'rate(ifOutDiscards{{host="{h}"}}[5m]) > 0',
                   "{{ifname}} out", "B"),
        ], {"h": 7, "w": 12, "x": 12, "y": y}, unit="pps",
        description="Only ports with a non-zero discard rate appear."))
    y += 7

    # ── environment
    p.append(row("Environment", y)); y += 1
    p.append(timeseries(
        "Chassis temperatures",
        [target('(' + sensor(h, ', entPhysicalName!~"DOM.*"') + ' / 10) '
                + TEMP_JOIN.format(t="celsius", h=h), "{{entPhysicalName}}")],
        {"h": 8, "w": 8, "x": 0, "y": y}, unit="celsius"))
    p.append(timeseries(
        "Fans",
        [target(sensor(h) + ' '
                + TEMP_JOIN.format(t="rpm", h=h), "{{entPhysicalName}}")],
        {"h": 8, "w": 8, "x": 8, "y": y}, unit="rotrpm", min_val=0))
    p.append(timeseries(
        "Power supplies", [
            target('(' + sensor(h, ', entPhysicalName=~".*[Vv]oltage.*"') + ' / 100) '
                   + TEMP_JOIN.format(t="voltsAC", h=h), "{{entPhysicalName}} (AC)", "A"),
            target('(' + sensor(h, ', entPhysicalName=~".*[Vv]oltage.*"') + ' / 100) '
                   + TEMP_JOIN.format(t="voltsDC", h=h), "{{entPhysicalName}} (DC)", "B"),
        ], {"h": 8, "w": 8, "x": 16, "y": y}, unit="volt",
        description="PSU input/output voltage sensors."))
    y += 8

    # ── optics
    p.append(row("Optics (DOM)", y)); y += 1
    for i, (dirn, refid) in enumerate([("RX", "A"), ("TX", "B")]):
        p.append(timeseries(
            f"Optic {dirn} power",
            [target(dom_dbm(h, dirn), "{{ifname}}", refid)],
            {"h": 8, "w": 8, "x": 8 * i, "y": y}, unit="dBm",
            description="Lanes on down/notconnect ports are excluded — "
                        "an expected-dark receiver reads its floor "
                        "(~-40 dBm), not absence."))
    p.append(timeseries(
        "Optic temperatures",
        [target(
            'label_replace(max by (entPhysicalIndex, entPhysicalName, host) '
            '(entPhySensorValue{host="%s", '
            'entPhysicalName=~"DOM Temperature Sensor for .*"}) / 10, '
            '"port", "$1", "entPhysicalName", "DOM Temperature Sensor for (.*)")'
            % h, "{{port}}")],
        {"h": 8, "w": 8, "x": 16, "y": y}, unit="celsius"))
    y += 8

    # ── ports table
    p.append(row("Ports", y)); y += 1
    tbl = {
        "type": "table", "title": "Port inventory",
        "gridPos": {"h": 12, "w": 24, "x": 0, "y": y},
        "datasource": DATASOURCE,
        "targets": [
            target(f'ifOperStatus{{host="{h}"}}', refid="A", instant=True),
            target(f'ifHighSpeed{{host="{h}"}}', refid="B", instant=True),
            target(f'rate(ifHCInOctets{{host="{h}"}}[3m]) * 8', refid="C",
                   instant=True),
            target(f'rate(ifHCOutOctets{{host="{h}"}}[3m]) * 8', refid="D",
                   instant=True),
            target(f'max by (ifname, participant, asn) '
                   f'(sfmix_peering_port_info{{host="{h}"}})', refid="E",
                   instant=True),
        ],
        "transformations": [
            {"id": "joinByField", "options": {"byField": "ifname",
                                              "mode": "outer"}},
            {"id": "organize", "options": {
                "excludeByName": {"Time": True, "Time 1": True, "Time 2": True,
                                  "Time 3": True, "Time 4": True,
                                  "Time 5": True, "__name__": True,
                                  "__name__ 1": True, "__name__ 2": True,
                                  "__name__ 3": True, "__name__ 4": True,
                                  "__name__ 5": True,
                                  "host": True, "host 1": True,
                                  "host 2": True, "host 3": True,
                                  "host 4": True, "instance": True,
                                  "instance 1": True, "instance 2": True,
                                  "instance 3": True, "instance 4": True,
                                  "job": True, "job 1": True, "job 2": True,
                                  "job 3": True, "job 4": True,
                                  "device": True, "device 1": True,
                                  "device 2": True, "device 3": True,
                                  "device 4": True, "site": True,
                                  "site 1": True, "site 2": True,
                                  "site 3": True, "site 4": True,
                                  "ifIndex": True, "ifIndex 1": True,
                                  "ifIndex 2": True, "ifIndex 3": True,
                                  "ifDescr": True, "ifDescr 1": True,
                                  "ifDescr 2": True, "ifDescr 3": True,
                                  "ifAlias 1": True, "ifAlias 2": True,
                                  "ifAlias 3": True, "Value #E": True},
                "renameByName": {"ifname": "port", "ifAlias": "description",
                                 "Value #A": "oper", "Value #B": "speed",
                                 "Value #C": "in bps", "Value #D": "out bps",
                                 "participant": "participant", "asn": "ASN"},
            }},
        ],
        "fieldConfig": {"defaults": {"custom": {"filterable": True}},
                        "overrides": [
            {"matcher": {"id": "byName", "options": "oper"},
             "properties": [
                 {"id": "mappings", "value": [
                     {"type": "value", "options": {
                         "1": {"color": C_UP, "text": "up"},
                         "2": {"color": C_DOWN, "text": "down"}}}]},
                 {"id": "custom.cellOptions",
                  "value": {"type": "color-text"}}]},
            {"matcher": {"id": "byName", "options": "speed"},
             "properties": [{"id": "unit", "value": "Mbits"}]},
            {"matcher": {"id": "byName", "options": "in bps"},
             "properties": [{"id": "unit", "value": "bps"}]},
            {"matcher": {"id": "byName", "options": "out bps"},
             "properties": [{"id": "unit", "value": "bps"}]},
        ]},
        "options": {"sortBy": [{"displayName": "in bps", "desc": True}]},
    }
    p.append(tbl)

    templ = [{
        "name": "switch", "label": "Switch", "type": "query",
        "datasource": DATASOURCE,
        "query": {"query": 'label_values(up{job="snmp-eos"}, device)',
                  "refId": "switch"},
        "refresh": 2, "sort": 1, "multi": False, "includeAll": False,
    }]
    d = dashboard(
        "sfmix-switch-view", "Switch View", p, templating=templ,
        description="Per-switch health: traffic, environment, optics, port "
                    "state. Pick the switch with the variable; the Front "
                    "Panels dashboard shows every faceplate at a glance. "
                    "Generated by gen_nms_dashboards.py — edits will be "
                    "overwritten.")
    d["links"] = [{"title": "Front Panels", "type": "link", "icon": "bolt",
                   "url": "/d/sfmix-front-panels/front-panels",
                   "keepTime": True},
                  {"title": "Optical Degradation", "type": "link",
                   "icon": "bolt",
                   "url": "/d/sfmix-optics/optical-degradation"
                          "?var-switch=${switch}",
                   "keepTime": False}]
    return d


# ── Optical Degradation dashboard ────────────────────────────────────
#
# Long-horizon DOM trending on the recorded sfmix:optic_{rx,tx}_dbm:1h
# series (prometheus role rules). Two dashboards:
#   * Optical Degradation (sfmix-optics) — fleet triage: fading counts,
#     weakest lanes, drift/projection work-lists. Heavy (fleet-wide 30d
#     offsets + predict_linear), so alerts do NOT land here.
#   * Optic Lane (sfmix-optic-lane) — one switch + one lane, nothing else.
#     The optics alert rules deep-link here as
#     .../d/sfmix-optic-lane/optic-lane?var-switch=<device>&var-port=<ifname>
#     — keep that uid and the switch/port variable names stable, they are
#     the alert->dashboard contract for Alertmanager notifications.

OPTICS_UID = "sfmix-optics"
OPTIC_LANE_UID = "sfmix-optic-lane"
OPTIC_LANE_URL = f"/d/{OPTIC_LANE_UID}/optic-lane"


def _lane_link(switch_ref, port_ref):
    """Data link from a fleet panel into the single-lane dashboard."""
    return [{"title": f"Lane detail — {switch_ref} {port_ref}",
             "url": f"{OPTIC_LANE_URL}?var-switch={switch_ref}"
                    f"&var-port={port_ref}&${{__url_time_range}}"}]


# Table cells: fields after the organize rename (switch / port).
_TABLE_LANE_LINK = _lane_link("${__data.fields.switch}",
                              "${__data.fields.port}")
# Timeseries: the series' own labels.
_SERIES_LANE_LINK = _lane_link("${__field.labels.device}",
                               "${__field.labels.ifname}")


def _drift_table(title, metric, days, grid):
    """Fleet table: per-lane dB change vs. `days` ago, worst first."""
    expr = (f'sort(avg_over_time({metric}{{device=~"$switch"}}[24h])'
            f' - avg_over_time({metric}{{device=~"$switch"}}[24h]'
            f' offset {days}d))')
    return {
        "type": "table", "title": title,
        "description": f"24h-average power now minus {days} days ago. "
                       "Negative = fading. Empty until that much history "
                       "exists.",
        "gridPos": grid, "datasource": DATASOURCE,
        "targets": [target(expr, refid="A", instant=True)],
        "transformations": [{"id": "organize", "options": {
            "excludeByName": {"Time": True, "entPhysicalIndex": True,
                              "entPhysicalName": True, "host": True,
                              "site": True},
            "renameByName": {"device": "switch", "ifname": "port",
                             "Value": "drift (dB)"},
            "indexByName": {"switch": 0, "port": 1, "drift (dB)": 2},
        }}],
        "fieldConfig": {"defaults": {"custom": {"filterable": True}},
                        "overrides": [
            {"matcher": {"id": "byName", "options": "drift (dB)"},
             "properties": [
                 {"id": "unit", "value": "dB"},
                 {"id": "decimals", "value": 2},
                 {"id": "custom.cellOptions",
                  "value": {"type": "color-background"}},
                 {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                     {"color": "#e0226e", "value": None},
                     {"color": "#e8a33d", "value": -2},
                     {"color": "#3d9950", "value": -1}]}},
             ]},
            {"matcher": {"id": "byName", "options": "port"},
             "properties": [{"id": "links", "value": _TABLE_LANE_LINK}]},
        ]},
        "options": {"sortBy": [{"displayName": "drift (dB)", "desc": False}]},
    }


def _projection_table(title, metric, grid):
    """Fleet table: projected dB change over the next 90 days."""
    expr = (f'sort(predict_linear({metric}{{device=~"$switch"}}[30d],'
            f' 90 * 86400) - avg_over_time({metric}{{device=~"$switch"}}[6h]))')
    return {
        "type": "table", "title": title,
        "description": "Linear projection of the 30-day slope, 90 days out. "
                       "The cleaning/spares work-list, steepest first.",
        "gridPos": grid, "datasource": DATASOURCE,
        "targets": [target(expr, refid="A", instant=True)],
        "transformations": [{"id": "organize", "options": {
            "excludeByName": {"Time": True, "entPhysicalIndex": True,
                              "entPhysicalName": True, "host": True,
                              "site": True},
            "renameByName": {"device": "switch", "ifname": "port",
                             "Value": "projected 90d (dB)"},
            "indexByName": {"switch": 0, "port": 1, "projected 90d (dB)": 2},
        }}],
        "fieldConfig": {"defaults": {"custom": {"filterable": True}},
                        "overrides": [
            {"matcher": {"id": "byName", "options": "projected 90d (dB)"},
             "properties": [
                 {"id": "unit", "value": "dB"},
                 {"id": "decimals", "value": 2},
                 {"id": "custom.cellOptions",
                  "value": {"type": "color-background"}},
                 {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                     {"color": "#e0226e", "value": None},
                     {"color": "#e8a33d", "value": -3},
                     {"color": "#3d9950", "value": -1}]}},
             ]},
            {"matcher": {"id": "byName", "options": "port"},
             "properties": [{"id": "links", "value": _TABLE_LANE_LINK}]},
        ]},
        "options": {"sortBy": [{"displayName": "projected 90d (dB)",
                                "desc": False}]},
    }


def optics_dashboard():
    rx, tx = "sfmix:optic_rx_dbm:1h", "sfmix:optic_tx_dbm:1h"
    p = []
    y = 0

    # ── headline: how many lanes are fading right now (RX left, TX right)
    for i, (t, metric) in enumerate([("RX", rx), ("TX", tx)]):
        p.append(stat(
            f"Lanes fading ({t}, >1 dB / 30d)",
            f'count((avg_over_time({metric}[24h])'
            f' - avg_over_time({metric}[24h] offset 30d)) < -1) or vector(0)',
            {"h": 4, "w": 12, "x": 12 * i, "y": y}, decimals=0,
            thresholds=[{"color": "#3d9950", "value": None},
                        {"color": "#e8a33d", "value": 1},
                        {"color": "#e0226e", "value": 5}],
            description="Fleet-wide, ignores the switch filter."))
    y += 4
    for i, (t, metric) in enumerate([("RX", rx), ("TX", tx)]):
        ts = timeseries(
            f"Weakest {t} lanes (fleet)",
            [target(f'bottomk(10, {metric})', "{{device}} {{ifname}}")],
            {"h": 8, "w": 12, "x": 12 * i, "y": y}, unit="dBm",
            legend_calcs=["lastNotNull", "min"],
            description="Click a series for its Optic Lane detail.")
        ts["fieldConfig"]["defaults"]["links"] = _SERIES_LANE_LINK
        p.append(ts)
    y += 8

    # ── degradation triage tables
    p.append(row("Degradation triage — $switch", y)); y += 1
    p.append(_drift_table("RX drift vs 30 days ago", rx, 30,
                          {"h": 10, "w": 12, "x": 0, "y": y}))
    p.append(_drift_table("TX drift vs 30 days ago", tx, 30,
                          {"h": 10, "w": 12, "x": 12, "y": y}))
    y += 10
    p.append(_projection_table("RX — projected 90-day change",
                               rx, {"h": 10, "w": 12, "x": 0, "y": y}))
    p.append(_projection_table("TX — projected 90-day change",
                               tx, {"h": 10, "w": 12, "x": 12, "y": y}))
    y += 10

    templ = [
        {"name": "switch", "label": "Switch", "type": "query",
         "datasource": DATASOURCE,
         "query": {"query": f'label_values({rx}, device)',
                   "refId": "switch"},
         "refresh": 2, "sort": 1, "multi": False, "includeAll": True,
         "allValue": ".*", "current": {"text": "All", "value": "$__all"}},
    ]
    d = dashboard(
        OPTICS_UID, "Optical Degradation", p, templating=templ,
        description="Fleet triage for slow optic loss, RX and TX: drift "
                    "against each lane's own 30-day baseline plus a 90-day "
                    "projection of the 30-day slope. Click a port for its "
                    "Optic Lane detail (where the optics alerts land). "
                    "Generated by gen_nms_dashboards.py — edits will be "
                    "overwritten.")
    d["time"] = {"from": "now-30d", "to": "now"}
    d["links"] = [{"title": "Switch View", "type": "link", "icon": "bolt",
                   "url": "/d/sfmix-switch-view/switch-view",
                   "keepTime": False}]
    return d


# ── Optic Lane dashboard (single switch + lane; alert landing page) ──
#
# Every query is pinned to device="$switch" and one lane, and neither
# variable offers "All" — this page must never fan out to the fleet.
#
# $cage is a hidden variable derived from $port (Ethernet5/3 -> Ethernet5)
# for two things:
#   * sibling lanes of the same optic — one lane fading vs. the whole
#     module/fiber tells you laser vs. connector;
#   * the OWNING interface. Lanes of a non-breakout multi-lane optic
#     (Et5/2..4) have no ifOperStatus/counters of their own; they belong
#     to <cage>/1, the same mapping as the sfmix:optic_*_dbm:1h rules.


def _owner(tmpl):
    """`tmpl` (with {SEL} as the selector) for the lane's owning interface:
    $port itself when it is an interface, else $cage/1."""
    a = tmpl.replace("{SEL}", '{device="$switch", ifname="$port"}')
    b = tmpl.replace("{SEL}", '{device="$switch", ifname="$cage/1"}')
    return f'({a}) or (({b}) unless on (device) ({a}))'


def _istat(title, expr, grid, unit="none", decimals=None, thresholds=None,
           mappings=None, description="", legend="", text_mode="value"):
    """Instant-query stat — evaluated once, not across the 30-90d range."""
    s = stat(title, expr, grid, unit=unit, decimals=decimals,
             thresholds=thresholds, mappings=mappings,
             description=description)
    s["targets"][0].update(instant=True, range=False, legendFormat=legend)
    s["options"].update(graphMode="none", textMode=text_mode)
    return s


def _threshold_lines(panel, steps):
    """Draw alert thresholds as dashed lines on a timeseries panel."""
    dflt = panel["fieldConfig"]["defaults"]
    dflt["thresholds"] = {"mode": "absolute", "steps": steps}
    dflt["custom"]["thresholdsStyle"] = {"mode": "dashed"}
    return panel


def optic_lane_dashboard():
    rx, tx = "sfmix:optic_rx_dbm:1h", "sfmix:optic_tx_dbm:1h"
    sel = '{device="$switch", ifname="$port"}'
    sibs = '{device="$switch", ifname=~"$cage(/[0-9]+)?"}'
    drift_steps = {
        30: [{"color": "transparent", "value": None},
             {"color": "#e0226e", "value": -2}],
        7: [{"color": "transparent", "value": None},
            {"color": "#e0226e", "value": -3}],
    }
    p = []
    y = 0

    # ── headline: who is on the port + where the lane stands now
    p.append(_istat(
        "Port", _owner("max by (ifname, ifAlias) (ifOperStatus{SEL})"),
        {"h": 4, "w": 6, "x": 0, "y": y}, legend="{{ifname}} — {{ifAlias}}",
        text_mode="value_and_name",
        mappings=[{"type": "value", "options": {
            "1": {"color": C_UP, "text": "up"},
            "2": {"color": C_DOWN, "text": "down"}}}],
        description="Owning interface and its link state. A bare lane of a "
                    "multi-lane optic (e.g. Et5/3) reports its <cage>/1 "
                    "interface."))
    x = 6
    for t, metric in (("RX", rx), ("TX", tx)):
        p.append(_istat(f"{t} now", f'{metric}{sel}',
                        {"h": 4, "w": 3, "x": x, "y": y}, unit="dBm",
                        decimals=2, description="Hourly-smoothed."))
        x += 3
    for t, metric in (("RX", rx), ("TX", tx)):
        p.append(_istat(
            f"{t} Δ 30d",
            f'avg_over_time({metric}{sel}[24h])'
            f' - avg_over_time({metric}{sel}[24h] offset 30d)',
            {"h": 4, "w": 3, "x": x, "y": y}, unit="dB", decimals=2,
            thresholds=[{"color": "#e0226e", "value": None},
                        {"color": "#e8a33d", "value": -2},
                        {"color": "#3d9950", "value": -1}],
            description="24h average now minus 30 days ago — the "
                        "*Degraded30d alerts fire below -2 dB."))
        x += 3
    for t, metric in (("RX", rx), ("TX", tx)):
        p.append(_istat(
            f"{t} 90d projection",
            f'predict_linear({metric}{sel}[30d], 90 * 86400)'
            f' - avg_over_time({metric}{sel}[6h])',
            {"h": 4, "w": 3, "x": x, "y": y}, unit="dB", decimals=2,
            thresholds=[{"color": "#e0226e", "value": None},
                        {"color": "#e8a33d", "value": -3},
                        {"color": "#3d9950", "value": -1}],
            description="30-day slope projected 90 days out — the "
                        "*ProjectedLoss alerts fire below -3 dB."))
        x += 3
    y += 4

    # ── power trend
    p.append(timeseries(
        "RX power", [target(rx + sel, "{{ifname}} RX")],
        {"h": 9, "w": 12, "x": 0, "y": y}, unit="dBm",
        legend_calcs=["lastNotNull", "min", "max"],
        description="Hourly-smoothed. Widen the time range to see the "
                    "long-horizon trend an alert fired on."))
    p.append(timeseries(
        "TX power", [target(tx + sel, "{{ifname}} TX")],
        {"h": 9, "w": 12, "x": 12, "y": y}, unit="dBm",
        legend_calcs=["lastNotNull", "min", "max"],
        description="Hourly-smoothed. TX fading = the laser itself aging."))
    y += 9

    # ── drift — exactly the series the alerts evaluate
    for i, days in enumerate((30, 7)):
        p.append(_threshold_lines(timeseries(
            f"{days}-day drift", [
                target(f'avg_over_time({rx}{sel}[24h])'
                       f' - avg_over_time({rx}{sel}[24h] offset {days}d)',
                       "RX", "A"),
                target(f'avg_over_time({tx}{sel}[24h])'
                       f' - avg_over_time({tx}{sel}[24h] offset {days}d)',
                       "TX", "B"),
            ], {"h": 8, "w": 12, "x": 12 * i, "y": y}, unit="dB",
            legend_calcs=["lastNotNull", "min"],
            description=(
                "24h average vs. the same lane 30 days earlier — the "
                "*Degraded30d alerts (dashed line, -2 dB)." if days == 30
                else "24h average vs. a week earlier — the *DegradedFast "
                     "alerts (dashed line, -3 dB).")),
            drift_steps[days]))
    y += 8

    # ── every lane on the same optic
    for i, (t, metric) in enumerate((("RX", rx), ("TX", tx))):
        p.append(timeseries(
            f"{t} — all lanes on this optic ($cage)",
            [target(metric + sibs, "{{ifname}}")],
            {"h": 8, "w": 12, "x": 12 * i, "y": y}, unit="dBm",
            legend_calcs=["lastNotNull", "min"],
            description="One lane fading alone points at that lane's laser "
                        "or receiver; every lane moving together points at "
                        "the connector, the fiber, or the module."))
    y += 8

    # ── module + link context
    p.append(timeseries(
        "Optic temperature",
        [target('max by (entPhysicalName) (entPhySensorValue{'
                'device="$switch", entPhysicalName=~"DOM Temperature Sensor '
                'for ($port|$cage|$cage/1)"}) / 10', "{{entPhysicalName}}")],
        {"h": 8, "w": 12, "x": 0, "y": y}, unit="celsius",
        legend_calcs=["lastNotNull", "min", "max"],
        description="Module temperature — power readings are "
                    "temperature-sensitive, so check this before blaming "
                    "the fiber."))
    link = {
        "type": "state-timeline", "title": "Link state",
        "description": "Owning interface's ifOperStatus. Any change in the "
                       "last 31 days suppresses the drift alerts (a flap "
                       "means a step, not drift).",
        "gridPos": {"h": 8, "w": 12, "x": 12, "y": y},
        "datasource": DATASOURCE,
        "targets": [target(
            _owner("max by (ifname) (ifOperStatus{SEL})"), "{{ifname}}")],
        "fieldConfig": {"defaults": {
            "color": {"mode": "thresholds"},
            "mappings": [{"type": "value", "options": {
                "1": {"color": C_UP, "text": "up"},
                "2": {"color": C_DOWN, "text": "down"}}}],
            "thresholds": {"mode": "absolute", "steps": [
                {"color": C_OTHER, "value": None}]}},
            "overrides": []},
        "options": {"showValue": "never", "mergeValues": True,
                    "rowHeight": 0.8, "legend": {"showLegend": False}},
    }
    p.append(link)
    y += 8

    # ── traffic + errors on the owning interface
    p.append(timeseries("Traffic", [
        target(_owner("rate(ifHCInOctets{SEL}[$__rate_interval]) * 8"),
               "in", "A"),
        target(_owner("rate(ifHCOutOctets{SEL}[$__rate_interval]) * 8"),
               "out", "B"),
    ], {"h": 8, "w": 12, "x": 0, "y": y}, unit="bps"))
    p.append(timeseries("Errors / discards", [
        target(_owner("rate(ifInErrors{SEL}[$__rate_interval])"),
               "in errors", "A"),
        target(_owner("rate(ifOutErrors{SEL}[$__rate_interval])"),
               "out errors", "B"),
        target(_owner("rate(ifInDiscards{SEL}[$__rate_interval])"),
               "in discards", "C"),
        target(_owner("rate(ifOutDiscards{SEL}[$__rate_interval])"),
               "out discards", "D"),
    ], {"h": 8, "w": 12, "x": 12, "y": y}, unit="pps",
        description="Input errors (FCS) climbing as RX fades means the "
                    "receiver is already at its sensitivity edge."))
    y += 8

    templ = [
        {"name": "switch", "label": "Switch", "type": "query",
         "datasource": DATASOURCE,
         "query": {"query": f'label_values({rx}, device)',
                   "refId": "switch"},
         "refresh": 2, "sort": 1, "multi": False, "includeAll": False},
        {"name": "port", "label": "Lane", "type": "query",
         "datasource": DATASOURCE,
         "query": {"query": f'label_values({rx}{{device="$switch"}}, ifname)',
                   "refId": "port"},
         "refresh": 2, "sort": 1, "multi": False, "includeAll": False},
        # Optic cage of $port: Ethernet5/3 -> Ethernet5, Ethernet49 as-is.
        {"name": "cage", "type": "query", "hide": 2,
         "datasource": DATASOURCE,
         "query": {"query": f'label_values({rx}{{device="$switch", '
                            f'ifname="$port"}}, ifname)',
                   "refId": "cage"},
         "regex": r"/^(.+?)(?:\/[0-9]+)?$/",
         "refresh": 2, "multi": False, "includeAll": False},
    ]
    d = dashboard(
        OPTIC_LANE_UID, "Optic Lane", p, templating=templ,
        description="One optic lane in depth: RX/TX power, the drift and "
                    "projection series the optics alerts evaluate, sibling "
                    "lanes, module temperature, and the owning interface's "
                    "link state, traffic and errors. The optics alerts "
                    "deep-link here. Generated by gen_nms_dashboards.py — "
                    "edits will be overwritten.")
    d["time"] = {"from": "now-30d", "to": "now"}
    d["links"] = [
        {"title": "Optical Degradation (fleet)", "type": "link",
         "icon": "bolt", "url": f"/d/{OPTICS_UID}/optical-degradation"
                                "?var-switch=${switch}",
         "keepTime": True},
        {"title": "Switch View", "type": "link", "icon": "bolt",
         "url": "/d/sfmix-switch-view/switch-view?var-switch=${switch}",
         "keepTime": False}]
    return d


# ── Front Panels dashboard (all faceplates, links into Switch View) ──


def front_panels_dashboard(devices_ifnames):
    p = []
    y = 0
    by_site = {}
    for dev, ifnames in devices_ifnames:
        by_site.setdefault(dev["site"] or "unknown", []).append((dev, ifnames))
    for site in sorted(by_site):
        # Collapsed rows carry their child panels nested inside the row
        # object; expanding hoists them into place.
        site_row = row(site, y); y += 1
        site_row["collapsed"] = True
        site_row["panels"] = []
        for dev, ifnames in by_site[site]:
            fp = faceplate_panel(dev, ifnames, y)
            fp["title"] = dev["name"]
            fp["links"] = [{
                "title": f"Switch View — {dev['name']}",
                "url": (f"/d/sfmix-switch-view/switch-view"
                        f"?var-switch={dev['name']}"),
            }]
            site_row["panels"].append(fp)
            y += fp["gridPos"]["h"]
        p.append(site_row)
    d = dashboard(
        "sfmix-front-panels", "Front Panels", p,
        description="Live faceplate of every peering switch — port cells "
                    "colored by link state, laid out per hardware model. "
                    "Panel title links open the Switch View for that device. "
                    "Generated by gen_nms_dashboards.py — edits will be "
                    "overwritten.")
    d["links"] = [{"title": "Switch View", "type": "link", "icon": "bolt",
                   "url": "/d/sfmix-switch-view/switch-view",
                   "keepTime": True}]
    return d


# ── Participant traffic dashboard ────────────────────────────────────


def participant_dashboard():
    # Counter-based half of the pair; the sFlow half is
    # nms_peering_dashboards.py. Keep the uid: the IXPTrafficNewRecordDaily
    # alert links here for the all-time-high stats.
    p = []
    y = 0

    p.append({"type": "text", "title": "", "gridPos": {"h": 2, "w": 24, "x": 0, "y": y},
              "options": {"mode": "markdown", "content":
                  "**Source: SNMP interface counters** on participant ports — exact "
                  "bytes on the wire, per port, and the basis of the all-time-high "
                  "record. No who-to-whom breakdown; for that see "
                  "[Participant Traffic (sFlow)](/d/sfmix-peering-traffic/"
                  "participant-traffic-sflow)."}})
    y += 2

    p.append(row("Exchange overview", y)); y += 1
    # Exchange-wide total (one direction = ingress; every ingress bit is an
    # egress bit elsewhere) and its running record high. alltime_max is seeded
    # from ~13mo of sflow history and ratchets up via the recording rule;
    # "% of record" flags how close live traffic is to setting a new one.
    p.append(stat(
        "Current IXP traffic", 'sfmix:ixp_bps:total',
        {"h": 4, "w": 8, "x": 0, "y": y}, unit="bps", decimals=1,
        description="Aggregate exchange traffic — sum of participant-port "
                    "ingress across the fabric (sfmix:ixp_bps:total)."))
    p.append(stat(
        "All-time high", 'sfmix:ixp_bps:alltime_max',
        {"h": 4, "w": 8, "x": 8, "y": y}, unit="bps", decimals=1,
        description="Record aggregate ingress since tracking began "
                    "(sfmix:ixp_bps:alltime_max), seeded from sflow history. "
                    "A new record is announced once a day by the "
                    "IXPTrafficNewRecordDaily notice (16:00 UTC)."))
    p.append(stat(
        "% of all-time high",
        'sfmix:ixp_bps:total / sfmix:ixp_bps:alltime_max * 100',
        {"h": 4, "w": 8, "x": 16, "y": y}, unit="percent", decimals=1,
        thresholds=[{"color": "#3d9950", "value": None},
                    {"color": "#e8a33d", "value": 80},
                    {"color": "#e0226e", "value": 95}],
        description="Live traffic as a share of the record — approaches 100% "
                    "as a new all-time high nears."))
    y += 4
    p.append(timeseries(
        "Top participants (in)",
        [target('topk(10, sfmix:participant_bps:in)', "{{participant}}")],
        {"h": 9, "w": 12, "x": 0, "y": y}, unit="bps"))
    p.append(timeseries(
        "Top participants (out)",
        [target('topk(10, sfmix:participant_bps:out)', "{{participant}}")],
        {"h": 9, "w": 12, "x": 12, "y": y}, unit="bps"))
    y += 9

    p.append(row("Participant: $participant", y)); y += 1
    p.append(timeseries(
        "Aggregate traffic — $participant", [
            target('sfmix:participant_bps:in{participant=~"$participant"}',
                   "{{participant}} in", "A"),
            target('sfmix:participant_bps:out{participant=~"$participant"}',
                   "{{participant}} out", "B"),
        ], {"h": 8, "w": 24, "x": 0, "y": y}, unit="bps",
        description="Port-independent series — continuous across port moves."))
    y += 8
    p.append(timeseries(
        "Per-port (in)",
        [target('sfmix:participant_if_bps:in{participant=~"$participant"}',
                "{{host}} {{ifname}}")],
        {"h": 8, "w": 12, "x": 0, "y": y}, unit="bps"))
    p.append(timeseries(
        "Per-port (out)",
        [target('sfmix:participant_if_bps:out{participant=~"$participant"}',
                "{{host}} {{ifname}}")],
        {"h": 8, "w": 12, "x": 12, "y": y}, unit="bps"))
    y += 8

    tbl = {
        "type": "table", "title": "Ports — $participant",
        "gridPos": {"h": 9, "w": 24, "x": 0, "y": y},
        "datasource": DATASOURCE,
        "targets": [target(
            'max by (host, ifname, asn, participant, port_role, ipv4, ipv6) '
            '(sfmix_peering_port_info{participant=~"$participant"})',
            refid="A", instant=True)],
        "transformations": [
            {"id": "organize", "options": {
                "excludeByName": {"Time": True, "Value": True},
                "renameByName": {"host": "switch", "ifname": "port",
                                 "port_role": "role"},
                "indexByName": {"participant": 0, "asn": 1, "switch": 2,
                                "port": 3, "role": 4, "ipv4": 5, "ipv6": 6},
            }},
        ],
        "fieldConfig": {"defaults": {"custom": {"filterable": True}},
                        "overrides": []},
        "options": {},
    }
    p.append(tbl)

    templ = [{
        "name": "participant", "label": "Participant", "type": "query",
        "datasource": DATASOURCE,
        "query": {"query": 'label_values(sfmix_peering_port_info, participant)',
                  "refId": "participant"},
        "refresh": 2, "sort": 1, "multi": False, "includeAll": True,
        "allValue": ".*", "current": {"text": "All", "value": "$__all"},
    }]
    d = dashboard(
        "sfmix-participant-traffic", "Participant Traffic (counters)", p,
        templating=templ,
        description="Participant traffic from SNMP interface counters, with "
                    "ASN/port attribution from NetBox. Twin of Participant "
                    "Traffic (sFlow). Generated by gen_nms_dashboards.py — edits "
                    "will be overwritten.")
    d["tags"] = DASH_TAGS + ["snmp"]
    d["links"] = [{"title": "Participant Traffic (sFlow)", "type": "link",
                   "icon": "dashboard", "keepTime": True,
                   "url": "/d/sfmix-peering-traffic/participant-traffic-sflow"}]
    return d


# ── Grafana push ─────────────────────────────────────────────────────


def grafana_headers():
    tok = open(os.environ.get("GRAFANA_TOKEN_FILE",
                              "/home/sfmix/.grafana_weathermap_token")
               ).read().strip()
    return {"Authorization": f"Bearer {tok}"}


def datasource_uid(gurl, hdrs, ds_type):
    for ds in _get_json(f"{gurl}/api/datasources", hdrs):
        if ds["type"] == ds_type:
            return ds["uid"]
    raise RuntimeError(f"no {ds_type} datasource in Grafana")


def pdu_dashboard():
    """Cross-vendor PDU power dashboard, driven entirely by the pdu:* recording
    rules (ServerTech Sentry3 + Raritan PDU2 folded to common base-SI series by
    pdu.rules). Human labels throughout: device, site, vendor and `line` (the
    infeed/inlet id). Two variables: $site scopes the fleet views, $pdu the
    per-unit detail."""
    S = 'site=~"$site"'
    p = []
    y = 0

    # ── Fleet overview ────────────────────────────────────────────────
    p.append(row("Fleet overview", y)); y += 1
    warn_crit = [{"color": "#3d9950", "value": None},
                 {"color": "#e8a33d", "value": 80}, {"color": "#e0226e", "value": 90}]
    red_if_any = [{"color": "#3d9950", "value": None}, {"color": "#e0226e", "value": 1}]
    stats = [
        ("PDUs polled", f'count(pdu:up{{{S}}}) or vector(0)', "none", 0, None),
        ("Unreachable", f'count(pdu:up{{{S}}} == 0) or vector(0)', "none", 0, red_if_any),
        ("Active power", f'sum(pdu:active_power_watts{{{S}}})', "watt", 0, None),
        ("Total current", f'sum(pdu:current_amps{{{S}}})', "amp", 0, None),
        ("Peak load", f'max(pdu:load_pct{{{S}}})', "percent", 0, warn_crit),
        ("Infeeds ≥ 80%", f'count(pdu:load_pct{{{S}}} >= 80) or vector(0)',
         "none", 0, warn_crit),
    ]
    for i, (t, e, u, dec, thr) in enumerate(stats):
        p.append(stat(t, e, {"h": 4, "w": 4, "x": 4 * i, "y": y},
                      unit=u, decimals=dec, thresholds=thr))
    y += 4

    # ── Capacity headroom: every infeed/inlet vs its rated amperage ───
    p.append(row("Capacity headroom", y)); y += 1
    p.append({
        "type": "bargauge",
        "title": "Infeed / inlet load vs rated capacity",
        "description": "pdu:load_pct — measured current as a percentage of the "
                       "infeed/inlet rated amperage. Amber ≥ 80%, red ≥ 90%.",
        "gridPos": {"h": 10, "w": 24, "x": 0, "y": y},
        "datasource": DATASOURCE,
        "targets": [{"refId": "A", "datasource": DATASOURCE,
                     "expr": f'sort_desc(pdu:load_pct{{{S}}})',
                     "legendFormat": "{{device}} · {{line}} ({{vendor}})",
                     "instant": True}],
        "fieldConfig": {"defaults": {
            "unit": "percent", "min": 0, "max": 100, "decimals": 0,
            "thresholds": {"mode": "absolute", "steps": warn_crit}}, "overrides": []},
        "options": {"displayMode": "gradient", "orientation": "horizontal",
                    "showUnfilled": True, "valueMode": "color",
                    "reduceOptions": {"calcs": ["lastNotNull"]}},
    })
    y += 10

    # ── Power distribution by site / by PDU ───────────────────────────
    p.append(row("Power by site", y)); y += 1
    p.append(timeseries(
        "Active power by site", [target(f'pdu:site_active_power_watts{{{S}}}',
                                        "{{site}}")],
        {"h": 8, "w": 12, "x": 0, "y": y}, unit="watt", stack=True, min_val=0))
    p.append(timeseries(
        "Active power by PDU", [target(f'pdu:device_active_power_watts{{{S}}}',
                                       "{{device}} ({{vendor}})")],
        {"h": 8, "w": 12, "x": 12, "y": y}, unit="watt", min_val=0))
    y += 8

    # ── Per-PDU detail (the $pdu variable) ────────────────────────────
    D = 'device=~"$pdu"'
    p.append(row("Per-PDU detail — $pdu", y)); y += 1
    detail_a = [
        ("Current per line", f'pdu:current_amps{{{D}}}', "amp", False),
        ("Load vs capacity", f'pdu:load_pct{{{D}}}', "percent", False),
        ("Active power per line", f'pdu:active_power_watts{{{D}}}', "watt", True),
    ]
    for i, (t, e, u, st) in enumerate(detail_a):
        p.append(timeseries(t, [target(e, "{{device}} · {{line}}")],
                            {"h": 7, "w": 8, "x": 8 * i, "y": y},
                            unit=u, stack=st, min_val=0))
    y += 7
    detail_b = [
        ("Voltage per line", f'pdu:voltage_volts{{{D}}}', "volt", None),
        ("Power factor per line", f'pdu:power_factor{{{D}}}', "none", 1),
        ("Cumulative energy", f'pdu:energy_kwh{{{D}}}', "kwatth", None),
    ]
    for i, (t, e, u, mx) in enumerate(detail_b):
        panel = timeseries(t, [target(e, "{{device}} · {{line}}")],
                           {"h": 7, "w": 8, "x": 8 * i, "y": y}, unit=u)
        if mx is not None:
            panel["fieldConfig"]["defaults"]["max"] = mx
            panel["fieldConfig"]["defaults"]["min"] = 0
        p.append(panel)
    y += 7

    templ = [
        {"name": "site", "label": "Site", "type": "query",
         "datasource": DATASOURCE,
         "query": {"query": "label_values(pdu:up, site)", "refId": "site"},
         "refresh": 2, "sort": 1, "multi": True, "includeAll": True,
         "current": {"text": "All", "value": "$__all"}},
        {"name": "pdu", "label": "PDU", "type": "query",
         "datasource": DATASOURCE,
         "query": {"query": 'label_values(pdu:up{site=~"$site"}, device)',
                   "refId": "pdu"},
         "refresh": 2, "sort": 1, "multi": True, "includeAll": True,
         "current": {"text": "All", "value": "$__all"}},
    ]
    d = dashboard(
        "sfmix-pdu-power", "PDU Power", p, templating=templ,
        description="Cross-vendor PDU power: load headroom, per-site/per-PDU "
                    "draw, and per-infeed current/voltage/power/PF/energy. "
                    "ServerTech (Sentry3) and Raritan (PDU2) are normalised to "
                    "common pdu:* base-SI series by pdu.rules. Generated by "
                    "gen_nms_dashboards.py — edits will be overwritten.")
    d["links"] = [{"title": "PDU Outlets", "type": "link", "icon": "bolt",
                   "url": "/d/sfmix-pdu-outlets/pdu-outlets", "keepTime": True}]
    return d


def pdu_outlets_dashboard():
    """Per-outlet PDU view — the power analogue of the switch Front Panels.
    Raritan PX3 meters every outlet, so it gets a per-outlet current-draw strip
    and trend; ServerTech CDUs are switched-only, so they get a per-outlet
    on/off state timeline. A given PDU is one vendor, so only the matching
    section fills in. Driven by the $pdu variable."""
    D = 'device=~"$pdu"'
    p = []
    y = 0

    # ── Raritan: current draw per outlet ──────────────────────────────
    p.append(row("Current draw per outlet — metered PDUs (Raritan)", y)); y += 1
    grad = [{"color": "#3d9950", "value": None},
            {"color": "#e8a33d", "value": 8}, {"color": "#e0226e", "value": 12}]
    p.append({
        "type": "bargauge",
        "title": "Per-outlet current draw (A) — highest first",
        "description": "pdu:outlet_current_amps for the selected PDU. Only "
                       "outlet-metered PDUs (Raritan) report this.",
        "gridPos": {"h": 11, "w": 24, "x": 0, "y": y},
        "datasource": DATASOURCE,
        "targets": [{"refId": "A", "datasource": DATASOURCE,
                     "expr": f'sort_desc(pdu:outlet_current_amps{{{D}}})',
                     "legendFormat": "outlet {{outlet}} · {{pduName}}",
                     "instant": True}],
        "fieldConfig": {"defaults": {
            "unit": "amp", "min": 0, "decimals": 2,
            "thresholds": {"mode": "absolute", "steps": grad}}, "overrides": []},
        "options": {"displayMode": "gradient", "orientation": "horizontal",
                    "showUnfilled": True, "valueMode": "color",
                    "reduceOptions": {"calcs": ["lastNotNull"]}},
    })
    y += 11
    p.append(timeseries(
        "Per-outlet current over time (A)",
        [target(f'pdu:outlet_current_amps{{{D}}}', "outlet {{outlet}}")],
        {"h": 8, "w": 24, "x": 0, "y": y}, unit="amp", min_val=0))
    y += 8

    # ── ServerTech: outlet on/off state ───────────────────────────────
    p.append(row("Outlet power state — switched PDUs (ServerTech)", y)); y += 1
    p.append({
        "type": "state-timeline",
        "title": "Outlet on/off state",
        "description": "pdu:outlet_on for the selected PDU. Switched CDUs "
                       "(ServerTech) report outlet state but not per-outlet "
                       "current.",
        "gridPos": {"h": 10, "w": 24, "x": 0, "y": y},
        "datasource": DATASOURCE,
        "targets": [target(f'pdu:outlet_on{{{D}}}', "outlet {{outlet}}")],
        "fieldConfig": {"defaults": {
            "custom": {"fillOpacity": 85, "lineWidth": 0},
            "mappings": [{"type": "value", "options": {
                "0": {"text": "Off", "color": C_ADMIN, "index": 0},
                "1": {"text": "On", "color": C_UP, "index": 1}}}],
            "color": {"mode": "thresholds"},
            "thresholds": {"mode": "absolute", "steps": [
                {"color": C_ADMIN, "value": None}, {"color": C_UP, "value": 1}]}},
            "overrides": []},
        "options": {"showValue": "never", "mergeValues": True,
                    "alignValue": "left", "rowHeight": 0.9,
                    "legend": {"displayMode": "list", "placement": "bottom"}},
    })

    templ = [{
        "name": "pdu", "label": "PDU", "type": "query", "datasource": DATASOURCE,
        "query": {"query": "label_values(pdu:up, device)", "refId": "pdu"},
        "refresh": 2, "sort": 1, "multi": False, "includeAll": False,
    }]
    d = dashboard(
        "sfmix-pdu-outlets", "PDU Outlets", p, templating=templ,
        description="Per-outlet PDU view: current draw (Raritan, metered) or "
                    "on/off state (ServerTech, switched). Pick the PDU with the "
                    "variable. Generated by gen_nms_dashboards.py — edits will "
                    "be overwritten.")
    d["links"] = [{"title": "PDU Power", "type": "link", "icon": "bolt",
                   "url": "/d/sfmix-pdu-power/pdu-power", "keepTime": True}]
    return d


def ensure_folder(gurl, hdrs):
    for f in _get_json(f"{gurl}/api/folders", hdrs):
        if f["title"] == FOLDER_TITLE:
            return f["uid"]
    out = _post_json(f"{gurl}/api/folders", {"title": FOLDER_TITLE}, hdrs)
    return out["uid"]


def push(gurl, hdrs, folder_uid, dash, ds_uid, loki_uid=""):
    blob = json.dumps(dash)
    blob = blob.replace("${DS_PROMETHEUS}", ds_uid).replace("${DS_LOKI}", loki_uid)
    payload = {"dashboard": json.loads(blob), "folderUid": folder_uid,
               "overwrite": True,
               "message": "generated by gen_nms_dashboards.py"}
    out = _post_json(f"{gurl}/api/dashboards/db", payload, hdrs)
    log.info("pushed %s -> %s", dash["title"], out.get("url"))


def cleanup_stale(gurl, hdrs, keep_uids):
    """Delete previously-generated dashboards that are no longer produced."""
    url = f"{gurl}/api/search?" + urllib.parse.urlencode(
        {"tag": DASH_TAGS[0], "limit": 200})
    for hit in _get_json(url, hdrs):
        uid = hit.get("uid")
        if uid and uid not in keep_uids:
            req = urllib.request.Request(
                f"{gurl}/api/dashboards/uid/{uid}", method="DELETE",
                headers=hdrs)
            with urllib.request.urlopen(req, timeout=30):
                pass
            log.info("deleted stale dashboard %s (%s)", hit.get("title"), uid)


def main():
    gurl = os.environ.get("GRAFANA_URL", "http://localhost:3000")
    hdrs = grafana_headers()
    ds_uid = datasource_uid(gurl, hdrs, "prometheus")
    loki_uid = datasource_uid(gurl, hdrs, "loki")
    folder = ensure_folder(gurl, hdrs)

    devices_ifnames = []
    for dev in sorted(netbox_devices(), key=lambda d: d["name"]):
        ifnames = live_ifnames(dev["fqdn"])
        if not ifnames:
            log.warning("%s: no live interface series — skipped", dev["fqdn"])
            continue
        devices_ifnames.append((dev, ifnames))

    mirror_faceplate_images([d["model"] for d, _ in devices_ifnames])

    dashboards = [participant_dashboard(), switch_view_dashboard(),
                  optics_dashboard(), optic_lane_dashboard(),
                  front_panels_dashboard(devices_ifnames),
                  pdu_dashboard(), pdu_outlets_dashboard()]
    # Alert landing pages (Loki log views + TLS) — see nms_alert_dashboards.py.
    dashboards += alert_dashboards()
    # Linux/OpenBSD host metrics (node_exporter, job="node") — see nms_node_dashboards.py.
    dashboards += node_dashboards()
    # Long-term metrics (Thanos + Garage, doc 012) — see nms_telemetry_dashboards.py.
    dashboards += telemetry_dashboards()
    # Fleet backups (doc 013) + the storage under them — see nms_backup_dashboards.py.
    dashboards += backup_dashboards()
    # Peering traffic from sflow-rt ixp-metrics (replaces the hand-built
    # "Overall Traffic Breakdown") — see nms_peering_dashboards.py.
    dashboards += peering_dashboards()
    # Per-site temperature/humidity (switch inlets, PDU probes, room sensor)
    # — see nms_environment_dashboards.py.
    dashboards += environment_dashboards()
    # Backbone capacity under failure (doc 021) — see nms_backbone_dashboards.py.
    dashboards += backbone_dashboards()
    for d in dashboards:
        push(gurl, hdrs, folder, d, ds_uid, loki_uid)
    cleanup_stale(gurl, hdrs, {d["uid"] for d in dashboards})
    return 0


if __name__ == "__main__":
    sys.exit(main())
