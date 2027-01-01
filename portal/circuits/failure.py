"""Backbone failure model (design doc 021, "Failure model").

Routes the measured demand between switches over the backbone the way OSPF
does (shortest paths, equal-cost multipath), with nothing failed and then with
each link, circuit, shared-risk group and switch failed in turn. pyNTM does
the routing.

Inputs, all read in-process or from our own Prometheus:

- links: the circuits snapshot's ``backbone`` list (NetBox cable traces, with
  LLDP from the looking glass). A link LLDP says is down is left out.
- cost: each port's ospf_cost in NetBox, else OSPF auto-cost from the link
  speed, as the switches work it out (reference bandwidth REF_BPS).
- demand: the last five minutes of sfmix_backbone_demand_bytes_total from
  sflow-demand, scaled up by each destination switch's sFlow datagram loss.
- shared risk: circuits.shared_risk.counted(), group names and circuit ids.

Results hold switch, port and circuit names and loads only, never routes.
"""
import contextlib
import datetime
import io
import json
import logging
import os
import tempfile
import time

from django.conf import settings

from dashboard import prom_client
from mapbuild import builder

log = logging.getLogger("circuits")

REF_BPS = 3.2e12  # auto-cost reference-bandwidth on the switches: 400G = 8, 100G = 32
LIMIT = 0.8       # doc 021, "Planning rules": no link above 80% after any single failure
DIRECTIONS = ("a_to_z", "z_to_a")

DEMAND_QUERY = "sum by (src, dst) (rate(sfmix_backbone_demand_bytes_total[5m])) * 8"
# Share of each switch's datagrams lost on the way to sflow-demand (sequence gaps).
LOSS_QUERY = ("sum by (switch) (rate(sfmix_sflow_demand_sequence_gaps_total[5m])) / "
              "(sum by (switch) (rate(sfmix_sflow_demand_sequence_gaps_total[5m])) + "
              "sum by (switch) (rate(sfmix_sflow_demand_datagrams_total[5m])))")
MAX_LOSS = 0.5    # beyond this the reading is not worth correcting


def cost(speed_bps):
    return max(1, int(REF_BPS // speed_bps)) if speed_bps else 65535


def link_key(link):
    return "%s %s - %s %s" % (link["a"]["device"], link["a"]["ifname"],
                              link["z"]["device"], link["z"]["ifname"])


def topology(snap):
    """(links in the model, links left out). Each link: key, a, z, speed_bps,
    cost (per direction: the sending port's), circuits (NetBox ids), cids, and why it was left out if it was."""
    ids = {c["cid"]: c["id"] for c in snap.get("circuits", [])}
    used, left_out = [], []
    for l in snap.get("backbone", []):
        link = {"key": link_key(l), "a": l["a"], "z": l["z"], "speed_bps": l["speed_bps"],
                "cost": {d: l[e].get("ospf_cost") or cost(l["speed_bps"]) for d, e in zip(DIRECTIONS, "az")},
                "cids": list(l["path"]),
                "circuits": [ids[c] for c in l["path"] if c in ids]}
        if l.get("lldp") is False:
            left_out.append(dict(link, reason="no LLDP neighbour"))
        elif not l["speed_bps"]:
            left_out.append(dict(link, reason="no speed in NetBox"))
        else:
            used.append(link)
    return used, left_out


def cases(links, snap, groups):
    """Every failure to simulate: [{name, kind, label, links (keys), switch}].
    ``groups`` is shared_risk.counted(): [(name, kind, [circuit ids])]."""
    cid = {c["id"]: c["cid"] for c in snap.get("circuits", [])}
    out = [{"name": "none", "kind": "none", "label": "No failure", "links": [], "switch": None}]
    for l in links:
        out.append({"name": "link:" + l["key"], "kind": "link", "label": l["key"],
                    "links": [l["key"]], "switch": None})
    by_circuit = {}
    for l in links:
        for c in l["circuits"]:
            by_circuit.setdefault(c, []).append(l["key"])
    for c, keys in sorted(by_circuit.items(), key=lambda x: cid.get(x[0], "")):
        out.append({"name": "circuit:" + cid.get(c, str(c)), "kind": "circuit",
                    "label": cid.get(c, str(c)), "links": sorted(keys), "switch": None})
    for name, kind, members in groups:
        keys = sorted({k for c in members for k in by_circuit.get(c, [])})
        out.append({"name": "srlg:" + name, "kind": "srlg",
                    "label": "%s (%s: %s)" % (name, kind, ", ".join(cid.get(c, str(c)) for c in members)),
                    "links": keys, "switch": None})
    for sw in sorted({l[e]["device"] for l in links for e in ("a", "z")}):
        out.append({"name": "switch:" + sw, "kind": "switch", "label": sw,
                    "links": sorted(l["key"] for l in links if sw in (l["a"]["device"], l["z"]["device"])),
                    "switch": sw})
    return out


def simulate(links, demand, failed=(), down_switch=None):
    """Route ``demand`` {(src, dst): bps} with the links in ``failed`` down.
    Returns ({(key, direction): bps}, cut bps). Demand to or from
    ``down_switch`` is dropped, not cut: its participants are offline whatever
    the backbone does."""
    from pyNTM import FlexModel
    failed = set(failed)
    up = [l for l in links if l["key"] not in failed]
    nodes = {l[e]["device"] for l in up for e in ("a", "z")}
    cut, routed = 0.0, {}
    for (s, d), bps in demand.items():
        if s == d or down_switch in (s, d) or bps <= 0:
            continue
        if s in nodes and d in nodes:
            routed[(s, d)] = bps
        else:
            cut += bps
    load = {(l["key"], d): 0.0 for l in links for d in DIRECTIONS}
    if not up or not routed:
        return load, cut
    intfs, names = [], {}
    for i, l in enumerate(up):
        a, z = l["a"], l["z"]
        for here, there, direction in ((a, z, "a_to_z"), (z, a, "z_to_a")):
            intfs.append({"name": here["ifname"], "node": here["device"], "remote_node": there["device"],
                          "cost": l["cost"][direction], "capacity": l["speed_bps"], "circuit_id": i, "failed": False})
            names[(here["device"], here["ifname"])] = (l["key"], direction)
    # Fresh sets: pyNTM's defaults are shared between instances.
    model = FlexModel(set(), set(), set(), set())
    with contextlib.redirect_stdout(io.StringIO()):
        model.add_network_interfaces_from_list(intfs)
        for i, ((s, d), bps) in enumerate(sorted(routed.items())):
            model.add_demand(s, d, bps, name="d%d" % i)
        model.update_simulation()
    for intf in model.interface_objects:
        t = intf.traffic
        if isinstance(t, (int, float)):
            load[names[(intf.node_object.name, intf.name)]] = float(t)
    cut += sum(dm.traffic for dm in model.get_unrouted_demand_objects())
    return load, cut


def fetch_demand(prom):
    """({(src, dst): bps}, {switch: loss share}), demand already scaled up for
    loss at the destination switch, which is where sflow-demand counts it."""
    loss = {}
    for r in prom.query(LOSS_QUERY):
        try:
            v = float(r["value"][1])
        except (KeyError, ValueError):
            continue
        if 0 <= v < MAX_LOSS:
            loss[r["metric"].get("switch")] = v
    demand = {}
    for r in prom.query(DEMAND_QUERY):
        m = r.get("metric", {})
        bps = float(r["value"][1])
        demand[(m["src"], m["dst"])] = bps / (1.0 - loss.get(m["dst"], 0.0))
    return demand, loss


def fetch_actual(links, prom):
    """{(key, direction): bps} from the 5-minute mean of each sending port's
    counters, the same sFlow-RT counters as the Circuits page."""
    ports = {}
    for l in links:
        ports[(builder.traffic_host(l["a"]["device"]), l["a"]["ifname"])] = (l["key"], "a_to_z")
        ports[(builder.traffic_host(l["z"]["device"]), l["z"]["ifname"])] = (l["key"], "z_to_a")
    out = {}
    keys = sorted(ports)
    for i in range(0, len(keys), 12):
        for r in prom.query(prom_client.port_rate_query(keys[i:i + 12], "out")):
            m = r.get("metric", {})
            k = ports.get((m.get("host"), m.get("ifname")))
            if k:
                out[k] = max(out.get(k, 0.0), float(r["value"][1]))
    return out


def run(snap, groups, prom=None, now=None):
    t0 = time.monotonic()
    prom = prom or prom_client.PrometheusClient()
    links, left_out = topology(snap)
    demand, loss = fetch_demand(prom)
    actual = fetch_actual(links, prom)
    nodes = {l[e]["device"] for l in links for e in ("a", "z")}
    unplaced = sum(b for (s, d), b in demand.items() if s != d and not (s in nodes and d in nodes))

    speed = {l["key"]: l["speed_bps"] for l in links}
    results = []
    base = None
    for case in cases(links, snap, groups):
        load, cut = simulate(links, demand, case["links"], case["switch"])
        if case["kind"] == "none":
            base = load
        util = {}
        worst = None
        for (key, d), bps in load.items():
            if key in case["links"]:
                continue
            r = bps / speed[key]
            util.setdefault(key, {})[d] = {"bps": round(bps), "ratio": round(r, 4)}
            if worst is None or r > worst["ratio"]:
                worst = {"link": key, "direction": d, "bps": round(bps), "ratio": round(r, 4)}
        results.append(dict(case, cut_bps=round(cut), worst=worst, util=util,
                            over=bool(worst and worst["ratio"] > LIMIT)))

    rows, err, tot = [], 0.0, 0.0
    for l in links:
        row = dict(l, predicted={}, actual={})
        for d in DIRECTIONS:
            p = (base or {}).get((l["key"], d), 0.0)
            row["predicted"][d] = round(p)
            if (l["key"], d) in actual:
                a = actual[(l["key"], d)]
                row["actual"][d] = round(a)
                err += abs(p - a)
                tot += a
        rows.append(row)

    now = now or datetime.datetime.now(datetime.timezone.utc)
    return {
        "generated_at": now.isoformat(timespec="seconds"),
        "snapshot_at": snap.get("generated_at"),
        "seconds": round(time.monotonic() - t0, 2),
        "ref_bps": REF_BPS,
        "limit": LIMIT,
        "demand": {"total_bps": round(sum(b for (s, d), b in demand.items() if s != d)),
                   "pairs": len(demand), "unplaced_bps": round(unplaced),
                   "loss": {k: round(v, 4) for k, v in sorted(loss.items())}},
        "model_error": {"abs_bps": round(err), "actual_bps": round(tot),
                        "ratio": round(err / tot, 4) if tot else None},
        "links": rows,
        "left_out": left_out,
        "cases": results,
    }


def write(result, path=None):
    path = path or settings.CIRCUITS_FAILURES_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".failures-")
    with os.fdopen(fd, "w") as f:
        json.dump(result, f)
    os.replace(tmp, path)


def load(fixtures=None):
    """The latest results, or None. In offline dev (DEBUG + LG_USE_FIXTURES)
    the synthetic fixture."""
    path = settings.CIRCUITS_FAILURES_PATH
    if getattr(settings, "LG_USE_FIXTURES", False) if fixtures is None else fixtures:
        path = os.path.join(os.path.dirname(__file__), "devmock", "failures.json")
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
