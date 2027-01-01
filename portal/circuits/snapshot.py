"""The Circuits page's read-only snapshot of NetBox, with utilization.

Design doc 020, "What lives where": NetBox is the source of truth and the
portal keeps no second copy. This snapshot is the short-lived cache the doc
allows for page speed: built by a scheduled job (tasks.refresh_snapshot), never
edited, replaced whole on every run.

Links are found the way the map builder finds them (mapbuild.builder
.netbox_topology): every core port's NetBox cable trace, and the circuits on
its path. A path that chains circuits through a passive site puts the link on
each of them. Utilization is the 30-day p95 and peak of 5-minute means, from
the sFlow-RT interface counters in Prometheus.
"""
import datetime
import json
import logging
import os
import tempfile

from django.conf import settings

from dashboard import prom_client
from dashboard.lg_client import LookingGlassClient
from mapbuild import builder

from . import checks, routes

log = logging.getLogger("circuits")

# Ports per Prometheus query: keeps each 30-day subquery well under the
# server's sample limit.
PROM_CHUNK = 12

DIRECTIONS = ("a_to_z", "z_to_a")


def _choice(v):
    return (v or {}).get("value") if isinstance(v, dict) else v


def _termination(t, sites):
    """A circuit termination as the page shows it."""
    site = t.get("termination") if t.get("termination_type") == "dcim.site" else None
    peers = t.get("link_peers") or []
    peer = peers[0] if peers else None
    peer_out = None
    if peer:
        kind = (t.get("link_peers_type") or "").split(".")[-1]  # interface, frontport, ...
        dev = (peer.get("device") or {}).get("name")
        name = peer.get("name") or peer.get("display")
        if kind == "circuittermination":
            label = "%s side %s" % ((peer.get("circuit") or {}).get("cid"), peer.get("term_side"))
        else:
            label = " ".join(x for x in (dev, name) if x)
        peer_out = {"kind": kind, "device": dev, "name": name, "label": label,
                    "description": peer.get("description") or ""}
    slug = site.get("slug") if site else None
    return {
        "site": slug,
        "site_name": sites.get(slug, {}).get("name") if slug else None,
        "site_status": sites.get(slug, {}).get("status") if slug else None,
        "other": None if site else (t.get("termination") or {}).get("display"),
        "xconnect_id": t.get("xconnect_id") or "",
        "pp_info": t.get("pp_info") or "",
        "cable": (t.get("cable") or {}).get("label") or (t.get("cable") or {}).get("display"),
        "peer": peer_out,
        "mark_connected": bool(t.get("mark_connected")),
    }


def _link(a, z, speed_bps, path):
    end = lambda p: {"device": p[0], "ifname": p[1]} if p else None  # noqa: E731
    return {"a": end(a), "z": end(z), "speed_bps": speed_bps,
            "path": [p["cid"] for p in path], "util": {}}


def links_by_circuit(topology, speeds, port_circuits, circuit_sites):
    """{circuit id: [link]} from the traced topology.

    ``circuit_sites`` maps circuit id -> (a_site, z_site), used to orient each
    link so its "a" end is on the circuit's A side where it can be."""
    out = {}
    linked = set()

    def orient(cid, a, z):
        a_site, z_site = circuit_sites.get(cid, (None, None))
        if z and (builder.site_of(z[0]) == a_site or builder.site_of(a[0]) == z_site) \
                and builder.site_of(a[0]) != a_site:
            return z, a
        return a, z

    for l in sorted(topology.get("links", {}).values(),
                    key=lambda l: (l["node1"], l["port1"])):
        p1, p2 = (l["node1"], l["port1"]), (l["node2"], l["port2"])
        path = port_circuits.get(p1) or port_circuits.get(p2) or []
        if not path:
            continue
        linked.update((p1, p2))
        speed = speeds.get(p1) or speeds.get(p2) or 0
        for c in path:
            a, z = orient(c["id"], p1, p2)
            out.setdefault(c["id"], []).append(_link(a, z, speed, path))
    # A port whose trace reaches a circuit but no far switch: the circuit ends
    # at a passive site, and the onward span is not patched yet.
    for port, path in sorted(port_circuits.items()):
        if port in linked:
            continue
        for c in path:
            out.setdefault(c["id"], []).append(_link(port, None, speeds.get(port) or 0, path))
    return out


def backbone_links(topology, speeds, port_circuits, lldp, lldp_devices):
    """Every traced link between two IXP switches, with or without circuits
    under it: the failure model's topology (design doc 021). ``lldp`` is True
    when either end sees the other, False when an end reports LLDP but not
    this neighbour, and None when neither end reported LLDP. Each end's
    ``ospf_cost`` is the cost set in NetBox, None for auto-cost."""
    out = []
    for l in topology.get("links", {}).values():
        costs = {(l["node1"], l["port1"]): l.get("cost1"), (l["node2"], l["port2"]): l.get("cost2")}
        ends = sorted(costs)
        if any(d.endswith(".transit") for d, _ in ends):
            continue  # AS40271 routers (ar1.scl02.transit) are not in the IXP underlay
        (a, ai), (z, zi) = ends
        path = port_circuits.get(ends[0]) or port_circuits.get(ends[1]) or []
        if lldp.get((a, ai)) == (z, zi) or lldp.get((z, zi)) == (a, ai):
            seen = True
        elif lldp_devices and (a in lldp_devices or z in lldp_devices):
            seen = False
        else:
            seen = None  # neither switch reported LLDP: unknown, not down
        out.append({"a": {"device": a, "ifname": ai, "ospf_cost": costs[ends[0]]},
                    "z": {"device": z, "ifname": zi, "ospf_cost": costs[ends[1]]},
                    "speed_bps": speeds.get(ends[0]) or speeds.get(ends[1]) or 0,
                    "path": [p["cid"] for p in path], "lldp": seen})
    out.sort(key=lambda l: (l["a"]["device"], l["a"]["ifname"]))
    return out


def _prom_port(p):
    return (builder.traffic_host(p["device"]), p["ifname"])


def fetch_port_stats(ports, prom=None):
    """{(host, ifname): {"out": {"p95", "max"}, "in": {...}}} in bps."""
    prom = prom or prom_client.PrometheusClient()
    ports = sorted(set(ports))
    stats = {}
    for i in range(0, len(ports), PROM_CHUNK):
        chunk = ports[i:i + PROM_CHUNK]
        for direction in ("out", "in"):
            for stat in ("p95", "max"):
                q = prom_client.port_stat_query(chunk, direction, stat)
                for r in prom.query(q):
                    m = r.get("metric", {})
                    key = (m.get("host"), m.get("ifname"))
                    v = float(r["value"][1])
                    d = stats.setdefault(key, {}).setdefault(direction, {})
                    # a port that flapped has one series per oper status: keep the max
                    d[stat] = max(d.get(stat, 0.0), v)
    return stats


def apply_utilization(circuits, stats):
    """Fill each link's util from the per-port stats, and each circuit's
    worst-direction summary. A→Z is what the A end sends (else what the Z end
    receives); Z→A the reverse."""
    for c in circuits:
        worst = None
        for link in c["links"]:
            a = stats.get(_prom_port(link["a"])) if link["a"] else None
            z = stats.get(_prom_port(link["z"])) if link["z"] else None
            spd = link["speed_bps"] or 0
            for d, (a_dir, z_dir) in zip(DIRECTIONS, (("out", "in"), ("in", "out"))):
                s = (a or {}).get(a_dir) or (z or {}).get(z_dir)
                if not s:
                    continue
                u = {"p95_bps": round(s.get("p95", 0)), "peak_bps": round(s.get("max", 0))}
                if spd:
                    u["p95_pct"] = round(100.0 * u["p95_bps"] / spd, 1)
                    u["peak_pct"] = round(100.0 * u["peak_bps"] / spd, 1)
                link["util"][d] = u
                if "p95_pct" in u and (worst is None or u["p95_pct"] > worst["p95_pct"]):
                    worst = dict(u, direction=d)
        c["util"] = worst


def _bare(name):
    """switch01.scl02.sfmix.org -> switch01.scl02 (NetBox device names)."""
    suffix = "." + builder.DEVICE_DOMAIN
    return name[:-len(suffix)] if name and name.endswith(suffix) else name


def fetch_lldp(lg=None):
    """({(device, ifname): (far device, far ifname)}, devices with neighbours).

    Anonymous: the looking glass shows core ports to everyone, so the job needs
    no user's token. A device with no neighbours at all counts as silent."""
    lg = lg or LookingGlassClient()
    lldp, devices = {}, set()
    for d in lg.get_lldp_neighbors():
        entries = (d.get("data") or []) if d.get("success", True) else []
        dev = _bare(d.get("device"))
        for e in entries:
            if e.get("local_interface") and e.get("neighbor_device") and e.get("neighbor_port"):
                lldp[(dev, e["local_interface"])] = (_bare(e["neighbor_device"]), e["neighbor_port"])
                devices.add(dev)
    return lldp, devices


def load_map_tokens(path=None):
    """Normalized circuit ids on the network map, or None if it is not built."""
    try:
        with open(path or settings.MAP_LINKS_OUTPUT) as f:
            links = json.load(f).get("links", {})
    except (OSError, ValueError):
        return None
    return {t for meta in links.values() for t in meta.get("circuit") or []}


def _tracer(S, api):
    """trace_far(device, ifname) -> (far (device, ifname) | None, [circuit cids])."""
    def trace_far(dev, ifn):
        r = S.get(api + "/dcim/interfaces/", params={"device": dev, "name": ifn}, timeout=40).json()
        found = r.get("results") or []
        if not found:
            return None, []
        tr = S.get("%s/dcim/interfaces/%d/trace/" % (api, found[0]["id"]), timeout=40).json() or []
        cids = []
        for hop in tr:
            for side in (hop[0], hop[2]):
                for nd in side or []:
                    c = nd.get("circuit")
                    if isinstance(c, dict) and c["cid"] not in cids:
                        cids.append(c["cid"])
        far = tr[-1][2] if tr else None
        node = far[0] if far else None
        if not node or "/dcim/interfaces/" not in (node.get("url") or ""):
            return None, cids
        return ((node.get("device") or {}).get("name"), node.get("name")), cids
    return trace_far


def build_snapshot(now=None):
    nb, S, api = builder._netbox_session()
    topology, speeds, port_circuits = builder.netbox_topology(nb, S, api)
    sites = {s["slug"]: {"name": s.get("description") or s.get("facility") or s["name"],
                         "lon": s.get("longitude"), "lat": s.get("latitude"),
                         "status": _choice(s.get("status"))}
             for s in builder.nb_get_all(S, api, "/dcim/sites/")}
    terms = {}
    for t in builder.nb_get_all(S, api, "/circuits/circuit-terminations/"):
        terms.setdefault(t["circuit"]["id"], {})[t["term_side"]] = _termination(t, sites)

    raw = builder.nb_get_all(S, api, "/circuits/circuits/")
    circuit_sites = {c["id"]: ((terms.get(c["id"], {}).get("A") or {}).get("site"),
                               (terms.get(c["id"], {}).get("Z") or {}).get("site")) for c in raw}
    links = links_by_circuit(topology, speeds, port_circuits, circuit_sites)

    ui = settings.IXP_NETBOX_URL.rstrip("/")
    circuits = []
    for c in raw:
        circuits.append({
            "id": c["id"],
            "cid": c["cid"],
            "provider": (c.get("provider") or {}).get("name"),
            "provider_id": (c.get("provider") or {}).get("id"),
            "provider_slug": (c.get("provider") or {}).get("slug"),
            "type": (c.get("type") or {}).get("name"),
            "type_slug": (c.get("type") or {}).get("slug"),
            "status": _choice(c.get("status")),
            "description": c.get("description") or "",
            "commit_rate_kbps": c.get("commit_rate"),
            "install_date": c.get("install_date"),
            "termination_date": c.get("termination_date"),
            "tags": sorted(t.get("name") for t in c.get("tags") or []),
            "last_updated": c.get("last_updated"),
            "netbox_url": "%s/circuits/circuits/%d/" % (ui, c["id"]),
            "terminations": terms.get(c["id"], {}),
            "links": links.get(c["id"], []),
            "util": None,
        })

    util_error, sflow_ports = None, None
    ports = [_prom_port(p) for c in circuits for l in c["links"] for p in (l["a"], l["z"]) if p]
    try:
        stats = fetch_port_stats(ports)
        apply_utilization(circuits, stats)
        sflow_ports = {(_bare(h), i) for h, i in stats}
    except Exception as e:  # the page still works without utilization
        log.warning("circuit utilization unavailable", exc_info=True)
        util_error = str(e)

    lldp, lldp_devices, lldp_error = {}, None, None
    try:
        lldp, lldp_devices = fetch_lldp()
    except Exception as e:
        log.warning("LLDP from the looking glass unavailable", exc_info=True)
        lldp_error = str(e)

    try:
        route_summary = routes.summary()
    except Exception:
        log.warning("route store unavailable", exc_info=True)
        route_summary = None
    ctx = checks.Context(lldp=lldp, lldp_devices=lldp_devices, sflow_ports=sflow_ports,
                         map_tokens=load_map_tokens(), routes=route_summary)
    for c in circuits:
        c["checks"] = checks.run(c, ctx)

    fabric = []
    if lldp_devices is not None:
        netbox_links = {frozenset([(l["node1"], l["port1"]), (l["node2"], l["port2"])])
                        for l in topology.get("links", {}).values()}
        excluded = {c["cid"] for c in circuits if "Map: Exclude" in c["tags"]}
        fabric = checks.fabric_findings(
            lldp, {n: builder.site_of(n) for n in topology.get("nodes", {})},
            netbox_links, excluded, _tracer(S, api))

    now = now or datetime.datetime.now(datetime.timezone.utc)
    return {
        "generated_at": now.isoformat(timespec="seconds"),
        "netbox_url": ui,
        "utilization": {"window": "30d", "stat": "p95 of 5-minute means", "error": util_error},
        "lldp_error": lldp_error,
        "fabric": fabric,
        "circuits": circuits,
        "backbone": backbone_links(topology, speeds, port_circuits, lldp, lldp_devices),
        # Building locations (public, like the map's sites): route mining anchors on them.
        "sites": {slug: sites[slug] for slug in sorted({t.get("site") for c in circuits
                                                      for t in c["terminations"].values()} - {None})
                  if slug in sites},
    }


def write_snapshot(snap, path=None):
    path = path or settings.CIRCUITS_SNAPSHOT_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".snapshot-")
    with os.fdopen(fd, "w") as f:
        json.dump(snap, f)
    os.replace(tmp, path)


def load_snapshot(fixtures=None):
    """The latest snapshot, or None if none has been built. In offline dev
    (DEBUG + LG_USE_FIXTURES) the synthetic fixture instead."""
    path = settings.CIRCUITS_SNAPSHOT_PATH
    if getattr(settings, "LG_USE_FIXTURES", False) if fixtures is None else fixtures:
        path = os.path.join(os.path.dirname(__file__), "devmock", "snapshot.json")
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
