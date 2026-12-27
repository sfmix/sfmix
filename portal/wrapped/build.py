"""Works out a year's numbers for SFMIX Wrapped (design doc 024).

Everything comes from Thanos, plus NetBox for join dates and the IX-F export for names
and ports. Queries run one at a time over short windows: metrics.sfo02 has run out of
memory on heavy ones.

Directions are the network's own: "sent" is what it sent into the exchange (the
switch port's "in" counter), "received" is what it got back.
"""
import re
from collections import defaultdict
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import httpx

TZ = ZoneInfo("America/Los_Angeles")
HOUR = 3600
DAY = 24 * HOUR
WEEK = 7 * DAY
# A pair counts as peers in a week when it averages more than this, both ways together.
PEER_FLOOR_BPS = 1000
# sFlow is scraped every 5 seconds.
SFLOW_SAMPLES_PER_WEEK = WEEK // 5
# Thanos has hourly data for the pair matrix only once blocks are 10 days old. Newer
# weeks would read every 5-second sample of every pair.
MATRIX_LAG = 11 * DAY
# A pair is "new" only after this much history without it.
NEW_PEER_BASELINE = 13 * WEEK
TOP_PEERS = 5
# Less than this on a port is keepalives, not a network in service.
QUIET_PORT_BPS = 100_000
# SFMIX itself and its route servers are not participants.
OWN_ASNS = {12276, 63055}


class Thanos:
    def __init__(self, url):
        self.client = httpx.Client(base_url=url.rstrip("/"), timeout=60)

    def _get(self, path, **params):
        r = self.client.get("/api/v1/" + path, params={**params, "partial_response": "false"})
        body = r.json()
        if body.get("status") != "success":
            raise RuntimeError("Thanos: %s" % body.get("error", r.status_code))
        return body["data"]["result"]

    def span(self, query, start, end, step, resolution="5m", chunk=WEEK):
        """Range query, a week at a time unless told otherwise: {labels: {t: value}} with labels as a sorted tuple."""
        out = defaultdict(dict)
        t = start
        while t <= end:
            stop = min(t + chunk - step, end)
            for r in self._get("query_range", query=query, start=t, end=stop, step=step,
                               max_source_resolution=resolution):
                out[tuple(sorted(r["metric"].items()))].update((int(a), float(b)) for a, b in r["values"])
            t += chunk
        return out


def year_bounds(year):
    return (int(datetime(year, 1, 1, tzinfo=TZ).timestamp()),
            int(datetime(year + 1, 1, 1, tzinfo=TZ).timestamp()))


def hours_of(t):
    """A sample at ``t`` covers the hour before it: that hour, local time."""
    return datetime.fromtimestamp(t - HOUR, TZ)


def total_bytes(hourly):
    return sum(hourly.values()) * HOUR / 8


def by_day(hourly):
    """[{"d": "2026-07-14", "avg": bps}] for days with at least 20 hours of data."""
    days = defaultdict(list)
    for t, v in hourly.items():
        days[hours_of(t).date().isoformat()].append(v)
    return [{"d": d, "avg": round(sum(v) / len(v))} for d, v in sorted(days.items()) if len(v) >= 20]


def by_week_hour(hourly):
    """7 rows (Monday first) of 24 averages, local time; 0 where there is no data."""
    cells = defaultdict(list)
    for t, v in hourly.items():
        h = hours_of(t)
        cells[h.weekday(), h.hour].append(v)
    return [[round(sum(c) / len(c)) if (c := cells.get((d, h))) else 0 for h in range(24)] for d in range(7)]


def peak(thanos, query, hourly_max):
    """The highest reading and when, to 5 minutes, given the hourly maxima of ``query``."""
    if not hourly_max:
        return None
    t = max(hourly_max, key=hourly_max.get)
    series = thanos.span("max_over_time((%s)[5m:])" % query, t - HOUR + 300, t, 300)
    fine = next(iter(series.values()), {})
    # Hours filled in from elsewhere have no such detail.
    at = max(fine, key=fine.get) if any(fine.values()) else t
    return {"bps": round(hourly_max[t]), "at": datetime.fromtimestamp(at, TZ).isoformat()}


def canonical(asn, renumbered):
    asn = int(asn)
    return renumbered.get(asn, asn)


def merge(series, renumbered, how):
    """Sum (or max) series by network, following renumbered ASNs."""
    out = defaultdict(dict)
    for labels, values in series.items():
        mine = out[canonical(dict(labels)["asn"], renumbered)]
        for t, v in values.items():
            mine[t] = how(mine[t], v) if t in mine else v
    return out


def late_ports(thanos, asns, start, end):
    """{(asn, (host, port, ...)): [t]} for hours when a network's port was not yet recorded as its own.

    NetBox says whose port is whose, and a move can reach it days late. The switch's own
    label, "Peer: Example (AS64496)", is right from the start. A LAG and its subinterfaces
    count as one port, or recorded traffic would be added twice.
    """
    def port(labels):
        return labels["host"], labels["ifname"].split(".")[0]

    recorded = defaultdict(set)
    for labels, values in thanos.span(
            'max by (host, ifname) (max_over_time(sfmix_peering_port_info{port_role="peering_port"}[1h]))',
            start, end, HOUR).items():
        recorded[port(dict(labels))].update(values)
    if not recorded:
        return {}
    began = min(map(min, recorded.values()))
    labelled = 'job="snmp-eos",ifAlias=~"Peer:.*"'
    missed = defaultdict(set)
    for labels, values in thanos.span(
            "max by (host, ifname, ifAlias) (rate(ifHCInOctets{%s}[1h]) + rate(ifHCOutOctets{%s}[1h])) * 8 > %d"
            % (labelled, labelled, QUIET_PORT_BPS),
            start, end, HOUR).items():
        labels = dict(labels)
        named = re.search(r"\(AS(\d+)\)", labels["ifAlias"])
        if named and int(named[1]) in asns:
            late = {t for t in values if t > began} - recorded[port(labels)]
            if late:
                missed[int(named[1]), labels["host"], labels["ifname"]] |= late
    out = defaultdict(set)
    for (asn, host, ifname), late in missed.items():
        # A subinterface's traffic is already in its parent's.
        if "." not in ifname or (asn, host, ifname.split(".")[0]) not in missed:
            out[asn] |= {(t, host, ifname) for t in late}
    return out


def fill_late_ports(thanos, flows, late):
    """Adds what ``late_ports`` found to ``flows``."""
    for asn, found in late.items():
        for host, ifname in sorted({f[1:] for f in found}):
            hours = {t for t, *where in found if where == [host, ifname]}
            for key, way in (("sent", "In"), ("received", "Out")):
                rate = 'rate(ifHC%sOctets{job="snmp-eos",host="%s",ifname="%s"}[%%s]) * 8' % (way, host, ifname)
                for stat, query in (("avg", rate % "1h"), ("max", "max_over_time((%s)[1h:1m])" % (rate % "2m"))):
                    mine = flows[key, stat][asn]
                    for values in thanos.span(query, min(hours), max(hours), HOUR, "0s").values():
                        for t in hours & values.keys():
                            mine[t] = mine.get(t, 0) + values[t]


def pair_weeks(thanos, asns, start, end, renumbered, log=lambda s: None):
    """[(week start, {(low asn, high asn): bps both ways})] from the sFlow pair matrix.

    One destination at a time over the whole year: what costs Thanos is opening many
    pairs at once (every pair takes 20 seconds even for one day), not the time covered.

    A pair has samples only while it has traffic, and avg_over_time skips the gaps, so one
    burst would pass for a week of traffic. Dividing the sum by a whole week counts gaps as zero.
    """
    weeks = defaultdict(lambda: defaultdict(float))
    asns = [*asns, *renumbered]
    for i, dst in enumerate(asns, 1):
        found = thanos.span('sum by (src_asn) (sum_over_time(sflow_ixp_peering_bps{dst_asn="%d"}[7d]))' % dst,
                            start + WEEK, end, WEEK, "1h", chunk=end)
        b = canonical(dst, renumbered)
        for labels, values in found.items():
            a = canonical(dict(labels).get("src_asn") or 0, renumbered)
            if a and a != b and a not in OWN_ASNS:
                for t, total in values.items():
                    weeks[t - WEEK][min(a, b), max(a, b)] += total / SFLOW_SAMPLES_PER_WEEK
        if i % 20 == 0 or i == len(asns):
            log("peers: %d of %d networks" % (i, len(asns)))
    return [(t, {pair: bps for pair, bps in pairs.items() if bps > PEER_FLOOR_BPS}) for t, pairs in sorted(weeks.items())]


def peers_of(asn, weeks, names):
    """How many networks ``asn`` exchanged traffic with, its top peers by share, and new ones."""
    volume, first, own_first = defaultdict(float), {}, None
    for start, pairs in weeks:
        for (a, b), bps in pairs.items():
            if asn not in (a, b):
                continue
            other = b if a == asn else a
            volume[other] += bps
            first.setdefault(other, start)
            own_first = own_first or start
    # A left or unnamed network still counts; only named ones are shown.
    total = sum(volume.values())
    top = [{"asn": o, "name": names[o], "share": round(volume[o] / total, 4)}
           for o in sorted(volume, key=volume.get, reverse=True) if o in names][:TOP_PEERS]
    new = []
    if own_first is not None and weeks:
        cutoff = max(weeks[0][0], own_first) + NEW_PEER_BASELINE
        new = [{"asn": o, "name": names[o]} for o in sorted(first, key=lambda o: -volume[o])
               if first[o] >= cutoff and o in names]
    return {"count": len(volume), "top": top, "new": new}


def build(year, thanos, ixf, tenants, renumbered=None, not_joined=(), now=None, log=lambda s: None,
          nicknames=None, counters=None):
    """The whole file for ``year``. ``ixf`` is the parsed IX-F export, ``tenants`` NetBox's.

    ``nicknames`` {asn: name} replaces formal names. ``counters`` {asn: {"sent" or "received":
    {"avg" or "max": {t: bps}}}} supplies hours that Prometheus did not record.
    """
    renumbered = renumbered or {}
    start, end = year_bounds(year)
    now = int(now or datetime.now(TZ).timestamp())
    complete = now >= end
    end = min(end, now // HOUR * HOUR)
    first_sample = start + HOUR

    members = {m["asnum"]: m for m in ixf["member_list"] if m["asnum"] not in OWN_ASNS}
    names = {a: (nicknames or {}).get(a, m["name"]) for a, m in members.items()}

    log("exchange total")
    total = "sfmix:ixp_bps:total"
    ex_avg = next(iter(thanos.span("avg_over_time(%s[1h])" % total, first_sample, end, HOUR).values()), {})
    ex_max = next(iter(thanos.span("max_over_time(%s[1h])" % total, first_sample, end, HOUR).values()), {})
    if not ex_avg:
        raise RuntimeError("no exchange total in Thanos for %d" % year)

    flows = {}
    for key, metric in (("sent", "sfmix:participant_bps:in"), ("received", "sfmix:participant_bps:out")):
        for stat in ("avg", "max"):
            log("networks: %s %s" % (key, stat))
            s = thanos.span("sum by (asn) (%s_over_time(%s[1h]))" % (stat, metric), first_sample, end, HOUR)
            flows[key, stat] = merge(s, renumbered, max if stat == "max" else lambda a, b: a + b)

    log("ports recorded late")
    before = {asn: dict(v) for asn, v in flows["sent", "avg"].items()}
    late = late_ports(thanos, set(names), first_sample, end)
    for asn, found in sorted(late.items()):
        ports = sorted({"%s %s" % f[1:] for f in found})
        log("  AS%d: %d hours on %s" % (asn, len({f[0] for f in found}), ", ".join(ports)))
    fill_late_ports(thanos, flows, late)
    for asn, ways in (counters or {}).items():
        for key, stats in ways.items():
            for stat, values in stats.items():
                mine = flows[key, stat][asn]
                mine.update({t: v for t, v in values.items() if first_sample <= t <= end and t not in mine})
    # The exchange total missed the same traffic. Its record is left as measured.
    for asn, values in flows["sent", "avg"].items():
        for t, v in values.items():
            if t in ex_avg:
                ex_avg[t] += v - before.get(asn, {}).get(t, 0)

    weeks_from = int(datetime(year, 1, 5, tzinfo=TZ).timestamp())
    weeks = [w for w in pair_weeks(thanos, sorted(names), weeks_from, min(end, now - MATRIX_LAG),
                                    renumbered, log) if w[1]]
    if weeks and weeks[0][0] > weeks_from:
        weeks = weeks[1:]  # recording began partway through this week

    def running(asn):
        """Has carried traffic lately. A newcomer whose port never came up, or who already left, is not announced."""
        return any(v for k in ("sent", "received") for t, v in flows[k, "avg"].get(asn, {}).items() if t > end - 14 * 24 * HOUR)

    joined = {}
    for t in tenants:
        asn = (t.get("custom_fields") or {}).get("as_number")
        if asn in names and running(asn) and t["created"][:4] == str(year) \
                and asn not in not_joined and asn not in renumbered.values():
            joined[asn] = t["created"][:10]

    networks = {}
    for asn in sorted(names):
        sent, received = flows["sent", "avg"].get(asn, {}), flows["received", "avg"].get(asn, {})
        if not sent and not received:
            continue
        both = {t: sent.get(t, 0) + received.get(t, 0) for t in {*sent, *received}}
        busiest = max(("sent", "received"), key=lambda k: max(flows[k, "max"].get(asn, {0: 0}).values()))
        asns = [asn] + [old for old, new in renumbered.items() if new == asn]
        q = "sum(sfmix:participant_bps:%s{asn=~\"%s\"})" % (
            "in" if busiest == "sent" else "out", "|".join(map(str, asns)))
        top = peak(thanos, q, flows[busiest, "max"].get(asn, {}))
        if top:
            hour = max(flows[busiest, "max"][asn], key=flows[busiest, "max"][asn].get)
            top.update(direction=busiest, exchange_bps=round(ex_avg.get(hour, 0)))
        networks[str(asn)] = {
            "asn": asn, "name": names[asn], "joined": joined.get(asn),
            "since": hours_of(min(both)).date().isoformat(),
            "sent_bytes": round(total_bytes(sent)), "received_bytes": round(total_bytes(received)),
            "peak": top, "days": by_day(both), "week": by_week_hour(both),
            "peers": peers_of(asn, weeks, names),
        }
    log("%d networks" % len(networks))

    pairs = {p for _, week in weeks for p in week}
    return {
        "year": year, "complete": complete,
        "built": datetime.fromtimestamp(now, TZ).isoformat(),
        "exchange": {
            "since": hours_of(min(ex_avg)).date().isoformat(),
            "until": hours_of(max(ex_avg)).date().isoformat(),
            "bytes": round(total_bytes(ex_avg)),
            "peak": peak(thanos, total, ex_max),
            "days": by_day(ex_avg), "week": by_week_hour(ex_avg),
            "networks": len(names),
            "sites": len({s["colo"] for i in ixf["ixp_list"] for s in i.get("switch", []) if s.get("colo")}),
            "capacity_bps": sum(i["if_speed"] for m in members.values()
                                for c in m["connection_list"] for i in c.get("if_list", [])) * 10**6,
            "pairs": len(pairs),
            "pairs_since": datetime.fromtimestamp(weeks[0][0], TZ).date().isoformat() if weeks else None,
            "joined": [{"asn": a, "name": names[a], "on": d} for a, d in sorted(joined.items(), key=lambda x: x[1])],
        },
        "networks": networks,
    }
