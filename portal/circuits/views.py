"""The Circuits page (design doc 020, "Circuits page").

One page: a filtered table of circuits, and the detail of the chosen one beside
it. Read-only for now; the actions in the doc's user stories come later. Data
comes from the snapshot (snapshot.py), refreshed by a scheduled job.

Every view here carries a policy decorator (policy.py); tests enforce it.
"""
import datetime
import math
import re
import time
from urllib.parse import urlencode

from django.conf import settings
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from dashboard import prom_client
from mapbuild import builder

from . import checks, policy, routes, shared_risk
from .models import CircuitEvent
from .snapshot import load_snapshot
from .tasks import TASK_FUNC

DEFAULT_TYPES = ("dark-fiber", "transport")
HIDDEN_BY_DEFAULT = ("decommissioned",)

# NetBox status -> stage name on the page (doc 020 lifecycle).
STAGES = [
    ("planned", "Planned"),
    ("provisioning", "Ordered"),
    ("active", "Active"),
    ("deprovisioning", "Retiring"),
    ("decommissioned", "Decommissioned"),
]
STAGE_NAMES = dict(STAGES) | {"offline": "Offline"}
STATUS_ORDER = ["active", "offline", "provisioning", "planned", "deprovisioning", "decommissioned"]

NEXT_STEPS = {
    "planned": [("Order", "Record the carrier's circuit ID; moves it to Ordered."),
                ("Cancel", "Never ordered; moves it to Decommissioned.")],
    "provisioning": [("Activate", "Terminations and cables at both ends, every link traced "
                                  "from switch to switch, and LLDP agrees.")],
    "active": [("Mark offline", "A long outage or carrier work; needs the carrier's ticket."),
               ("Start retirement", "Moves it to Retiring.")],
    "offline": [("Restore", "The same checks as Activate.")],
    "deprovisioning": [("Decommission", "Once its links carry no traffic and the carrier "
                                        "confirms the disconnect.")],
    "decommissioned": [],
}

PLACEHOLDER_RE = re.compile(r"-placeholder-\d+$")


def _speed_label(bps):
    if not bps:
        return "?"
    g = bps / 1e9
    return "%gG" % g if g >= 1 else "%gM" % (bps / 1e6)


def _carries(c):
    """Short text for the Carries column."""
    links = c["links"]
    if not links:
        return ""
    counts = {}
    for l in links:
        counts[_speed_label(l["speed_bps"])] = counts.get(_speed_label(l["speed_bps"]), 0) + 1
    return " + ".join("%d × %s" % (n, s) if n > 1 else s for s, n in sorted(counts.items()))


def _other_use(c):
    """What a circuit with no backbone link connects to, from its terminations."""
    for side in ("A", "Z"):
        peer = (c["terminations"].get(side) or {}).get("peer")
        if peer and peer["kind"] == "interface":
            return "%s %s" % (peer["device"], peer["name"])
    return ""


def _util_level(pct):
    if pct is None:
        return "none"
    return "high" if pct >= 80 else ("warm" if pct >= 50 else "ok")


def _when(iso):
    """ISO-8601 from NetBox or the snapshot -> "YYYY-MM-DD HH:MM UTC"."""
    try:
        dt = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _decorate(c):
    c["last_updated_utc"] = _when(c.get("last_updated"))
    t = c["terminations"]
    c["a_site"] = (t.get("A") or {}).get("site") or (t.get("A") or {}).get("other")
    c["z_site"] = (t.get("Z") or {}).get("site") or (t.get("Z") or {}).get("other")
    c["carries"] = _carries(c)
    c["other_use"] = "" if c["links"] else _other_use(c)
    c["stage"] = STAGE_NAMES.get(c["status"], c["status"])
    c["placeholder"] = bool(PLACEHOLDER_RE.search(c["cid"] or ""))
    order = {checks.FAIL: 0, checks.WARN: 1, checks.PASS: 2}
    c["checks"] = sorted(c.get("checks", []), key=lambda r: (order.get(r["status"], 3), r["title"]))
    c["checks_fail"] = sum(1 for r in c["checks"] if r["status"] == checks.FAIL)
    c["checks_warn"] = sum(1 for r in c["checks"] if r["status"] == checks.WARN)
    u = c.get("util")
    c["util_level"] = _util_level(u["p95_pct"] if u else None)
    for l in c["links"]:
        for d in ("a_to_z", "z_to_a"):
            if d in l["util"]:
                l["util"][d]["level"] = _util_level(l["util"][d].get("p95_pct"))
        l["others"] = [cid for cid in l["path"] if cid != c["cid"]]
    return c


def _sort_key(c):
    st = STATUS_ORDER.index(c["status"]) if c["status"] in STATUS_ORDER else len(STATUS_ORDER)
    return (st, c["a_site"] or "", c["z_site"] or "", c["cid"] or "")


# Column sorts: (key, header, numeric, first-click direction, value). A value of None
# (no p95, no links) sorts last either way. Ties keep the default order (_sort_key),
# and the page's script sorts the same values in place (data-v), so both agree.
_ROUTE_RANK = {"as-built": 3, "planned": 4, "derived": 5, "none": 6}


def _route_rank(c):
    r = c.get("route") or {}
    if r.get("waiting"):
        return 0  # proposals to review first
    return _ROUTE_RANK.get(r.get("trust"), 1)


SORTS = [
    ("circuit", "Circuit", False, "asc", lambda c: (c["cid"] or "").lower()),
    ("type", "Type", False, "asc", lambda c: (c["type"] or "").lower()),
    ("status", "Status", True, "asc",
     lambda c: STATUS_ORDER.index(c["status"]) if c["status"] in STATUS_ORDER else len(STATUS_ORDER)),
    ("sites", "Sites", False, "asc", lambda c: "%s %s" % (c["a_site"] or "~", c["z_site"] or "~")),
    ("carries", "Carries", True, "desc", lambda c: sum(l["speed_bps"] or 0 for l in c["links"]) or None),
    ("p95", "p95", True, "desc", lambda c: (c.get("util") or {}).get("p95_pct")),
    ("route", "Route", True, "asc", _route_rank),
    ("checks", "Checks", True, "desc", lambda c: c["checks_fail"] * 1000 + c["checks_warn"]),
]
SORT_KEYS = {s[0]: s for s in SORTS}


def _sorted(rows, key, direction):
    """rows (already in default order) sorted by one column; None values last."""
    _, _, _, _, value = SORT_KEYS[key]
    have = [r for r in rows if value(r) is not None]
    return sorted(have, key=value, reverse=direction == "desc") + [r for r in rows if value(r) is None]


def _filters(request, circuits):
    types = sorted({(c["type_slug"], c["type"]) for c in circuits if c["type_slug"]},
                   key=lambda t: t[1] or "")
    statuses = [s for s in STATUS_ORDER if any(c["status"] == s for c in circuits)]
    if request.GET.get("f"):
        want_types = set(request.GET.getlist("type"))
        want_status = set(request.GET.getlist("status"))
    else:
        want_types = set(DEFAULT_TYPES)
        want_status = set(statuses) - set(HIDDEN_BY_DEFAULT)
    return types, statuses, want_types, want_status


def _lifecycle(status):
    current = "active" if status == "offline" else status
    names = [s for s, _ in STAGES]
    idx = names.index(current) if current in names else -1
    return [{"status": s, "name": n, "current": s == current,
             "done": idx >= 0 and i < idx} for i, (s, n) in enumerate(STAGES)]


@policy.require_circuit_viewer
def circuits(request):
    snap = load_snapshot()
    ctx = {"snapshot": snap, "is_ix_admin": request.session.get("oidc_is_ix_admin", False),
           "can_edit": policy.can_edit_circuits(request),
           "can_view_routes": policy.can_view_routes(request)}
    if snap is None:
        return render(request, "circuits/circuits.html", ctx)

    all_circuits = [_decorate(dict(c)) for c in snap["circuits"]]
    route_summary = routes.summary()
    risk = shared_risk.membership()
    for c in all_circuits:
        c["route"] = route_summary.get(c["id"]) or {}
        c["risk"] = risk.get(c["id"]) or {}
    ctx["risk_open"] = sum(1 for r in shared_risk.SharedRisk.objects.all() if r.is_open)
    types, statuses, want_types, want_status = _filters(request, all_circuits)
    rows = sorted((c for c in all_circuits
                   if c["type_slug"] in want_types and c["status"] in want_status), key=_sort_key)
    for i, c in enumerate(rows):
        c["rank"] = i
    sort = request.GET.get("sort") if request.GET.get("sort") in SORT_KEYS else ""
    direction = request.GET.get("dir") if request.GET.get("dir") in ("asc", "desc") else ""
    if sort:
        direction = direction or SORT_KEYS[sort][3]
        rows = _sorted(rows, sort, direction)
    for c in rows:
        c["sort_values"] = ["" if v is None else v for v in (s[4](c) for s in SORTS)]

    filter_q = [("f", "1")] + [("type", t) for t in sorted(want_types)] + \
        [("status", s) for s in STATUS_ORDER if s in want_status]
    base_q = filter_q + ([("sort", sort), ("dir", direction)] if sort else [])
    for c in rows:
        c["href"] = "?" + urlencode(base_q + [("circuit", c["id"])]) + f"#c-{c['id']}"
    sel_q = [("circuit", request.GET["circuit"])] if request.GET.get("circuit") else []
    headers = []
    for key, title, numeric, first, _ in SORTS:
        nxt = ("asc" if direction == "desc" else "desc") if key == sort else first
        headers.append({"key": key, "title": title, "numeric": numeric, "first": first,
                        "dir": direction if key == sort else "",
                        "href": "?" + urlencode(filter_q + [("sort", key), ("dir", nxt)] + sel_q)})

    selected = None
    try:
        sel_id = int(request.GET.get("circuit", ""))
    except ValueError:
        sel_id = None
    if sel_id is not None:
        selected = next((c for c in all_circuits if c["id"] == sel_id), None)
    if selected:
        selected["lifecycle"] = _lifecycle(selected["status"])
        selected["next_steps"] = NEXT_STEPS.get(selected["status"], [])
        selected["offline"] = selected["status"] == "offline"
        titles = {c.name: c.title for c in checks.CHECKS}
        selected["history"] = [
            {"at": e.at.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "kind": e.kind, "what": titles.get(e.name, e.name) if e.name else "Status",
             "old": STAGE_NAMES.get(e.old, e.old), "new": STAGE_NAMES.get(e.new, e.new),
             "message": e.message, "actor": e.actor}
            for e in CircuitEvent.objects.filter(circuit_id=selected["id"])[:30]]

    ctx.update({
        "rows": rows,
        "headers": {h["key"]: h for h in headers},
        "sort": sort,
        "sort_dir": direction,
        "total": len(all_circuits),
        "types": [{"slug": s, "name": n, "on": s in want_types} for s, n in types],
        "statuses": [{"slug": s, "name": STAGE_NAMES.get(s, s), "on": s in want_status}
                     for s in statuses],
        "selected": selected,
        "generated_at": _when(snap.get("generated_at")),
        "fabric": snap.get("fabric") or [],
        "lldp_error": snap.get("lldp_error"),
        "close_href": "?" + urlencode(base_q) + (f"#c-{selected['id']}" if selected else ""),
        "netbox_url": snap.get("netbox_url") or settings.IXP_NETBOX_URL,
    })
    return render(request, "circuits/circuits.html", ctx)


@require_POST
@policy.require_circuit_editor
def refresh(request):
    from django_q.tasks import async_task
    async_task(TASK_FUNC, group="circuits")
    return redirect(reverse("circuits:circuits") + "?refreshing=1")


def _fixture_series(xs, seed):
    """Synthetic traffic for offline dev (DEBUG + LG_USE_FIXTURES only)."""
    def wave(phase, scale):
        return [round(scale * (1.2 + math.sin(t / 43200.0 * math.pi + phase))) for t in xs]
    return wave(seed, 20e9), wave(seed + 1.3, 14e9)


@policy.require_circuit_viewer
def link_metrics(request, circuit_id):
    """JSON series for one link's chart: ``port`` is the link's index on the
    circuit. "out" is A→Z, "in" is Z→A, read at the A end (every link has one)."""
    snap = load_snapshot() or {}
    circuit = next((c for c in snap.get("circuits", []) if c["id"] == circuit_id), None)
    if circuit is None:
        raise Http404
    try:
        link = circuit["links"][int(request.GET.get("port", ""))]
    except (ValueError, IndexError):
        return JsonResponse({"error": "invalid link"}, status=400)
    range_key = request.GET.get("range", "30d")
    if range_key not in prom_client.RANGES:
        return JsonResponse({"error": "invalid range"}, status=400)
    window, step = prom_client.RANGES[range_key]
    end = int(time.time())
    start = end - window
    xs = prom_client.build_grid(start, end, step)

    a_name = builder.site_of(link["a"]["device"])
    z_name = builder.site_of(link["z"]["device"]) if link["z"] else "?"
    if settings.LG_USE_FIXTURES:
        out_v, in_v = _fixture_series(xs, circuit_id)
    else:
        member = [(builder.traffic_host(link["a"]["device"]), link["a"]["ifname"])]
        prom = prom_client.PrometheusClient()
        try:
            out_r = prom.query_range(prom_client.ifcounters_query(member, "out", step), start, end, step)
            in_r = prom.query_range(prom_client.ifcounters_query(member, "in", step), start, end, step)
        except Exception:
            return JsonResponse({"error": "query failed"}, status=502)
        out_v = prom_client.align_single(out_r, xs, start, step)
        in_v = prom_client.align_single(in_r, xs, start, step)

    return JsonResponse({
        "panel": "link", "range": range_key, "unit": "bps",
        "start": start, "end": end, "step": step, "timestamps": xs,
        "labels": {"out": "%s → %s" % (a_name, z_name), "in": "%s → %s" % (z_name, a_name)},
        "series": [{"name": "out", "values": out_v}, {"name": "in", "values": in_v}],
    })
