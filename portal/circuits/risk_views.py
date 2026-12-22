"""The shared-risk pages (design doc 020, "Shared risk").

The detail page draws exact carrier routes, so every page here is for route
viewers (policy.ROUTE_VIEWERS) and decisions are for administrators. Every
view carries a policy decorator (tests enforce it), which marks it no-store.
"""
import math

from django.conf import settings
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from . import policy, risk_geom, shared_risk
from .models import CircuitRoute, SharedRisk
from .route_views import _actor, _site_points, _flash
from .snapshot import load_snapshot
from .tasks import RISK_FUNC

STATE_NAMES = {"waiting": "Waiting", "reopened": "Reopened", "grouped": "Grouped", "cleared": "Cleared",
               "asked": "Asked the carrier"}
TRUST_NAMES = dict(CircuitRoute.TRUST)


def _circuits(snap):
    return {c["id"]: c for c in (snap or {}).get("circuits", [])}


def _row(rec, circuits):
    """What the list and detail pages show for one record: no geometry."""
    ev = rec.evidence or {}
    names = {cid: (circuits.get(cid) or {}).get("cid") or "#%d" % cid for cid in rec.members}
    pairs = [{"a": names.get(a, a), "b": names.get(b, b), **v} for a, b, v in ev.get("pairs", [])]
    return {
        "rec": rec, "state": rec.state, "state_name": STATE_NAMES[rec.state],
        "members": [{"id": cid, "cid": names[cid],
                     "trust": TRUST_NAMES.get((ev.get("trust") or {}).get(str(cid)), "No route"),
                     "sites": "%s — %s" % tuple(shared_risk._sites(circuits[cid])) if cid in circuits else ""}
                    for cid in rec.members],
        "length_m": ev.get("length_m"), "stretches": ev.get("stretches") or [],
        "closest_m": ev.get("closest_m"),
        "along": names.get(ev.get("along"), ""), "fiber": ev.get("fiber", False), "pairs": pairs,
    }


def _zones(geometry):
    """The shared stretches as places to step through on the map. The job splits
    a stretch into pieces where the distance band changes and the pieces meet end
    to end, so a piece that starts where the last one ended is the same stretch.
    Returns (pieces, each with its zone's index; zones, each with bounds and
    length in metres)."""
    pieces, zones, last = [], [], None
    for g in geometry:
        if last is None or g["path"][0] != last:
            zones.append({"points": [], "length_m": 0.0})
        z = zones[-1]
        xy = [risk_geom.to_xy(*p) for p in g["path"]]
        z["length_m"] += sum(math.dist(a, b) for a, b in zip(xy, xy[1:]))
        z["points"] += g["path"]
        pieces.append({**g, "zone": len(zones) - 1})
        last = g["path"][-1]
    for z in zones:
        pts = z.pop("points")
        z["bounds"] = [[min(p[0] for p in pts), min(p[1] for p in pts)],
                       [max(p[0] for p in pts), max(p[1] for p in pts)]]
        z["length_m"] = round(z["length_m"])
    return pieces, zones


@policy.require_route_viewer
def shared_risk_list(request):
    snap = load_snapshot()
    circuits = _circuits(snap)
    recs = [_row(r, circuits) for r in SharedRisk.objects.all()]
    counts, unknown, near = shared_risk.coverage(snap)
    scope = sorted((c for c in circuits.values() if shared_risk.in_scope(c)), key=lambda c: c["cid"])
    name = {cid: c["cid"] for cid, c in circuits.items()}
    return render(request, "circuits/shared_risk.html", {
        "open": [r for r in recs if r["state"] in ("waiting", "reopened")],
        "asked": [r for r in recs if r["state"] == "asked"],
        "groups": sorted((r for r in recs if r["state"] == "grouped"), key=lambda r: r["rec"].name),
        "cleared": [r for r in recs if r["state"] == "cleared"],
        "counts": counts, "pairs_total": sum(counts.values()),
        "unknown": [{"id": i, "cid": name.get(i, i)} for i in unknown],
        "near": [{"a": name.get(a, a), "b": name.get(b, b), **v} for a, b, v in near],
        "run": shared_risk.last_run(), "scope": scope,
        "kinds": [k for k in SharedRisk.KINDS if k[0] != SharedRisk.ROUTE],
        "can_edit": policy.can_edit_circuits(request),
        "flash": request.session.pop("circuits_flash", []),
    })


@policy.require_route_viewer
def shared_risk_detail(request, risk_id):
    rec = get_object_or_404(SharedRisk, id=risk_id)
    snap = load_snapshot() or {}
    circuits = _circuits(snap)
    accepted = {r.circuit_id: r for r in CircuitRoute.objects.exclude(path=None)}
    members = set(rec.members)
    sites = {}
    for cid in rec.members:
        if cid in circuits:
            for s in _site_points(snap, circuits[cid]):
                sites[s["slug"]] = s
    row = _row(rec, circuits)
    pieces, zones = _zones(rec.geometry or [])
    map_data = {
        "members": [{"id": m["id"], "cid": m["cid"], "sites": m["sites"], "path": accepted[m["id"]].path}
                    for m in row["members"] if m["id"] in accepted],
        "others": [{"cid": circuits[cid].get("cid") or str(cid), "path": r.path} for cid, r in accepted.items()
                   if cid not in members and cid in circuits and shared_risk.in_scope(circuits[cid])],
        "stretches": pieces,
        "zones": zones,
        "sites": list(sites.values()),
        "site_radius_m": shared_risk.risk_geom.SITE_RADIUS_M,
    }
    build = settings.CIRCUITS_BASEMAP_BUILD
    return render(request, "circuits/shared_risk_detail.html", {
        "r": row, "map_data": map_data,
        "has_geometry": bool(map_data["members"]),
        "basemap_tiles": reverse("circuits:basemap_tile", args=[build, "tiles.json"]) if build else "",
        "decisions": SharedRisk.DECISIONS,
        "can_edit": policy.can_edit_circuits(request),
        "flash": request.session.pop("circuits_flash", []),
    })


@require_POST
@policy.require_circuit_editor
def shared_risk_decide(request, risk_id):
    rec = get_object_or_404(SharedRisk, id=risk_id)
    try:
        rec = shared_risk.decide(rec, request.POST.get("decision", ""), request.POST.get("note", "")[:2000],
                                 _actor(request))
    except ValueError as e:
        _flash(request, "error", "Not saved: %s." % e)
        return redirect("circuits:shared_risk_detail", risk_id=risk_id)
    if rec is None:
        _flash(request, "ok", "Cleared. The job no longer finds it, so it is gone; its circuits' history keeps it.")
        return redirect("circuits:shared_risk")
    _flash(request, "ok", "%s: %s." % (rec.name or "Proposal", rec.get_decision_display().lower()))
    return redirect("circuits:shared_risk_detail", risk_id=rec.id)


@require_POST
@policy.require_circuit_editor
def shared_risk_add(request):
    snap = load_snapshot()
    valid = {c["id"] for c in _circuits(snap).values() if shared_risk.in_scope(c)}
    try:
        members = {int(x) for x in request.POST.getlist("circuit")} & valid
        rec = shared_risk.add(request.POST.get("kind", ""), members, request.POST.get("note", "")[:2000],
                              _actor(request))
    except ValueError as e:
        _flash(request, "error", "Not added: %s." % e)
        return redirect(reverse("circuits:shared_risk") + "#add")
    _flash(request, "ok", "Added %s." % rec.name)
    return redirect("circuits:shared_risk_detail", risk_id=rec.id)


@require_POST
@policy.require_circuit_editor
def shared_risk_run(request):
    from django_q.tasks import async_task
    async_task(RISK_FUNC, group="circuits")
    _flash(request, "ok", "Comparing routes; reload in a minute.")
    return redirect("circuits:shared_risk")

