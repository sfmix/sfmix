"""Route files and the route map (design doc 020, "Route files").

Carrier route files and exact routes are under NDA. Every view here carries a
policy decorator (policy.py; tests enforce it), which also marks the response
``no-store``. The pages load only the portal's own scripts and basemap.
"""
import os
import re

from django.conf import settings
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from . import policy, routes
from .models import CircuitRoute, RouteFile, RouteFileCircuit, RouteProposal, SharedRisk
from .snapshot import load_snapshot
from .tasks import MINE_FUNC, RISK_FUNC
from .views import DEFAULT_TYPES, STAGE_NAMES

METHOD_NAMES = {
    "merged": "every line in the file, chained",
    "named": "the line named for this circuit",
    "single": "the one line spanning both sites",
    "graph": "routed over the carrier's network (derived)",
}


def _flash(request, level, text):
    """A one-shot notice for the next route page (no messages framework here)."""
    request.session["circuits_flash"] = request.session.get("circuits_flash", []) + [[level, text]]


def _actor(request):
    return getattr(request.user, "email", "") or request.user.get_username()


def _circuit(snap, circuit_id):
    c = next((c for c in (snap or {}).get("circuits", []) if c["id"] == circuit_id), None)
    if c is None:
        raise Http404
    return c


def _site_points(snap, c):
    out = []
    for side in ("A", "Z"):
        slug = (c["terminations"].get(side) or {}).get("site")
        s = (snap.get("sites") or {}).get(slug) or {}
        if s.get("lon") is not None and s.get("lat") is not None:
            out.append({"side": side, "slug": slug, "lon": float(s["lon"]), "lat": float(s["lat"])})
    return out


def _mine(circuit_ids):
    from django_q.tasks import async_task
    async_task(MINE_FUNC, list(circuit_ids), group="circuits")


def _find_shared_risk():
    """A route changed: compare it with the others now, not at the next snapshot."""
    from django_q.tasks import async_task
    async_task(RISK_FUNC, group="circuits")


@policy.require_route_viewer
def route(request, circuit_id):
    snap = load_snapshot()
    c = _circuit(snap, circuit_id)
    accepted = CircuitRoute.objects.filter(circuit_id=circuit_id).select_related("file", "canonical").first()
    proposals = list(RouteProposal.objects.filter(circuit_id=circuit_id).select_related("file"))
    links = RouteFileCircuit.objects.filter(circuit_id=circuit_id).select_related("file", "file__trimmed_from")
    files = [l.file for l in links]
    mined = {p.file_id for p in proposals} | {f.id for f in files if f.trimmed_from_id}
    for p in proposals:
        p.method_name = METHOD_NAMES.get(p.method, p.method)
        p.is_accepted = bool(accepted and accepted.file_id == p.file_id and accepted.path == p.path)
    map_data = {
        "sites": _site_points(snap, c),
        "accepted": {"path": accepted.path, "trust": accepted.trust} if accepted and accepted.path else None,
        "proposals": [{"id": p.id, "path": p.path} for p in proposals if p.path and not p.is_accepted],
    }
    build = settings.CIRCUITS_BASEMAP_BUILD
    return render(request, "circuits/route.html", {
        "basemap_tiles": reverse("circuits:basemap_tile", args=[build, "tiles.json"]) if build else "",
        "flash": request.session.pop("circuits_flash", []),
        "c": c, "stage": STAGE_NAMES.get(c["status"], c["status"]),
        "accepted": accepted, "proposals": proposals, "files": files,
        "unmined": [f for f in files if f.id not in mined],
        "map_data": map_data,
        "has_geometry": bool(map_data["accepted"] or map_data["proposals"]),
        "risks": [r for r in SharedRisk.objects.all() if circuit_id in r.members and not (r.gone and not r.is_open)],
        "can_edit": policy.can_edit_circuits(request),
    })


@policy.require_route_viewer
def route_file(request, file_id):
    """Download a stored route file as uploaded."""
    rf = get_object_or_404(RouteFile, id=file_id)
    path = routes.file_path(rf)
    if not os.path.exists(path):
        raise Http404
    resp = FileResponse(open(path, "rb"), as_attachment=True, filename=rf.name,
                        content_type="application/vnd.google-earth.kmz"
                        if rf.name.lower().endswith(".kmz") else "application/vnd.google-earth.kml+xml")
    resp["X-Content-Type-Options"] = "nosniff"
    return resp


@policy.require_route_viewer
def route_files(request):
    """Every carrier file on record, and the backbone circuits still without a route."""
    snap = load_snapshot() or {}
    circuits = {c["id"]: c for c in snap.get("circuits", [])}
    covers = {}
    for link in RouteFileCircuit.objects.all():
        covers.setdefault(link.file_id, []).append(link.circuit_id)
    files = list(RouteFile.objects.filter(trimmed_from__isnull=True))
    trimmed = {}
    for t in RouteFile.objects.filter(trimmed_from__isnull=False).only("id", "trimmed_from_id"):
        trimmed[t.trimmed_from_id] = trimmed.get(t.trimmed_from_id, 0) + 1
    accepted_from = {}
    for r in CircuitRoute.objects.exclude(file=None).only("circuit_id", "file_id"):
        accepted_from.setdefault(r.file_id, set()).add(r.circuit_id)
    for f in files:
        ids = covers.get(f.id, [])
        f.covers = sorted(
            ({"id": i, "cid": circuits.get(i, {}).get("cid") or "#%d" % i, "accepted": i in accepted_from.get(f.id, ())}
             for i in ids), key=lambda c: c["cid"])
        f.trimmed_count = trimmed.get(f.id, 0)
    routes_by_circuit = {r.circuit_id: r for r in CircuitRoute.objects.only("circuit_id", "trust", "path")}
    has_file = set(RouteFileCircuit.objects.values_list("circuit_id", flat=True))
    missing = []
    for c in circuits.values():
        if c["type_slug"] not in DEFAULT_TYPES or c["status"] == "decommissioned":
            continue
        r = routes_by_circuit.get(c["id"])
        if r and (r.path or r.trust == CircuitRoute.NONE):
            continue
        missing.append({"id": c["id"], "cid": c["cid"], "provider": c.get("provider") or "",
                        "stage": STAGE_NAMES.get(c["status"], c["status"]), "has_file": c["id"] in has_file})
    missing.sort(key=lambda c: (c["provider"], c["cid"]))
    marked_none = sorted((circuits.get(r.circuit_id, {}).get("cid") or "#%d" % r.circuit_id, r.circuit_id, r.note)
                         for r in routes_by_circuit.values() if r.trust == CircuitRoute.NONE)
    return render(request, "circuits/route_files.html", {
        "files": files, "missing": missing, "marked_none": marked_none,
        "can_edit": policy.can_edit_circuits(request),
    })


@policy.require_circuit_editor
def route_upload(request):
    snap = load_snapshot() or {}
    order = {t: i for i, t in enumerate(DEFAULT_TYPES)}
    choices = sorted((c for c in snap.get("circuits", [])
                      if c["type_slug"] in order and c["status"] != "decommissioned"),
                     key=lambda c: (order[c["type_slug"]], c.get("provider") or "", c["cid"]))
    try:
        preset = {int(request.GET.get("circuit", ""))}
    except ValueError:
        preset = set()
    ctx = {"choices": choices, "kinds": RouteFile.KINDS, "kind": RouteFile.AS_BUILT,
           "chosen": preset, "error": None, "note": ""}
    if request.method == "POST":
        valid = {c["id"] for c in choices}
        try:
            chosen = {int(x) for x in request.POST.getlist("circuit")} & valid
        except ValueError:
            chosen = set()
        kind = request.POST.get("kind")
        upload = request.FILES.get("file")
        ctx.update(chosen=chosen, kind=kind, note=request.POST.get("note", "")[:2000])
        if kind not in dict(RouteFile.KINDS):
            ctx["error"] = "Choose whether the file is as-built or planned."
        elif not chosen:
            ctx["error"] = "Choose the circuits the file describes."
        elif upload is None:
            ctx["error"] = "Choose a file."
        elif upload.size > routes.MAX_UPLOAD_BYTES:
            ctx["error"] = "The file is larger than %d MB." % (routes.MAX_UPLOAD_BYTES >> 20)
        else:
            try:
                rf, created, warnings = routes.store(upload.read(), upload.name, kind, _actor(request),
                                                     sorted(chosen), note=ctx["note"])
            except routes.Refused as e:
                ctx["error"] = str(e)
            else:
                _mine(chosen)
                for w in warnings:
                    _flash(request, "warn", w)
                _flash(request, "ok", "%s %s. Mining a path for %d circuit(s); reload in a minute."
                                 % (rf.name, "stored" if created else "was already stored; links added",
                                    len(chosen)))
                first = min(chosen)
                return redirect("circuits:route", circuit_id=first)
    return render(request, "circuits/route_upload.html", ctx, status=400 if ctx["error"] else 200)


@require_POST
@policy.require_circuit_editor
def route_accept(request, circuit_id, proposal_id):
    p = get_object_or_404(RouteProposal, id=proposal_id, circuit_id=circuit_id)
    if not p.path:
        _flash(request, "error", "That proposal has no path.")
    else:
        canonical, why = routes.accept(p, _actor(request), load_snapshot())
        if canonical:
            _flash(request, "ok", "Route accepted. Canonical file: %s, trimmed to this circuit." % canonical.name)
        else:
            _flash(request, "warn", "Route accepted, but no canonical file: %s. The original is kept." % why)
        _find_shared_risk()
    return redirect("circuits:route", circuit_id=circuit_id)


@require_POST
@policy.require_circuit_editor
def route_none(request, circuit_id):
    _circuit(load_snapshot(), circuit_id)
    routes.mark_none(circuit_id, _actor(request), request.POST.get("note", "")[:2000])
    _find_shared_risk()
    _flash(request, "ok", "Marked as having no route file.")
    return redirect("circuits:route", circuit_id=circuit_id)


@require_POST
@policy.require_circuit_editor
def route_mine(request, circuit_id):
    _circuit(load_snapshot(), circuit_id)
    _mine([circuit_id])
    _flash(request, "ok", "Mining again; reload in a minute.")
    return redirect("circuits:route", circuit_id=circuit_id)


# ── Basemap tiles ───────────────────────────────────────────────────────────
# Public OpenStreetMap data, served by the portal so no tile provider sees which
# places an operator looks at. In production the host nginx serves the files
# and asks basemap_check (a fixed URL: the tile coordinates never reach gunicorn's
# access log), with its own access log off for the tiles.

@policy.check_route_viewer
def basemap_check(request):
    return HttpResponse(status=204)


_TILE_PATH = re.compile(r"^(tiles\.json|\d{1,2}/\d{1,6}/\d{1,6}\.mvt|fonts/[A-Za-z ]{1,40}/\d{1,5}-\d{1,5}\.pbf)$")


@policy.require_route_viewer
def basemap_dev_tile(request, build, rest):
    """DEBUG only: serve a local extract the way nginx does in production."""
    root = settings.CIRCUITS_BASEMAP_DEV_DIR
    if not (settings.DEBUG and root) or not re.fullmatch(r"\d{8}", build) or not _TILE_PATH.match(rest):
        raise Http404
    path = os.path.join(root, build, rest)
    if not os.path.isfile(path):
        raise Http404
    resp = FileResponse(open(path, "rb"))
    if rest.endswith(".mvt"):
        resp["Content-Type"] = "application/vnd.mapbox-vector-tile"
        resp["Content-Encoding"] = "gzip"
    elif rest.endswith(".pbf"):
        resp["Content-Type"] = "application/x-protobuf"
    else:
        resp["Content-Type"] = "application/json"
    return resp
