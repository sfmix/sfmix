"""The route store (design doc 020, "Route files").

Carrier route files and the exact routes mined from them are under NDA: SFMIX
operators only (policy.ROUTE_VIEWERS), never participants or the public.

- Files live in settings.CIRCUITS_ROUTES_DIR on the portal's private ``db``
  volume, named by checksum, mode 0600. Nothing serves that directory: only
  the route views here read it, behind the policy decorators.
- Exact paths live in the database (RouteProposal, CircuitRoute), which is on
  the same volume. Neither goes in map.json, map-links.json, metrics, logs or
  Slack: the public map build never imports this module (a test checks).
- The volume is in the fleet backups (doc 013), so access to the backup host
  counts as access to the routes.
- Accepting a route also stores a copy of its file trimmed to that circuit
  (trim.py): the canonical reference for automation and shared-risk analysis.
  The carrier's original stays.
"""
import hashlib
import logging
import os
import re
import tempfile

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from mapbuild import circuits as circ

from . import kmz as K
from . import mining, trim
from .models import CircuitEvent, CircuitRoute, RouteFile, RouteFileCircuit, RouteProposal

log = logging.getLogger("circuits")

MAX_UPLOAD_BYTES = 64 * 1024 * 1024  # nginx allows the same on the upload URL
# (lon_min, lat_min, lon_max, lat_max): the Bay Area with room for Sacramento
# and Monterey spurs. A file with no line in here is someone else's network.
BAY_AREA = (-123.6, 36.5, -121.0, 38.9)


class Refused(ValueError):
    """The upload is not a usable route file; the message says why."""


def routes_dir():
    return settings.CIRCUITS_ROUTES_DIR


def file_path(rf):
    return os.path.join(routes_dir(), rf.sha256)


def _in_bay_area(pt):
    lon, lat = pt
    return BAY_AREA[0] <= lon <= BAY_AREA[2] and BAY_AREA[1] <= lat <= BAY_AREA[3]


def validate(data):
    """(kml, warnings) for an upload's bytes, or raise Refused.

    The file must be a KMZ or KML, declare no XML entities (the folder-aware
    parser expands them), hold lines, and have lines in the Bay Area."""
    if not data:
        raise Refused("The file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise Refused("The file is larger than %d MB." % (MAX_UPLOAD_BYTES >> 20))
    try:
        kml = K.kml_from_bytes(data)
    except Exception as e:
        raise Refused("Not a KMZ or KML file (%s)." % e)
    if not re.search(r"<kml\b", kml[:4096], re.I):
        raise Refused("Not a KMZ or KML file.")
    if re.search(r"<!(DOCTYPE|ENTITY)", kml, re.I):
        raise Refused("The KML declares a DOCTYPE or entities; refusing it.")
    lines = K.linestrings(kml)
    if not lines:
        raise Refused("The file holds no lines.")
    inside = sum(1 for _n, _d, pts in lines if any(_in_bay_area(p) for p in pts))
    if not inside:
        raise Refused("None of its lines lie in the Bay Area.")
    warnings = []
    if inside < len(lines):
        warnings.append("%d of %d lines lie outside the Bay Area." % (len(lines) - inside, len(lines)))
    return kml, warnings


def _write_private(path, data):
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".upload-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def store(data, name, kind, actor, circuit_ids, note=""):
    """Validate and keep an upload, and link it to circuits.
    Returns (RouteFile, created, warnings). The same bytes again reuse the
    stored file and only add links."""
    _kml, warnings = validate(data)
    digest = hashlib.sha256(data).hexdigest()
    with transaction.atomic():
        rf, created = RouteFile.objects.get_or_create(
            sha256=digest,
            defaults={"name": os.path.basename(name)[:255] or "route.kmz", "size": len(data),
                      "kind": kind, "uploaded_by": actor, "note": note})
        path = file_path(rf)
        if not os.path.exists(path):
            _write_private(path, data)
        for cid in circuit_ids:
            _l, new = RouteFileCircuit.objects.get_or_create(file=rf, circuit_id=cid)
            if new:
                CircuitEvent.objects.create(
                    circuit_id=cid, kind=CircuitEvent.KIND_ROUTE, name="file", new="linked",
                    message="Route file %s (%s)" % (rf.name, rf.kind), actor=actor)
    log.info("route file %s %s by %s, %d circuit(s)", rf.id, "stored" if created else "relinked",
             actor, len(circuit_ids))
    return rf, created, warnings


def read(rf):
    with open(file_path(rf), "rb") as f:
        return f.read()


# ── Mining ──────────────────────────────────────────────────────────────────

def hints(snap):
    """{circuit id: mining hint} for every circuit in a snapshot, with the match
    tokens of the cores that share one leased fiber (mapbuild.circuits)."""
    sites = snap.get("sites") or {}

    def coords(slug):
        s = sites.get(slug) or {}
        if s.get("lon") is None or s.get("lat") is None:
            return None
        return (float(s["lon"]), float(s["lat"]))
    out = []
    for c in snap.get("circuits", []):
        a = (c["terminations"].get("A") or {}).get("site")
        z = (c["terminations"].get("Z") or {}).get("site")
        out.append({"id": c["id"], "cid": c["cid"], "provider_slug": c.get("provider_slug"),
                    "a_site": a, "z_site": z, "a_coords": coords(a), "z_coords": coords(z)})
    circ.assign_geom_groups(out)
    return {h["id"]: h for h in out}


def propose(circuit_ids, snap):
    """Mine every file linked to these circuits; one RouteProposal per circuit and
    file. Returns the number of proposals with a path."""
    by_id = hints(snap)
    found = 0
    for cid in circuit_ids:
        hint = by_id.get(cid)
        links = RouteFileCircuit.objects.filter(circuit_id=cid, file__trimmed_from=None).select_related("file")
        for link in links:
            rf = link.file
            if hint is None:
                result = {"path": None, "method": "", "a_gap_m": None, "z_gap_m": None,
                          "notes": ["circuit %d is not in the snapshot" % cid]}
            else:
                try:
                    doc = mining.Doc(rf.name, K.kml_from_bytes(read(rf)))
                    result = mining.mine(hint, [doc])
                except Exception as e:  # one bad file must not stop the rest
                    log.warning("mining route file %s for circuit %s failed: %s", rf.id, cid, e)
                    result = {"path": None, "method": "", "a_gap_m": None, "z_gap_m": None,
                              "notes": ["mining failed: %s" % e]}
            RouteProposal.objects.update_or_create(
                circuit_id=cid, file=rf,
                defaults={"path": [list(p) for p in result["path"]] if result["path"] else None,
                          "method": result["method"] or "", "a_gap_m": result["a_gap_m"],
                          "z_gap_m": result["z_gap_m"], "notes": result["notes"]})
            found += bool(result["path"])
    return found


def _store_trimmed(source, circuit_id, cid, data, actor):
    """Keep a trimmed file as its own RouteFile, linked to one circuit."""
    digest = hashlib.sha256(data).hexdigest()
    name = "%s route.kmz" % re.sub(r"[^A-Za-z0-9._-]+", "-", cid).strip("-")
    rf, _created = RouteFile.objects.get_or_create(
        sha256=digest,
        defaults={"name": name, "size": len(data), "kind": source.kind, "uploaded_by": actor,
                  "trimmed_from": source, "note": "Trimmed from %s when its route was accepted." % source.name})
    path = file_path(rf)
    if not os.path.exists(path):
        _write_private(path, data)
    RouteFileCircuit.objects.get_or_create(file=rf, circuit_id=circuit_id)
    return rf


def _drop_if_orphan(rf):
    """Delete a trimmed file nothing points at any more. Originals are never
    deleted here."""
    if rf is None or rf.trimmed_from_id is None or rf.canonical_for.exists():
        return
    path = file_path(rf)
    rf.delete()

    def unlink():
        if os.path.exists(path):
            os.unlink(path)
    transaction.on_commit(unlink)


def make_canonical(proposal, hint, cid_name):
    """(trimmed KMZ bytes, report, drift) for an accepted proposal; bytes None
    when the trimmed file would not give back the route."""
    src = proposal.file
    kml, rep, drift = trim.trim_checked(
        [(src.name, K.kml_from_bytes(read(src)))], proposal.path, hint,
        "%s %s to %s" % (cid_name, hint["a_site"], hint["z_site"]),
        "Route of %s, trimmed by the SFMIX portal on %s from the carrier's file. Kept: the carrier's lines "
        "along this route and its points at the two sites; every vertex is the carrier's own. Carrier data "
        "under NDA: SFMIX operators only." % (cid_name, timezone.now().date().isoformat()))
    return (trim.kmz_bytes(kml) if kml else None), rep, drift


def accept(proposal, actor, snap):
    """Make a proposal the circuit's route, and store its file trimmed to this
    circuit as the canonical one. A graph route is derived; otherwise the file's
    kind says how far to trust it. Returns (canonical RouteFile or None, why not)."""
    trust = CircuitRoute.DERIVED if proposal.method == "graph" else proposal.file.kind
    hint = hints(snap or {}).get(proposal.circuit_id)
    data, why = None, ""
    if hint is None or not (hint["a_coords"] and hint["z_coords"]):
        why = "the circuit or its site locations are not in the snapshot"
    else:
        try:
            data, rep, drift = make_canonical(proposal, hint, hint["cid"])
            if data is None:
                why = ("the trimmed file mines to a different route (%s m off)" % (
                    "%.0f" % drift if drift is not None else "nothing found"))
        except Exception as e:  # trimming must never block a decision
            log.warning("trimming route file %s for circuit %s failed: %s", proposal.file_id,
                        proposal.circuit_id, e)
            why = "trimming failed: %s" % e
    with transaction.atomic():
        prev = CircuitRoute.objects.filter(circuit_id=proposal.circuit_id).first()
        old_canonical = prev.canonical if prev else None
        canonical = (_store_trimmed(proposal.file, proposal.circuit_id, hint["cid"], data, actor)
                     if data else None)
        CircuitRoute.objects.update_or_create(
            circuit_id=proposal.circuit_id,
            defaults={"trust": trust, "file": proposal.file, "path": proposal.path,
                      "canonical": canonical, "decided_by": actor, "note": ""})
        CircuitEvent.objects.create(
            circuit_id=proposal.circuit_id, kind=CircuitEvent.KIND_ROUTE, name="route",
            old=prev.trust if prev else "", new=trust,
            message="Accepted the path from %s (%s). %s" % (
                proposal.file.name, proposal.method,
                "Canonical file: %s, %d line(s) and %d point(s) kept." % (
                    canonical.name, len(rep["lines"]), len(rep["points"])) if canonical
                else "No canonical file: %s." % why),
            actor=actor)
        if old_canonical is not None and old_canonical != canonical:
            _drop_if_orphan(old_canonical)
    return canonical, why


def mark_none(circuit_id, actor, note=""):
    """Record that a circuit has no route file (e.g. a carrier wave)."""
    with transaction.atomic():
        prev = CircuitRoute.objects.filter(circuit_id=circuit_id).first()
        CircuitRoute.objects.update_or_create(
            circuit_id=circuit_id,
            defaults={"trust": CircuitRoute.NONE, "file": None, "path": None, "canonical": None,
                      "decided_by": actor, "note": note})
        CircuitEvent.objects.create(
            circuit_id=circuit_id, kind=CircuitEvent.KIND_ROUTE, name="route",
            old=prev.trust if prev else "", new=CircuitRoute.NONE, message=note, actor=actor)
        if prev and prev.canonical:
            _drop_if_orphan(prev.canonical)


def summary():
    """{circuit id: {trust, files, waiting}}: what the page and the route check
    need, without any geometry. ``files`` counts carrier files, not trimmed ones. ``waiting``: proposals with a path that are not
    the accepted one."""
    out = {}
    for r in CircuitRoute.objects.all():
        out.setdefault(r.circuit_id, {})["trust"] = r.trust
    for l in RouteFileCircuit.objects.filter(file__trimmed_from=None):
        d = out.setdefault(l.circuit_id, {})
        d["files"] = d.get("files", 0) + 1
    accepted = {(r.circuit_id, r.file_id) for r in CircuitRoute.objects.exclude(file=None)}
    for p in RouteProposal.objects.exclude(path=None).only("circuit_id", "file_id"):
        if (p.circuit_id, p.file_id) not in accepted:
            d = out.setdefault(p.circuit_id, {})
            d["waiting"] = d.get("waiting", 0) + 1
    for d in out.values():
        d.setdefault("trust", None)
        d.setdefault("files", 0)
        d.setdefault("waiting", 0)
    return out
