"""Shared risk link groups (design doc 020, "Shared risk").

A scheduled job (``run``) compares every pair of accepted circuit routes with
risk_geom.py and proposes a group for each set of circuits that run together.
It also proposes the cores of each leased fiber, which share one cable whatever
their routes say. Administrators decide each proposal on the shared-risk page:
group, clear (the routes are separate) or ask the carrier, each with a note.
Groups the routes cannot show are added by hand.

The geometry is carrier route data under NDA (policy.py): it stays in the
database for the operator-only map. Task results, logs, metrics and history
entries carry counts, lengths, circuit ids and group names only.

Scope: backbone circuits (dark fiber and transport) that are not being retired
or gone. A circuit with no accepted path is unknown, not separate.
"""
import hashlib
import json
import logging
import re
import time

from django.db import transaction
from django.utils import timezone

from mapbuild import circuits as circ

from . import checks, risk_geom
from .models import CircuitEvent, CircuitRoute, SharedRisk, SharedRiskRun

log = logging.getLogger("circuits")

OUT_OF_SCOPE = frozenset({"decommissioned", "deprovisioning"})


def in_scope(c):
    return c["type_slug"] in checks.BACKBONE_TYPES and c["status"] not in OUT_OF_SCOPE


def key_of(members):
    return ",".join(str(i) for i in sorted(members))


def _ends(snap, c):
    sites = snap.get("sites") or {}
    out = []
    for side in ("A", "Z"):
        s = sites.get((c["terminations"].get(side) or {}).get("site")) or {}
        if s.get("lon") is not None and s.get("lat") is not None:
            out.append((float(s["lon"]), float(s["lat"])))
    return out


def _sites(c):
    return [(c["terminations"].get(side) or {}).get("site") or "" for side in ("A", "Z")]


def fingerprint(members, circuits, accepted):
    """What a decision depends on: each member's path, trust and sites."""
    h = hashlib.sha256()
    for cid in sorted(members):
        r = accepted.get(cid)
        h.update(json.dumps([cid, _sites(circuits[cid]) if cid in circuits else None,
                             r.trust if r else None, r.path if r else None]).encode())
    return h.hexdigest()


def _fiber_groups(scope):
    """{frozenset of ids} for the cores of each leased fiber (mapbuild.circuits:
    same provider, sites and circuit-id stem)."""
    hints = []
    for c in scope:
        a, z = _sites(c)
        hints.append({"id": c["id"], "cid": c["cid"], "provider_slug": c.get("provider_slug"),
                      "a_site": a or None, "z_site": z or None})
    circ.assign_geom_groups(hints)
    return {frozenset(h["netbox_ids"]) for h in hints if len(h["netbox_ids"]) > 1}


def compute(snap):
    """(found, run) without touching the database: ``found`` is {key: dict(kind,
    members, evidence, geometry, fingerprint)}; ``run`` the SharedRiskRun fields."""
    started = time.monotonic()
    circuits = {c["id"]: c for c in snap.get("circuits", [])}
    scope = [c for c in circuits.values() if in_scope(c)]
    ids = {c["id"] for c in scope}
    accepted = {r.circuit_id: r for r in CircuitRoute.objects.filter(circuit_id__in=ids)}
    routes = []
    for cid in sorted(ids):
        r = accepted.get(cid)
        if r is None or not r.path:
            continue
        try:
            routes.append(risk_geom.Route(cid, r.path, _ends(snap, circuits[cid])))
        except ValueError:
            log.warning("shared risk: circuit %s has an unusable path", cid)
    pairs, groups = risk_geom.find(routes)

    found = {}
    for members, g in groups.items():
        found[key_of(members)] = {"kind": SharedRisk.ROUTE, "members": sorted(members), "geometry": g["geometry"],
                                  "evidence": {"length_m": g["length_m"], "stretches": g["stretches"],
                                               "along": g["along"]}}
    for members in _fiber_groups(scope):
        f = found.setdefault(key_of(members), {"members": sorted(members), "geometry": [], "evidence": {}})
        f["kind"] = SharedRisk.FIBER
        f["evidence"]["fiber"] = True
    for f in found.values():
        m = f["members"]
        f["evidence"]["pairs"] = [[a, b, pairs[(a, b)]] for i, a in enumerate(m) for b in m[i + 1:]
                                  if (a, b) in pairs]
        near = [p[2]["closest"] for p in f["evidence"]["pairs"] if p[2]["closest"] is not None]
        f["evidence"]["closest_m"] = min(near) if near else None
        f["evidence"]["trust"] = {str(cid): accepted[cid].trust if cid in accepted else None for cid in m}
        f["fingerprint"] = fingerprint(m, circuits, accepted)
    run = {"scope": sorted(ids), "with_route": sorted(r.id for r in routes),
           "pairs": [[a, b, v] for (a, b), v in sorted(pairs.items())],
           "seconds": round(time.monotonic() - started, 2)}
    return found, run


def _event(members, old, new, message, actor=""):
    CircuitEvent.objects.bulk_create([
        CircuitEvent(circuit_id=cid, kind=CircuitEvent.KIND_RISK, name="shared-risk",
                     old=old[:32], new=new[:32], message=message, actor=actor) for cid in members])


def sync(snap):
    """Store what compute() found: update found records in place, add new ones,
    mark vanished ones gone (or drop them if never decided). Returns counts."""
    found, run = compute(snap)
    stats = {"found": len(found), "new": 0, "reopened": 0, "dropped": 0}
    with transaction.atomic():
        for rec in SharedRisk.objects.exclude(key=None).select_for_update():
            was_open = rec.is_open
            f = found.pop(rec.key, None)
            if f is None:
                if not rec.decision:
                    rec.delete()
                    stats["dropped"] += 1
                    continue
                rec.gone = True
                rec.geometry = []
            else:
                rec.kind, rec.members, rec.evidence = f["kind"], f["members"], f["evidence"]
                rec.geometry, rec.fingerprint, rec.gone = f["geometry"], f["fingerprint"], False
            rec.save()
            if rec.is_open and not was_open:
                stats["reopened"] += 1
                _event(rec.members, rec.decision, "reopened",
                       "%s reopened: %s." % (rec.name or "Shared-risk proposal",
                                             "no longer found" if rec.gone else "a member's route or sites changed"))
        for key, f in found.items():
            SharedRisk.objects.create(key=key, **f)
            stats["new"] += 1
        SharedRiskRun.objects.update_or_create(id=1, defaults=dict(at=timezone.now(), **run))
    stats["seconds"] = run["seconds"]
    stats["circuits"] = len(run["scope"])
    stats["with_route"] = len(run["with_route"])
    return stats


def _next_name():
    used = [int(m.group(1)) for n in SharedRisk.objects.exclude(name=None).values_list("name", flat=True)
            if (m := re.fullmatch(r"srlg-(\d+)", n))]
    return "srlg-%03d" % (max(used, default=0) + 1)


def decide(rec, decision, note, actor):
    """Record an administrator's decision on a record. ``note`` is required."""
    if decision not in dict(SharedRisk.DECISIONS):
        raise ValueError("unknown decision")
    if not note.strip():
        raise ValueError("a note is required")
    with transaction.atomic():
        old = rec.state
        rec.decision, rec.note, rec.decided_by, rec.decided_at = decision, note.strip(), actor, timezone.now()
        rec.decided_fingerprint = rec.fingerprint
        if decision == SharedRisk.GROUPED and not rec.name:
            rec.name = _next_name()
        _event(rec.members, old, decision, "%s: %s. %s" % (rec.name or "Shared-risk proposal",
                                                           rec.get_decision_display().lower(), rec.note), actor)
        if rec.gone:
            # The job no longer finds it. Cleared: nothing left to keep but the
            # history. Otherwise the administrator keeps it, as a hand-added group.
            if decision == SharedRisk.CLEARED:
                rec.delete()
                return None
            rec.key, rec.gone, rec.fingerprint, rec.decided_fingerprint = None, False, "", ""
        rec.save()
    return rec


def add(kind, members, note, actor):
    """A group the routes cannot show, added by hand, grouped at once."""
    if kind not in dict(SharedRisk.KINDS) or kind == SharedRisk.ROUTE:
        raise ValueError("choose what the circuits share")
    members = sorted(set(members))
    if len(members) < 2:
        raise ValueError("a group needs two circuits or more")
    rec = SharedRisk(kind=kind, members=members)
    return decide(rec, SharedRisk.GROUPED, note, actor)


def counted():
    """The groups doc 021's failure model fails: every group, plus every open
    proposal (when in doubt, group them). Cleared and gone records are left out.
    [(name or proposal key, kind, [circuit ids])]."""
    out = []
    for rec in SharedRisk.objects.all():
        if rec.gone or (rec.decision == SharedRisk.CLEARED and not rec.is_open):
            continue
        out.append((rec.name or "proposal-%d" % rec.id, rec.kind, rec.members))
    return out


def coverage(snap):
    """Every pair of circuits in scope, by status (doc 020's "done when"):
    grouped, open, asked, cleared (an administrator cleared them), apart (both
    have routes and the job found nothing shared), or unknown (one has no route).
    Returns ({status: count}, [unknown circuit ids], [near pairs not proposed])."""
    run = SharedRiskRun.objects.filter(id=1).first()
    circuits = [c for c in (snap or {}).get("circuits", []) if in_scope(c)]
    ids = sorted(c["id"] for c in circuits)
    with_route = set(run.with_route) if run else set()
    recs = list(SharedRisk.objects.all())
    status = {}
    rank = {"grouped": 0, "open": 1, "asked": 2, "cleared": 3}
    for rec in recs:
        if rec.gone and not rec.is_open:
            continue
        s = "open" if rec.is_open else rec.decision
        m = rec.members
        for i, a in enumerate(m):
            for b in m[i + 1:]:
                cur = status.get((a, b))
                if cur is None or rank[s] < rank[cur]:
                    status[(a, b)] = s
    counts = {k: 0 for k in ("grouped", "open", "asked", "cleared", "apart", "unknown")}
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            s = status.get((a, b))
            if s is None:
                s = "apart" if a in with_route and b in with_route else "unknown"
            counts[s] += 1
    proposed = set(status)
    near = [p for p in (run.pairs if run else [])
            if (p[0], p[1]) not in proposed and p[2]["m100"] >= risk_geom.MIN_STRETCH_M]
    return counts, [i for i in ids if i not in with_route], near


def last_run():
    return SharedRiskRun.objects.filter(id=1).first()


def membership():
    """{circuit id: {"groups": [names], "open": n}} for the Circuits page."""
    out = {}
    for rec in SharedRisk.objects.all():
        if rec.gone and not rec.is_open:
            continue
        for cid in rec.members:
            d = out.setdefault(cid, {"groups": [], "open": 0})
            if rec.is_open:
                d["open"] += 1
            elif rec.decision == SharedRisk.GROUPED:
                d["groups"].append(rec.name)
    for d in out.values():
        d["groups"].sort()
    return out

