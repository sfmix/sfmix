"""Django-Q2 task: refresh the Circuits snapshot and run the checks
(design doc 020). Runs on a schedule and on demand from the Circuits page.

Returns a small summary (stored by Q2 as the task result) and raises on
failure so Q2 records the traceback.
"""
import logging

from . import snapshot
from .models import CircuitEvent

log = logging.getLogger("circuits")

SCHEDULE_NAME = "circuits-snapshot"
TASK_FUNC = "circuits.tasks.refresh_snapshot"
SCHEDULE_MINUTES = 30


def record_changes(prev, snap):
    """History entries for what changed since the previous snapshot: each
    check whose result changed, and each NetBox status change. With no previous
    snapshot (or a circuit new to it), only results that are not passing."""
    before = {c["id"]: c for c in (prev or {}).get("circuits", [])}
    events = []
    for c in snap["circuits"]:
        old = before.get(c["id"])
        if old and old["status"] != c["status"]:
            events.append(CircuitEvent(circuit_id=c["id"], kind=CircuitEvent.KIND_STATUS,
                                       old=old["status"], new=c["status"]))
        was = {r["check"]: r for r in (old or {}).get("checks", [])}
        for r in c.get("checks", []):
            prior = was.get(r["check"], {}).get("status", "")
            if r["status"] == prior or (not prior and r["status"] == "pass"):
                continue
            events.append(CircuitEvent(circuit_id=c["id"], kind=CircuitEvent.KIND_CHECK,
                                       name=r["check"], old=prior, new=r["status"],
                                       message=r["message"]))
    CircuitEvent.objects.bulk_create(events)
    return len(events)


def refresh_snapshot():
    prev = snapshot.load_snapshot(fixtures=False)
    snap = snapshot.build_snapshot()
    snapshot.write_snapshot(snap)
    changes = record_changes(prev, snap)
    failing = sum(1 for c in snap["circuits"] for r in c.get("checks", []) if r["status"] == "fail")
    result = {
        "generated_at": snap["generated_at"],
        "circuits": len(snap["circuits"]),
        "links": sum(len(c["links"]) for c in snap["circuits"]),
        "checks_failing": failing,
        "fabric_findings": len(snap["fabric"]),
        "history_entries": changes,
        "utilization_error": snap["utilization"]["error"],
        "lldp_error": snap["lldp_error"],
    }
    try:
        result["shared_risk"] = find_shared_risk(snap)
    except Exception:  # shared risk must never fail the snapshot
        log.exception("shared risk job failed")
        result["shared_risk"] = "failed"
    log.info("circuits snapshot ok: %s", result)
    return result


RISK_FUNC = "circuits.tasks.find_shared_risk"


def find_shared_risk(snap=None):
    """Compare every pair of accepted routes and update the shared-risk
    proposals (doc 020, "Shared risk"). Runs after each snapshot and after a
    route is accepted. Returns counts only: no geometry in a task result."""
    from . import shared_risk
    snap = snap or snapshot.load_snapshot()
    if not snap:
        raise RuntimeError("no circuits snapshot yet")
    result = shared_risk.sync(snap)
    log.info("shared risk: %s", result)
    return result


FAILURE_SCHEDULE = "circuits-failures"
FAILURE_FUNC = "circuits.tasks.run_failure_model"
FAILURE_MINUTES = 5


def run_failure_model():
    """Doc 021's failure model on the latest snapshot and the last five
    minutes of demand. Returns counts only."""
    from . import failure, shared_risk
    snap = snapshot.load_snapshot(fixtures=False)
    if not snap or "backbone" not in snap:
        raise RuntimeError("no circuits snapshot with backbone links yet")
    result = failure.run(snap, shared_risk.counted())
    failure.write(result)
    summary = {"links": len(result["links"]), "left_out": len(result["left_out"]),
               "cases": len(result["cases"]), "over_limit": sum(c["over"] for c in result["cases"]),
               "model_error": result["model_error"]["ratio"], "seconds": result["seconds"]}
    log.info("failure model: %s", summary)
    return summary


def ensure_schedule():
    """Idempotently register the schedules; a no-op until the django_q
    tables exist."""
    try:
        from django_q.models import Schedule
        for name, func, minutes in ((SCHEDULE_NAME, TASK_FUNC, SCHEDULE_MINUTES),
                                    (FAILURE_SCHEDULE, FAILURE_FUNC, FAILURE_MINUTES)):
            Schedule.objects.get_or_create(
                name=name,
                defaults=dict(func=func, schedule_type=Schedule.MINUTES, minutes=minutes, repeats=-1),
            )
    except Exception:
        log.debug("ensure_schedule skipped (django_q not ready)")


MINE_FUNC = "circuits.tasks.mine_routes"


def mine_routes(circuit_ids):
    """Propose each circuit's path from its route files (doc 020, "Route files").
    Runs after an upload, and on demand. Returns counts only: no geometry ever
    goes in a task result or a log line."""
    from . import routes
    snap = snapshot.load_snapshot()
    if not snap:
        raise RuntimeError("no circuits snapshot yet; route mining needs its site locations")
    found = routes.propose(list(circuit_ids), snap)
    result = {"circuits": len(circuit_ids), "paths_found": found}
    log.info("route mining: %s", result)
    return result
