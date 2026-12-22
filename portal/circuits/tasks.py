"""Django-Q2 task: refresh the Circuits page snapshot (design doc 020).

Runs on a schedule and on demand from the Circuits page. Returns a small
summary (stored by Q2 as the task result) and raises on failure so Q2 records
the traceback.
"""
import logging

from . import snapshot

log = logging.getLogger("circuits")

SCHEDULE_NAME = "circuits-snapshot"
TASK_FUNC = "circuits.tasks.refresh_snapshot"
SCHEDULE_MINUTES = 30


def refresh_snapshot():
    snap = snapshot.build_snapshot()
    snapshot.write_snapshot(snap)
    result = {
        "generated_at": snap["generated_at"],
        "circuits": len(snap["circuits"]),
        "links": sum(len(c["links"]) for c in snap["circuits"]),
        "utilization_error": snap["utilization"]["error"],
    }
    log.info("circuits snapshot ok: %s", result)
    return result


def ensure_schedule():
    """Idempotently register the refresh schedule; a no-op until the django_q
    tables exist."""
    try:
        from django_q.models import Schedule
        Schedule.objects.get_or_create(
            name=SCHEDULE_NAME,
            defaults=dict(func=TASK_FUNC, schedule_type=Schedule.MINUTES,
                          minutes=SCHEDULE_MINUTES, repeats=-1),
        )
    except Exception:
        log.debug("ensure_schedule skipped (django_q not ready)")
