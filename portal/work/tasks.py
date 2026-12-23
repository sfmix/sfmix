"""Django-Q2 schedule: the hourly directory sync (directory.py)."""
import logging

log = logging.getLogger("work")

SCHEDULE_NAME = "work-directory"
TASK_FUNC = "work.tasks.sync_directory"


def sync_directory():
    from . import directory
    return directory.sync()


def ensure_schedule():
    """Idempotent; a no-op until the django_q tables exist."""
    try:
        from django_q.models import Schedule
        Schedule.objects.get_or_create(
            name=SCHEDULE_NAME, defaults=dict(func=TASK_FUNC, schedule_type=Schedule.HOURLY, repeats=-1))
    except Exception:
        log.debug("ensure_schedule skipped (django_q not ready)")
