"""Django-Q2 schedules: the hourly directory sync (directory.py) and part names from
NetBox, and the daily copy of tour channels (slack.py)."""
import logging

log = logging.getLogger("work")

SCHEDULE_NAME = "work-directory"
TASK_FUNC = "work.tasks.sync_directory"


def sync_directory():
    from . import directory
    try:
        refresh_part_names()
    finally:
        result = directory.sync()
    return result


def refresh_part_names():
    """Follow renames in NetBox."""
    from . import stock
    from .models import PartNeed
    have = stock.load(fresh=True)
    if have["down"]:
        return
    for t in have["types"].values():
        PartNeed.objects.filter(part_key=t["key"]).exclude(part_name=t["label"], is_tool=t["tool"]).update(
            part_name=t["label"], is_tool=t["tool"])
    for x in have["locations"].values():
        PartNeed.objects.filter(location_id=x["id"]).exclude(location_name=x["label"]).update(location_name=x["label"])


def copy_tours():
    from . import slack
    return slack.copy_all()


def ensure_schedule():
    """Idempotent; a no-op until the django_q tables exist."""
    try:
        from django_q.models import Schedule
        Schedule.objects.get_or_create(
            name=SCHEDULE_NAME, defaults=dict(func=TASK_FUNC, schedule_type=Schedule.HOURLY, repeats=-1))
        Schedule.objects.get_or_create(
            name="work-tour-copy", defaults=dict(func="work.tasks.copy_tours", schedule_type=Schedule.DAILY, repeats=-1))
    except Exception:
        log.debug("ensure_schedule skipped (django_q not ready)")
