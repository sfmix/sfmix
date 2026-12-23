import sys

from django.apps import AppConfig


class WorkConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "work"
    verbose_name = "Work"

    def ready(self):
        # As circuits: skip commands that may run before the django_q tables exist.
        if any(c in sys.argv for c in ("migrate", "makemigrations", "collectstatic",
                                       "compilemessages", "test")):
            return
        from .tasks import ensure_schedule
        ensure_schedule()
