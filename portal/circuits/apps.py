import sys

from django.apps import AppConfig


class CircuitsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "circuits"
    verbose_name = "Circuits"

    def ready(self):
        from . import metrics
        metrics.register()
        # As mapbuild: skip schema-management commands, where the django_q
        # tables may not exist yet.
        if any(c in sys.argv for c in ("migrate", "makemigrations", "collectstatic",
                                       "compilemessages", "test")):
            return
        from .tasks import ensure_schedule
        ensure_schedule()
