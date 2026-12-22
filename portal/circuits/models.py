from django.db import models


class CircuitEvent(models.Model):
    """One entry in a circuit's history (design doc 020).

    The portal keeps NetBox ids, never copies of NetBox fields. Scheduled check
    runs record each change in a check's result, and each NetBox status change
    they notice; portal actions (rollout step 5) will record who did what.
    """

    KIND_CHECK = "check"
    KIND_STATUS = "status"
    KINDS = [(KIND_CHECK, "Check"), (KIND_STATUS, "Status")]

    circuit_id = models.IntegerField(db_index=True, help_text="NetBox circuit id")
    at = models.DateTimeField(auto_now_add=True, db_index=True)
    kind = models.CharField(max_length=16, choices=KINDS)
    name = models.CharField(max_length=64, blank=True, help_text="Check name, for check events")
    old = models.CharField(max_length=32, blank=True)
    new = models.CharField(max_length=32)
    message = models.TextField(blank=True)
    actor = models.CharField(max_length=254, blank=True, help_text="Who acted; empty for scheduled runs")

    class Meta:
        ordering = ["-at", "-id"]

    def __str__(self):
        return "%s %s %s: %s -> %s" % (self.circuit_id, self.kind, self.name, self.old, self.new)
