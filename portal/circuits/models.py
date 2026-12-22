from django.db import models


class CircuitEvent(models.Model):
    """One entry in a circuit's history (design doc 020).

    The portal keeps NetBox ids, never copies of NetBox fields. Scheduled check
    runs record each change in a check's result, and each NetBox status change
    they notice; portal actions (rollout step 5) will record who did what.
    """

    KIND_CHECK = "check"
    KIND_STATUS = "status"
    KIND_ROUTE = "route"
    KINDS = [(KIND_CHECK, "Check"), (KIND_STATUS, "Status"), (KIND_ROUTE, "Route")]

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


# ── Route files (doc 020, "Route files") ─────────────────────────────────────
# Carrier route files and the exact routes mined from them are under NDA: see
# policy.py. The files sit on the private db volume (routes.py), never under a
# path nginx serves, and the public map build never reads these tables.

class RouteFile(models.Model):
    """One carrier route file (KMZ or KML) as uploaded. Kept after its circuits
    retire; deleted only if its carrier asks."""

    AS_BUILT = "as-built"
    PLANNED = "planned"  # a route drawn before construction, e.g. a change order
    KINDS = [(AS_BUILT, "As-built"), (PLANNED, "Planned")]

    sha256 = models.CharField(max_length=64, unique=True)
    name = models.CharField(max_length=255, help_text="File name as uploaded")
    size = models.PositiveIntegerField()
    kind = models.CharField(max_length=16, choices=KINDS)
    uploaded_by = models.CharField(max_length=254)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    note = models.TextField(blank=True)
    trimmed_from = models.ForeignKey(
        "self", null=True, blank=True, on_delete=models.CASCADE, related_name="trimmed",
        help_text="Set on a file the portal trimmed to one circuit when its route was accepted "
                  "(trim.py); the carrier's original is kept. Deleting an original deletes these.")

    class Meta:
        ordering = ["-uploaded_at", "-id"]

    def __str__(self):
        return self.name


class RouteFileCircuit(models.Model):
    """Which circuits a file describes. One file can describe many."""

    file = models.ForeignKey(RouteFile, on_delete=models.CASCADE, related_name="circuits")
    circuit_id = models.IntegerField(db_index=True, help_text="NetBox circuit id")

    class Meta:
        unique_together = [("file", "circuit_id")]


class RouteProposal(models.Model):
    """The path mining found for one circuit in one file, waiting for review.
    ``path`` is None when nothing fitted; ``notes`` say why."""

    circuit_id = models.IntegerField(db_index=True, help_text="NetBox circuit id")
    file = models.ForeignKey(RouteFile, on_delete=models.CASCADE, related_name="proposals")
    path = models.JSONField(null=True, help_text="[[lon, lat], ...] from A to Z")
    method = models.CharField(max_length=16, blank=True, help_text="merged, named, single or graph")
    a_gap_m = models.IntegerField(null=True)
    z_gap_m = models.IntegerField(null=True)
    notes = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = [("circuit_id", "file")]
        ordering = ["-created_at", "-id"]


class CircuitRoute(models.Model):
    """A circuit's accepted route, and how far to trust it.

    as-built: the carrier's as-built file; planned: a route the carrier drew
    before building it, which may differ from what was built; derived: routed over a carrier's network map rather than
    drawn for this circuit; none: no route file exists (``path`` is None).

    ``file`` is the carrier file the route was mined from. ``canonical`` is the
    file trimmed from it on accept, holding only this circuit: the reference for
    automation and shared-risk analysis, alongside ``path``."""

    AS_BUILT, PLANNED, DERIVED, NONE = "as-built", "planned", "derived", "none"
    TRUST = [(AS_BUILT, "As-built"), (PLANNED, "Planned"), (DERIVED, "Derived"), (NONE, "None")]

    circuit_id = models.IntegerField(unique=True, help_text="NetBox circuit id")
    trust = models.CharField(max_length=16, choices=TRUST)
    file = models.ForeignKey(RouteFile, null=True, blank=True, on_delete=models.PROTECT,
                             related_name="routes")
    path = models.JSONField(null=True)
    canonical = models.ForeignKey(RouteFile, null=True, blank=True, on_delete=models.SET_NULL,
                                  related_name="canonical_for")
    decided_by = models.CharField(max_length=254)
    decided_at = models.DateTimeField(auto_now=True)
    note = models.TextField(blank=True)
