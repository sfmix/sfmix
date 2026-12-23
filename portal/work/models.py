"""Work items, what they need, and who does them (design doc 022).

The portal keeps site codes and NetBox ids. The only NetBox fields it copies are the
names on a PartNeed.
"""
import uuid

from django.db import models
from django.db.models.functions import Lower


class Operator(models.Model):
    """An IX administrator or volunteer, for naming people in work items.

    Filled hourly from authentik (directory.py), and when an operator opens the
    work pages. Never used to decide access: see policy.py."""

    authentik_id = models.IntegerField(unique=True, null=True, blank=True)
    email = models.EmailField(unique=True)
    name = models.CharField(max_length=200, blank=True)
    is_admin = models.BooleanField(default=False)
    is_volunteer = models.BooleanField(default=False)
    active = models.BooleanField(default=True, help_text="In either group. Kept when they leave, so history has their name")
    synced_at = models.DateTimeField(null=True, blank=True, help_text="Last seen in authentik; empty if only from sign-in")

    class Meta:
        ordering = ["name", "email"]

    def __str__(self):
        return self.name or self.email


class WorkItem(models.Model):
    OPEN, BLOCKED, DONE, DROPPED = "open", "blocked", "done", "dropped"
    STATUSES = [(OPEN, "Open"), (BLOCKED, "Blocked"), (DONE, "Done"), (DROPPED, "Dropped")]
    LIVE = (OPEN, BLOCKED)
    LOW, NORMAL, HIGH = 1, 2, 3
    PRIORITIES = [(HIGH, "High"), (NORMAL, "Normal"), (LOW, "Low")]

    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=16, choices=STATUSES, default=OPEN, db_index=True)
    blocked_reason = models.CharField(max_length=300, blank=True)
    priority = models.PositiveSmallIntegerField(choices=PRIORITIES, default=NORMAL)
    needs_visit = models.BooleanField(default=False)
    owner = models.ForeignKey(Operator, null=True, blank=True, on_delete=models.PROTECT, related_name="items")
    due = models.DateField(null=True, blank=True)
    people_needed = models.PositiveSmallIntegerField(null=True, blank=True)
    hours = models.DecimalField(max_digits=5, decimal_places=1, null=True, blank=True)
    jira_key = models.CharField(max_length=32, unique=True, null=True, blank=True)
    created_by = models.ForeignKey(Operator, null=True, on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-priority", models.F("due").asc(nulls_last=True), "id"]

    def __str__(self):
        return "#%s %s" % (self.pk, self.title)

    @property
    def is_live(self):
        return self.status in self.LIVE

    @property
    def site_codes(self):
        return sorted(s.site for s in self.sites.all())


class ItemSite(models.Model):
    item = models.ForeignKey(WorkItem, on_delete=models.CASCADE, related_name="sites")
    site = models.CharField(max_length=16, db_index=True, help_text="Site code, as in NetBox and the looking glass")

    class Meta:
        unique_together = [("item", "site")]


class ItemLink(models.Model):
    """A URL, or a NetBox device or circuit by id."""

    URL, DEVICE, CIRCUIT = "url", "device", "circuit"
    KINDS = [(URL, "Link"), (DEVICE, "NetBox device"), (CIRCUIT, "NetBox circuit")]

    item = models.ForeignKey(WorkItem, on_delete=models.CASCADE, related_name="links")
    kind = models.CharField(max_length=16, choices=KINDS)
    ref = models.CharField(max_length=1000, help_text="The URL, or the NetBox id")
    label = models.CharField(max_length=200, blank=True)


class PartNeed(models.Model):
    """A part an item needs. Types and locations are NetBox's (stock.py); the names
    here are as last seen, so items read the same when NetBox is down."""

    NEEDED, ORDERED, ON_HAND, PACKED = "needed", "ordered", "on-hand", "packed"
    STATES = [(NEEDED, "Needed"), (ORDERED, "Ordered"), (ON_HAND, "On hand"), (PACKED, "Packed")]

    item = models.ForeignKey(WorkItem, on_delete=models.CASCADE, related_name="needs")
    part_key = models.CharField(max_length=32, db_index=True, help_text="NetBox type: module:<id> or device:<id>")
    part_name = models.CharField(max_length=200)
    is_tool = models.BooleanField(default=False, help_text="Carried once on a trip, however many items need it")
    quantity = models.PositiveIntegerField(default=1)
    state = models.CharField(max_length=16, choices=STATES, default=NEEDED)
    location_id = models.IntegerField(null=True, blank=True, help_text="NetBox location id")
    location_name = models.CharField(max_length=200, blank=True)
    note = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = [Lower("part_name"), "id"]


class Comment(models.Model):
    item = models.ForeignKey(WorkItem, on_delete=models.CASCADE, related_name="comments")
    author = models.ForeignKey(Operator, null=True, on_delete=models.PROTECT, related_name="+")
    byline = models.CharField(max_length=200, blank=True, help_text="Who wrote an imported comment")
    at = models.DateTimeField()
    body = models.TextField()

    class Meta:
        ordering = ["at", "id"]


class Attachment(models.Model):
    """A photo or file on the private db volume (files.py), operators only."""

    item = models.ForeignKey(WorkItem, on_delete=models.CASCADE, related_name="attachments")
    key = models.UUIDField(unique=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    size = models.PositiveIntegerField()
    image_type = models.CharField(max_length=32, blank=True, help_text="Set from the file's own bytes; empty: download only")
    by = models.ForeignKey(Operator, null=True, on_delete=models.PROTECT, related_name="+")
    at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["at", "id"]


class ItemEvent(models.Model):
    """One change to an item: who, what, and when."""

    item = models.ForeignKey(WorkItem, on_delete=models.CASCADE, related_name="events")
    at = models.DateTimeField(auto_now_add=True)
    actor = models.ForeignKey(Operator, null=True, on_delete=models.PROTECT, related_name="+")
    what = models.CharField(max_length=40)
    old = models.TextField(blank=True)
    new = models.TextField(blank=True)

    class Meta:
        ordering = ["-at", "-id"]

    @property
    def is_long(self):
        """Such as a description: the history folds these."""
        return max(len(self.old), len(self.new)) > 200 or "\n" in self.old + self.new
