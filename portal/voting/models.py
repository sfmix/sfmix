"""Member votes: elections of directors and motions (design doc 023).

A vote is a draft, then (if it has an election) seeks candidates, then opens. What
members decided on is frozen at opening: views refuse to change questions,
candidates or voters after that. A Ballot is final: it can only be created.
"""
from django.conf import settings
from django.db import models
from django.utils import timezone

USER = settings.AUTH_USER_MODEL


class Vote(models.Model):
    DRAFT, NOMINATING, OPEN, CANCELLED = "draft", "nominating", "open", "cancelled"
    STATUSES = [(DRAFT, "Draft"), (NOMINATING, "Seeking candidates"), (OPEN, "Open"), (CANCELLED, "Cancelled")]

    title = models.CharField(max_length=120)
    intro = models.TextField(blank=True)
    status = models.CharField(max_length=16, choices=STATUSES, default=DRAFT, db_index=True)
    rehearsal = models.BooleanField(default=False)
    rehearsal_asns = models.CharField(max_length=300, blank=True, help_text="Who votes in a rehearsal, instead of the members")
    nominations_close = models.DateTimeField(null=True, blank=True)
    opened_at = models.DateTimeField(null=True, blank=True)
    closes_at = models.DateTimeField(null=True, blank=True)
    # The voter list: when it was last built, and the participants it leaves out.
    roll_built_at = models.DateTimeField(null=True, blank=True)
    left_out = models.JSONField(default=list, help_text="[{asn, name, why, undecided}]")
    quorum = models.PositiveIntegerField(null=True, blank=True, help_text="Set on opening")
    notice_sent_on = models.DateField(null=True, blank=True)
    notice_how = models.CharField(max_length=200, blank=True)
    certified_at = models.DateTimeField(null=True, blank=True)
    certified_by = models.ForeignKey(USER, null=True, blank=True, on_delete=models.PROTECT, related_name="+")
    created_by = models.ForeignKey(USER, null=True, on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.title

    @property
    def seeking(self):
        """Candidates can still put themselves forward."""
        return self.status == self.NOMINATING and timezone.now() < self.nominations_close

    @property
    def is_open(self):
        return self.status == self.OPEN and timezone.now() < self.closes_at

    @property
    def is_closed(self):
        return self.status == self.OPEN and not self.is_open

    @property
    def settable(self):
        """Questions, candidates and voters can still change."""
        return self.status in (self.DRAFT, self.NOMINATING)

    @property
    def phase(self):
        if self.certified_at:
            return "Certified"
        if self.is_closed:
            return "Closed, not certified"
        if self.status == self.NOMINATING and not self.seeking:
            return "Preparing the ballot"
        return self.get_status_display()

    @property
    def election(self):
        return self.questions.filter(kind=Question.ELECTION).first()

    @property
    def undecided(self):
        return [p for p in self.left_out if p.get("undecided")]


class Question(models.Model):
    ELECTION, MOTION = "election", "motion"
    KINDS = [(ELECTION, "Election"), (MOTION, "Motion")]
    MAJORITY, TWO_THIRDS, ALL_MEMBERS = "majority", "two_thirds", "all_members"
    RULES = [(MAJORITY, "More than half of the ballots cast"),
             (TWO_THIRDS, "At least two thirds of the ballots cast"),
             (ALL_MEMBERS, "A majority of all voting members")]

    vote = models.ForeignKey(Vote, on_delete=models.CASCADE, related_name="questions")
    position = models.PositiveSmallIntegerField(default=0)
    kind = models.CharField(max_length=16, choices=KINDS)
    text = models.CharField(max_length=300)
    detail = models.TextField(blank=True)
    seats = models.PositiveSmallIntegerField(null=True, blank=True)
    rule = models.CharField(max_length=16, choices=RULES, default=MAJORITY)  # an election is always ALL_MEMBERS

    class Meta:
        ordering = ["position", "pk"]

    def __str__(self):
        return self.text

    @property
    def is_election(self):
        return self.kind == self.ELECTION


class Candidate(models.Model):
    SUBMITTED, ACCEPTED, DECLINED, WITHDRAWN = "submitted", "accepted", "declined", "withdrawn"
    STATUSES = [(SUBMITTED, "To review"), (ACCEPTED, "Accepted"), (DECLINED, "Declined"), (WITHDRAWN, "Withdrawn")]

    question = models.ForeignKey(Question, on_delete=models.CASCADE, related_name="candidates")
    name = models.CharField(max_length=120)
    affiliation = models.CharField(max_length=160, blank=True)
    email = models.EmailField(help_text="For administrators only")
    statement = models.TextField(max_length=5000, blank=True)
    status = models.CharField(max_length=16, choices=STATUSES, default=SUBMITTED)
    reason = models.CharField(max_length=300, blank=True, help_text="Why declined")
    # Empty when an administrator entered it for someone without a login.
    user = models.ForeignKey(USER, null=True, blank=True, on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "pk"]
        constraints = [models.UniqueConstraint(fields=["question", "user"], name="one_candidacy_each")]

    def __str__(self):
        return self.name


class Voter(models.Model):
    """One member organization: one vote."""

    vote = models.ForeignKey(Vote, on_delete=models.CASCADE, related_name="voters")
    name = models.CharField(max_length=200)
    pdb_org_id = models.IntegerField(null=True, blank=True)
    note = models.CharField(max_length=300, blank=True, help_text="Why it was merged or split")

    class Meta:
        ordering = ["name", "pk"]

    def __str__(self):
        return self.name

    @property
    def cast(self):
        return getattr(self, "ballot", None)


class VoterNetwork(models.Model):
    vote = models.ForeignKey(Vote, on_delete=models.CASCADE, related_name="+")
    voter = models.ForeignKey(Voter, on_delete=models.CASCADE, related_name="networks")
    asn = models.BigIntegerField()
    name = models.CharField(max_length=200, blank=True)

    class Meta:
        ordering = ["asn"]
        constraints = [models.UniqueConstraint(fields=["vote", "asn"], name="one_voter_per_asn")]


class Ballot(models.Model):
    """What one organization cast. Final (Corp. Code 5513(d)): never changed or deleted.

    Choices are shown to that organization only. Never log them, and never give
    administrators more than the totals (count.py).
    """

    voter = models.OneToOneField(Voter, on_delete=models.PROTECT, related_name="ballot")
    choices = models.JSONField(help_text="{question id: [candidate ids] or for/against/abstain}")
    authorized = models.BooleanField(help_text="They ticked that they may vote for the organization")
    asn = models.BigIntegerField(help_text="The network they voted through")
    user = models.ForeignKey(USER, on_delete=models.PROTECT, related_name="+")
    name = models.CharField(max_length=300, help_text="At the time")
    email = models.EmailField(help_text="At the time")
    cast_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"ballot of voter {self.voter_id}"

    def save(self, *args, **kwargs):
        if self.pk:
            raise TypeError("A ballot is final.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise TypeError("A ballot is final.")


class VoteEvent(models.Model):
    """What administrators did. Never holds anyone's choices."""

    vote = models.ForeignKey(Vote, on_delete=models.CASCADE, related_name="events")
    at = models.DateTimeField(auto_now_add=True)
    actor = models.ForeignKey(USER, null=True, on_delete=models.PROTECT, related_name="+")
    what = models.CharField(max_length=500)

    class Meta:
        ordering = ["-at", "-pk"]
