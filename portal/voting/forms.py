import datetime

from django import forms
from django.utils import timezone

from .models import Candidate, Question, Vote

# Meets both the bylaws (7 to 60 days) and Corp. Code 5511 (10 to 90).
MIN_DAYS, MAX_DAYS = 10, 60


class WhenField(forms.DateTimeField):
    """A date and time in the page's time zone (Pacific, set by policy.py)."""

    def __init__(self, **kw):
        super().__init__(input_formats=["%Y-%m-%dT%H:%M"],
                         widget=forms.DateTimeInput(format="%Y-%m-%dT%H:%M", attrs={"type": "datetime-local"}), **kw)

    def clean(self, value):
        when = super().clean(value)
        if when and when <= timezone.now():
            raise forms.ValidationError("Choose a time in the future.")
        return when


class VoteForm(forms.ModelForm):
    seats = forms.IntegerField(min_value=1, max_value=7, required=False)

    class Meta:
        model = Vote
        fields = ["title", "intro", "rehearsal", "rehearsal_asns"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        election = self.instance.election if self.instance.pk else None
        self.initial.setdefault("seats", election.seats if election else None)

    def clean_rehearsal_asns(self):
        asns = self.cleaned_data["rehearsal_asns"].upper().replace("AS", " ").replace(",", " ").split()
        if not all(a.isdigit() for a in asns):
            raise forms.ValidationError("List AS numbers, separated by spaces.")
        return " ".join(asns)

    def clean(self):
        data = super().clean()
        if data.get("rehearsal") and not data.get("rehearsal_asns") and "rehearsal_asns" not in self.errors:
            self.add_error("rehearsal_asns", "A rehearsal needs the networks that take part.")
        if self.instance.pk and self.instance.status == Vote.NOMINATING and not data.get("seats") and "seats" not in self.errors:
            self.add_error("seats", "This election is already seeking candidates, so it needs a number of seats.")
        return data


class MotionForm(forms.ModelForm):
    class Meta:
        model = Question
        fields = ["text", "detail", "rule"]


class CandidateForm(forms.ModelForm):
    class Meta:
        model = Candidate
        fields = ["name", "affiliation", "email", "statement"]


class NominationsForm(forms.Form):
    nominations_close = WhenField()


class OpenForm(forms.Form):
    closes_at = WhenField()

    def __init__(self, *args, vote, **kwargs):
        super().__init__(*args, **kwargs)
        self.vote = vote

    def clean_closes_at(self):
        when = self.cleaned_data["closes_at"]
        if not self.vote.rehearsal:
            now = timezone.now()
            if not now + datetime.timedelta(days=MIN_DAYS) <= when <= now + datetime.timedelta(days=MAX_DAYS):
                raise forms.ValidationError(f"Voting must stay open for {MIN_DAYS} to {MAX_DAYS} days.")
        return when


class NoticeForm(forms.ModelForm):
    notice_sent_on = forms.DateField()
    notice_how = forms.CharField(max_length=200)

    class Meta:
        model = Vote
        fields = ["notice_sent_on", "notice_how"]
