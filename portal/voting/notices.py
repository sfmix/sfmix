"""Text for an administrator to paste into a message, and the record for the minutes."""
from django.template.loader import render_to_string
from django.urls import reverse

from .count import majority, results
from .models import Question


def _link(request, name, vote):
    return request.build_absolute_uri(reverse(name, args=[vote.pk]))


def call_for_candidates(request, vote):
    return render_to_string("voting/call.txt", {
        "vote": vote, "election": vote.election, "link": _link(request, "voting:vote", vote)}).strip()


def ballot_notice(request, vote):
    voters = vote.voters.count()
    return render_to_string("voting/notice.txt", {
        "vote": vote, "questions": vote.questions.all(), "voters": voters, "majority": majority(voters),
        "link": _link(request, "voting:vote", vote)}).strip()


def minutes(vote):
    return render_to_string("voting/minutes.txt", {
        "vote": vote, "r": results(vote), "rules": dict(Question.RULES),
        "voters": vote.voters.select_related("ballot").prefetch_related("networks")}).strip() + "\n"
