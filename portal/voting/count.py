"""Quorum, the votes needed, and the totals (design doc 023, "Results").

The only code that reads everyone's choices. It returns totals, never who chose what.
"""
from collections import Counter

from .models import Ballot, Candidate, Question


def quorum(voters):
    """Ten percent of the members entitled to vote, rounded up (bylaws 3.9)."""
    return -(-voters // 10)


def majority(n):
    """More than half of n."""
    return n // 2 + 1


def needed(question, voters, ballots):
    if question.is_election or question.rule == Question.ALL_MEMBERS:
        return majority(voters)
    if question.rule == Question.TWO_THIRDS:
        return max(1, -(-2 * ballots // 3))
    return majority(ballots)


def _election(question, choices, need, quorate):
    tally = Counter(c for picked in choices for c in picked)
    rows = [{"candidate": c, "votes": tally[c.pk]}
            for c in question.candidates.filter(status=Candidate.ACCEPTED)]
    rows.sort(key=lambda r: (-r["votes"], r["candidate"].name))
    reached = [r for r in rows if quorate and r["votes"] >= need]
    # More reached it than there are seats, and the last seat is shared: a tie.
    cut = reached[question.seats - 1]["votes"] if len(reached) >= question.seats else None
    tie = len(reached) > question.seats and reached[question.seats]["votes"] == cut
    for r in rows:
        r["reached"] = r in reached
        r["tied"] = tie and r["reached"] and r["votes"] == cut
        r["elected"] = r["reached"] and not r["tied"] and (cut is None or r["votes"] >= cut)
    elected = sum(r["elected"] for r in rows)
    return {"rows": rows, "tie": tie, "elected": elected, "unfilled": question.seats - elected}


def results(vote):
    ballots = list(Ballot.objects.filter(voter__vote=vote).values_list("choices", flat=True))
    voters, cast = vote.voters.count(), len(ballots)
    quorate = cast >= vote.quorum
    out = []
    for q in vote.questions.all():
        choices = [b[str(q.pk)] for b in ballots]
        need = needed(q, voters, cast)
        row = {"question": q, "needed": need}
        if q.is_election:
            row |= _election(q, choices, need, quorate)
        else:
            t = Counter(choices)
            row |= {"yes": t["for"], "no": t["against"], "abstain": t["abstain"],
                    "passed": quorate and t["for"] >= need}
        out.append(row)
    return {"voters": voters, "cast": cast, "quorum": vote.quorum, "quorate": quorate, "questions": out}
