"""What members see: their votes, putting yourself forward, and casting a ballot.

Never log or flash anyone's choices (design doc 023, "Privacy").
"""
import random

from django.db import IntegrityError, transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from . import policy, roll
from .count import majority, results
from .forms import CandidateForm
from .models import Ballot, Candidate, Vote

MOTION_ANSWERS = [("for", "For"), ("against", "Against"), ("abstain", "Abstain")]


def flash(request, level, text):
    request.session["voting_flash"] = request.session.get("voting_flash", []) + [[level, text]]


def page(request, template, ctx, status=200):
    ctx["flash"] = request.session.pop("voting_flash", [])
    return render(request, template, ctx, status=status)


def _vote(request, pk):
    vote = get_object_or_404(Vote, pk=pk)
    if not policy.may_see(request, vote):
        raise Http404
    return vote


@policy.require_signed_in
def mine(request):
    rows = [{"vote": v, "voters": policy.my_voters(request, v).select_related("ballot") if v.status == Vote.OPEN else []}
            for v in policy.visible(request)]
    return page(request, "voting/mine.html", {"rows": rows, "has_asns": bool(policy.my_asns(request))})


@policy.require_signed_in
def vote(request, pk):
    v = get_object_or_404(Vote, pk=pk)
    if not policy.may_see(request, v):
        # Most likely signed in through GitHub, or for a network that is not on the list.
        return page(request, "voting/not_listed.html", {"asns": sorted(policy.my_asns(request))}, status=404)
    voters = v.voters.count()
    ctx = {"vote": v, "voter_count": voters, "is_vote_admin": policy.is_vote_admin(request)}
    if v.status == Vote.NOMINATING:
        ctx |= {"mine": Candidate.objects.filter(question=v.election, user=request.user).first()}
        return page(request, "voting/nominating.html", ctx)
    ctx |= {"my_voters": policy.my_voters(request, v).select_related("ballot").prefetch_related("networks"),
            "questions": _shown(v), "majority": majority(voters),
            "results": results(v) if policy.may_see_results(request, v) else None}
    return page(request, "voting/vote.html", ctx)


@policy.require_signed_in
@require_http_methods(["GET", "POST"])
def candidacy(request, pk):
    """Put yourself forward, change it, or withdraw it, until the closing date."""
    v = _vote(request, pk)
    if not v.seeking:
        flash(request, "error", "The time for candidates to come forward has passed.")
        return redirect("voting:vote", v.pk)
    have = Candidate.objects.filter(question=v.election, user=request.user).first()
    if request.method == "POST" and "withdraw" in request.POST:
        if have:
            have.status = Candidate.WITHDRAWN
            have.save(update_fields=["status", "updated_at"])
            flash(request, "ok", "You are no longer a candidate. You can come forward again until the closing date.")
        return redirect("voting:vote", v.pk)
    start = {"name": request.user.get_full_name(), "email": request.user.email}
    form = CandidateForm(request.POST or None, instance=have or Candidate(question=v.election, user=request.user), initial={} if have else start)
    if request.method == "POST" and form.is_valid():
        c = form.save(commit=False)
        c.status, c.reason = Candidate.SUBMITTED, ""  # changed text is reviewed again
        c.save()
        flash(request, "ok", "Thank you. You are down as a candidate, and an administrator will review it.")
        return redirect("voting:vote", v.pk)
    return page(request, "voting/candidacy.html", {"vote": v, "form": form, "have": have,
                                                     "my_orgs": roll.names_for(policy.my_asns(request))})


def _shown(vote, voter=None, picked=None):
    """The questions as a page shows them, with `picked` ({question id: choice}) marked."""
    out = []
    for q in vote.questions.all():
        choice = (picked or {}).get(str(q.pk))
        row = {"q": q, "choice": choice, "answers": MOTION_ANSWERS,
               "answer": dict(MOTION_ANSWERS).get(choice) if not q.is_election else None}
        if q.is_election:
            people = list(q.candidates.filter(status=Candidate.ACCEPTED).order_by("pk"))
            # Shuffled per voter, and the same each time, so nobody gains from being first.
            random.Random(f"{q.pk}-{voter.pk if voter else 0}").shuffle(people)
            row |= {"candidates": people, "chosen": [c for c in people if c.pk in (choice or [])]}
        out.append(row)
    return out


def _read_choices(vote, post):
    """The posted choices, and what is wrong with them."""
    picked, errors = {}, []
    for q in vote.questions.all():
        key = f"q{q.pk}"
        if q.is_election:
            known = set(q.candidates.filter(status=Candidate.ACCEPTED).values_list("pk", flat=True))
            ids = sorted({int(x) for x in post.getlist(key) if x.isdigit()} & known)
            picked[str(q.pk)] = ids
            if len(ids) > q.seats:
                errors.append(f"Choose at most {q.seats} for “{q.text}”. You chose {len(ids)}.")
        elif post.get(key) in dict(MOTION_ANSWERS):
            picked[str(q.pk)] = post[key]
        else:
            errors.append(f"Choose for, against or abstain on “{q.text}”.")
    return picked, errors


@policy.require_signed_in
@require_http_methods(["GET", "POST"])
def ballot(request, pk, voter_pk):
    """Fill in, check, then cast. The cast ballot is final, whoever opens this page next."""
    v = _vote(request, pk)
    voter = get_object_or_404(policy.my_voters(request, v), pk=voter_pk)
    if v.status != Vote.OPEN:
        raise Http404
    ctx = {"vote": v, "voter": voter, "majority": majority(v.voters.count()), "voter_count": v.voters.count()}
    if voter.cast:
        if request.method == "POST":
            flash(request, "error", "Your choices were not counted, because a vote had already been cast.")
            return redirect("voting:ballot", v.pk, voter.pk)
        return page(request, "voting/ballot_cast.html",
                    ctx | {"ballot": voter.cast, "questions": _shown(v, voter, voter.cast.choices)})
    if not v.is_open:
        flash(request, "error", "Voting has closed.")
        return redirect("voting:vote", v.pk)

    mine = [n for n in voter.networks.all() if n.asn in policy.my_asns(request)]
    picked, errors, asn = {}, [], mine[0].asn
    step = request.POST.get("step")
    if request.method == "POST":
        picked, errors = _read_choices(v, request.POST)
        asn = next((n.asn for n in mine if str(n.asn) == request.POST.get("asn")), None)
        if asn is None:
            errors.append("Choose the network you are voting for.")
        if request.POST.get("authorized") != "yes":
            errors.append(f"Confirm that you are authorized to vote for {voter}.")
    ctx |= {"mine": mine, "asn": asn, "questions": _shown(v, voter, picked), "authorized": request.POST.get("authorized") == "yes"}
    if step in ("review", "cast") and not errors:
        if step == "review":
            return page(request, "voting/ballot_review.html", ctx)
        try:
            with transaction.atomic():
                if not Vote.objects.get(pk=v.pk).is_open:
                    flash(request, "error", "Voting has closed. Your vote was not counted.")
                    return redirect("voting:vote", v.pk)
                Ballot.objects.create(voter=voter, choices=picked, authorized=True, asn=asn, user=request.user,
                                      name=request.user.get_full_name() or request.user.email, email=request.user.email)
        except IntegrityError:
            flash(request, "error", "Someone else voted first. Your choices were not counted.")
        else:
            flash(request, "ok", f"Your vote for {voter} has been cast. Thank you.")
        return redirect("voting:ballot", v.pk, voter.pk)
    ctx["errors"] = errors if step in ("review", "cast") else []
    return page(request, "voting/ballot.html", ctx)
