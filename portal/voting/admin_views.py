"""Setting up and running a vote (IX Administrators; design doc 023).

Every change is recorded as a VoteEvent. Nothing here may show an administrator how
an organization voted, or any count before the deadline.
"""
from functools import wraps

from django.db import transaction
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import notices, policy, roll
from .count import majority, quorum, results
from .forms import CandidateForm, MotionForm, NominationsForm, NoticeForm, OpenForm, VoteForm
from .models import Candidate, Question, Vote, VoteEvent, Voter, VoterNetwork
from .views import flash, page


def _log(request, vote, what):
    VoteEvent.objects.create(vote=vote, actor=request.user, what=what[:500])


def _first_error(form):
    return next(iter(form.errors.values()))[0]


def _is_own(request, vote):
    """This administrator is a candidate here, so others review and certify."""
    return Candidate.objects.filter(question__vote=vote, user=request.user).exclude(status=Candidate.WITHDRAWN).exists()


def settable_vote(view):
    """For actions that change what members will decide on: refused once it has opened."""
    @wraps(view)
    def wrapped(request, pk):
        vote = get_object_or_404(Vote, pk=pk)
        if not vote.settable:
            flash(request, "error", "This vote can no longer be changed.")
            return redirect("voting:manage", vote.pk)
        return view(request, vote)
    return wrapped


@policy.require_admin
def votes(request):
    rows = Vote.objects.annotate(
        to_review=Count("questions__candidates", filter=Q(questions__candidates__status=Candidate.SUBMITTED)))
    return page(request, "voting/admin/votes.html", {"votes": rows})


def _save_vote(request, form):
    vote = form.save(commit=False)
    vote.created_by = vote.created_by or request.user
    if "rehearsal" in form.changed_data:
        vote.roll_built_at = None  # the list was made for other voters
    seats = form.cleaned_data["seats"]
    with transaction.atomic():
        vote.save()
        if vote.roll_built_at is None:
            vote.voters.all().delete()
        election = vote.election
        if seats and election:
            election.seats = seats
            election.text = f"Election of {seats} director{'s' if seats > 1 else ''}"
            election.save(update_fields=["seats", "text"])
        elif seats:
            Question.objects.create(vote=vote, kind=Question.ELECTION, seats=seats, rule=Question.ALL_MEMBERS,
                                    text=f"Election of {seats} director{'s' if seats > 1 else ''}")
        elif election:
            election.delete()
    return vote


@policy.require_admin
def vote_new(request):
    form = VoteForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        vote = _save_vote(request, form)
        _log(request, vote, "Created")
        return redirect("voting:manage", vote.pk)
    return page(request, "voting/admin/vote_form.html", {"form": form})


@policy.require_admin
@settable_vote
def vote_edit(request, vote):
    form = VoteForm(request.POST or None, instance=vote)
    if request.method == "POST" and form.is_valid():
        _save_vote(request, form)
        if form.changed_data:
            _log(request, vote, "Changed " + ", ".join(f.replace("_", " ") for f in form.changed_data))
        return redirect("voting:manage", vote.pk)
    return page(request, "voting/admin/vote_form.html", {"form": form, "vote": vote})


def _blockers(vote):
    """What must be done before voting can open."""
    out = []
    questions = list(vote.questions.all())
    if not questions:
        out.append("Add an election or a motion.")
    election = vote.election
    if election:
        if vote.status == Vote.DRAFT:
            out.append("Open the election for candidates.")
        elif vote.seeking:
            out.append("Wait until the closing date for candidates.")
        states = set(election.candidates.values_list("status", flat=True))
        if Candidate.SUBMITTED in states:
            out.append("Accept or decline every candidate.")
        elif vote.status == Vote.NOMINATING and not vote.seeking and Candidate.ACCEPTED not in states:
            out.append("There are no accepted candidates.")
    if not vote.roll_built_at:
        out.append("Build the voter list.")
    elif (timezone.now() - vote.roll_built_at).days >= 1:
        out.append("The voter list is more than a day old. Build it again.")
    if vote.undecided:
        out.append("Some participants are not marked as voting members or not. Decide them in NetBox, then build the list again.")
    if vote.roll_built_at and not vote.voters.exists():
        out.append("The voter list is empty.")
    return out


@policy.require_admin
def manage(request, pk):
    vote = get_object_or_404(Vote, pk=pk)
    voters = list(vote.voters.select_related("ballot").prefetch_related("networks"))
    election = vote.election
    ctx = {
        "vote": vote, "questions": vote.questions.all(), "rules": Question.RULES, "election": election,
        "candidates": election.candidates.all() if election else [], "own": _is_own(request, vote),
        "voter_count": len(voters), "majority": majority(len(voters)),
        "quorum": vote.quorum or quorum(len(voters)), "events": vote.events.select_related("actor"),
        "today": timezone.localdate(),
    }
    if vote.settable:
        ctx["blockers"] = _blockers(vote)
        if vote.seeking:
            ctx["call_text"] = notices.call_for_candidates(request, vote)
    elif vote.status == Vote.OPEN:
        ctx |= {"voted": [v for v in voters if v.cast], "not_voted": [v for v in voters if not v.cast],
                "notice_text": notices.ballot_notice(request, vote)}
        if vote.is_closed:
            ctx["results"] = results(vote)
    return page(request, "voting/admin/manage.html", ctx)


@require_POST
@policy.require_admin
@settable_vote
def motion_add(request, vote):
    form = MotionForm(request.POST)
    if form.is_valid():
        q = form.save(commit=False)
        q.vote, q.kind, q.position = vote, Question.MOTION, vote.questions.count() + 1
        q.save()
        _log(request, vote, f"Added the motion “{q.text}”")
    else:
        flash(request, "error", _first_error(form))
    return redirect("voting:manage", vote.pk)


@require_POST
@policy.require_admin
def motion_delete(request, pk):
    q = get_object_or_404(Question, pk=pk, kind=Question.MOTION)
    if q.vote.settable:
        _log(request, q.vote, f"Removed the motion “{q.text}”")
        q.delete()
    else:
        flash(request, "error", "This vote can no longer be changed.")
    return redirect("voting:manage", q.vote_id)


# ── Candidates ──────────────────────────────────────────────────────────────

@require_POST
@policy.require_admin
@settable_vote
def nominations(request, vote):
    """Open the election for candidates, or move the closing date."""
    form = NominationsForm(request.POST)
    if not vote.election:
        flash(request, "error", "This vote has no election.")
    elif not form.is_valid():
        flash(request, "error", _first_error(form))
    else:
        first = vote.status == Vote.DRAFT
        vote.status, vote.nominations_close = Vote.NOMINATING, form.cleaned_data["nominations_close"]
        vote.save(update_fields=["status", "nominations_close"])
        when = timezone.localtime(vote.nominations_close).strftime("%Y-%m-%d %H:%M Pacific")
        _log(request, vote, f"Opened for candidates until {when}" if first else f"Candidates can come forward until {when}")
        flash(request, "ok", "The election is open for candidates." + ("" if vote.rehearsal else " Send the call below to the announcement list.")
              if first else "Closing date for candidates changed.")
    return redirect("voting:manage", vote.pk)


@policy.require_admin
@settable_vote
def candidate_add(request, vote):
    """For someone who cannot sign in to the portal."""
    if not vote.election:
        flash(request, "error", "This vote has no election.")
        return redirect("voting:manage", vote.pk)
    form = CandidateForm(request.POST or None, instance=Candidate(question=vote.election))
    if request.method == "POST" and form.is_valid():
        c = form.save()
        _log(request, vote, f"Entered {c} as a candidate")
        return redirect("voting:manage", vote.pk)
    return page(request, "voting/candidacy.html", {"vote": vote, "form": form, "for_other": True})


@require_POST
@policy.require_admin
def candidate_decide(request, pk):
    c = get_object_or_404(Candidate.objects.select_related("question__vote"), pk=pk)
    vote, to = c.question.vote, request.POST.get("to")
    reason = request.POST.get("reason", "").strip()[:300]
    if not vote.settable:
        flash(request, "error", "This vote can no longer be changed.")
    elif c.user_id == request.user.pk:
        flash(request, "error", "Another administrator must decide on your own candidacy.")
    elif to == Candidate.DECLINED and not reason:
        flash(request, "error", "Give a reason for declining.")
    elif to in (Candidate.ACCEPTED, Candidate.DECLINED, Candidate.WITHDRAWN) and c.status != Candidate.WITHDRAWN:
        c.status, c.reason = to, reason if to == Candidate.DECLINED else ""
        c.save(update_fields=["status", "reason", "updated_at"])
        _log(request, vote, f"{c.get_status_display()} candidate {c}" + (f": {reason}" if c.reason else ""))
    return redirect("voting:manage", vote.pk)


# ── The voter list ──────────────────────────────────────────────────────────

@policy.require_admin
def voters(request, pk):
    vote = get_object_or_404(Vote, pk=pk)
    rows = vote.voters.prefetch_related("networks")
    return page(request, "voting/admin/voters.html", {
        "vote": vote, "voters": rows, "left_out": vote.left_out, "quorum": quorum(len(rows)), "majority": majority(len(rows))})


@require_POST
@policy.require_admin
@settable_vote
def roll_build(request, vote):
    try:
        n = roll.build(vote)
    except roll.RollError as e:
        flash(request, "error", str(e))
    else:
        _log(request, vote, f"Built the voter list: {n} voters, {len(vote.left_out)} participants left out")
    return redirect("voting:voters", vote.pk)


@require_POST
@policy.require_admin
def voter_merge(request, pk):
    voter = get_object_or_404(Voter.objects.select_related("vote"), pk=pk)
    into = Voter.objects.filter(vote=voter.vote, pk=request.POST.get("into") or 0).exclude(pk=pk).first()
    reason = request.POST.get("reason", "").strip()
    if not voter.vote.settable:
        flash(request, "error", "This vote can no longer be changed.")
    elif not into or not reason:
        flash(request, "error", "Choose the organization to merge into, and give a reason.")
    else:
        _log(request, voter.vote, f"Merged {voter} into {into}: {reason}")
        roll.merge(voter, into, reason)
    return redirect("voting:voters", voter.vote_id)


@require_POST
@policy.require_admin
def network_split(request, pk):
    net = get_object_or_404(VoterNetwork.objects.select_related("vote", "voter"), pk=pk)
    reason = request.POST.get("reason", "").strip()
    if not net.vote.settable:
        flash(request, "error", "This vote can no longer be changed.")
    elif not reason or net.voter.networks.count() < 2:
        flash(request, "error", "Give a reason for the split.")
    else:
        _log(request, net.vote, f"Split AS{net.asn} from {net.voter}: {reason}")
        roll.split(net, reason)
    return redirect("voting:voters", net.vote_id)


# ── Opening, notice, closing ────────────────────────────────────────────────

@require_POST
@policy.require_admin
@settable_vote
def open_vote(request, vote):
    blockers = _blockers(vote)
    form = OpenForm(request.POST, vote=vote)
    if blockers:
        flash(request, "error", blockers[0])
    elif not form.is_valid():
        flash(request, "error", _first_error(form))
    else:
        n = vote.voters.count()
        vote.status, vote.opened_at, vote.closes_at, vote.quorum = Vote.OPEN, timezone.now(), form.cleaned_data["closes_at"], quorum(n)
        vote.save(update_fields=["status", "opened_at", "closes_at", "quorum"])
        when = timezone.localtime(vote.closes_at).strftime("%Y-%m-%d %H:%M Pacific")
        _log(request, vote, f"Opened voting until {when}, with {n} voters and a quorum of {vote.quorum}")
        flash(request, "ok", "Voting is open." + ("" if vote.rehearsal else " Send the notice below to the announcement list."))
    return redirect("voting:manage", vote.pk)


@require_POST
@policy.require_admin
def notice(request, pk):
    vote = get_object_or_404(Vote, pk=pk, status=Vote.OPEN)
    form = NoticeForm(request.POST, instance=vote)
    if form.is_valid():
        form.save()
        _log(request, vote, f"Notice sent on {vote.notice_sent_on}: {vote.notice_how}")
    else:
        flash(request, "error", "Say when the notice was sent, and how.")
    return redirect("voting:manage", vote.pk)


@require_POST
@policy.require_admin
def cancel(request, pk):
    vote = get_object_or_404(Vote, pk=pk)
    reason = request.POST.get("reason", "").strip()
    if vote.certified_at or vote.status == Vote.CANCELLED:
        flash(request, "error", "This vote can no longer be cancelled.")
    elif not reason:
        flash(request, "error", "Give a reason for cancelling.")
    else:
        vote.status = Vote.CANCELLED
        vote.save(update_fields=["status"])
        _log(request, vote, f"Cancelled: {reason}")
    return redirect("voting:manage", vote.pk)


@require_POST
@policy.require_admin
def certify(request, pk):
    vote = get_object_or_404(Vote, pk=pk)
    if not vote.is_closed or vote.certified_at:
        flash(request, "error", "Only a closed vote can be certified, and only once.")
    elif _is_own(request, vote):
        flash(request, "error", "You are a candidate, so another administrator must certify this.")
    else:
        vote.certified_at, vote.certified_by = timezone.now(), request.user
        vote.save(update_fields=["certified_at", "certified_by"])
        _log(request, vote, "Certified the results")
        flash(request, "ok", "Certified. Everyone on the voter list can now see the results.")
    return redirect("voting:manage", vote.pk)


@policy.require_admin
def minutes(request, pk):
    vote = get_object_or_404(Vote, pk=pk)
    if not vote.is_closed:
        flash(request, "error", "There is a record for the minutes once voting has closed.")
        return redirect("voting:manage", vote.pk)
    resp = HttpResponse(notices.minutes(vote), content_type="text/plain; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="sfmix-vote-{vote.pk}.txt"'
    return resp
