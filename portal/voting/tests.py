"""Member voting tests (design doc 023). All people, organizations and ASNs are synthetic."""
import datetime
import logging
import time
from unittest import mock

import httpx
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.test import TestCase, override_settings
from django.urls import get_resolver, reverse
from django.utils import timezone

from . import count, roll
from .models import Ballot, Candidate, Question, Vote, Voter, VoterNetwork

ADMIN = ["IX Administrators"]
DAY = datetime.timedelta(days=1)
PEOPLE = [
    {"asn": 64496, "name": "Example Networks", "type": "Member", "voting": True},
    {"asn": 64497, "name": "Example Networks West", "type": "Member", "voting": True},
    {"asn": 64498, "name": "Sunny Peering Co-op", "type": "Member", "voting": True},
    {"asn": 64499, "name": "Friendly Root DNS", "type": "Exempt", "voting": False},
    {"asn": 64500, "name": "Example IX", "type": "Infrastructure", "voting": False},
]
ORGS = {64496: (1, "Example Networks, Inc."), 64497: (1, "Example Networks, Inc."), 64498: (2, "Sunny Peering Co-op"),
        64499: (3, "Friendly Root DNS"), 64500: (4, "Example IX")}


def _views():
    for r in get_resolver().url_patterns:
        for p in getattr(r, "url_patterns", []):
            if p.callback.__module__ in ("voting.views", "voting.admin_views"):
                yield p


@override_settings(LG_USE_FIXTURES=False,
                   CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
                   STORAGES={"staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}})
class Base(TestCase):
    def setUp(self):
        self.users = {}
        cache.clear()

    def login(self, name="ada", asns=(), groups=()):
        if name not in self.users:
            self.users[name] = get_user_model().objects.create_user(
                f"{name}@example.org", f"{name}@example.org", first_name=name.title(), last_name="Example")
        self.client.force_login(self.users[name])
        s = self.client.session
        s["oidc_asns"] = list(asns)
        s["oidc_groups"] = [f"as{a}" for a in asns] + list(groups)
        s["oidc_is_ix_admin"] = ADMIN[0] in groups
        s["oidc_id_token_expiration"] = time.time() + 3600
        s.save()
        return self.users[name]

    def admin(self, name="admin", asns=()):
        return self.login(name, asns, ADMIN)

    def make(self, seats=1, candidates=("Kim Kind", "Sam Sunny"), motion=False, status=Vote.OPEN, **kw):
        """A vote with two voters: Example Networks (two ASNs) and Sunny Peering."""
        now = timezone.now()
        v = Vote.objects.create(title="Board election", status=status, nominations_close=now - DAY, roll_built_at=now,
                                closes_at=now + 20 * DAY, opened_at=now, quorum=1, **kw)
        self.people = []
        if seats:
            q = Question.objects.create(vote=v, kind="election", text="Election", seats=seats, rule="all_members")
            self.people = [Candidate.objects.create(question=q, name=c, email="secret@example.org", status="accepted")
                           for c in candidates]
        if motion:
            Question.objects.create(vote=v, kind="motion", text="Plant a tree", position=1)
        self.one = self.voter(v, "Example Networks, Inc.", 64496, 64497)
        self.two = self.voter(v, "Sunny Peering Co-op", 64498)
        return v

    def voter(self, vote, name, *asns):
        voter = Voter.objects.create(vote=vote, name=name)
        for a in asns:
            VoterNetwork.objects.create(vote=vote, voter=voter, asn=a, name=f"Net {a}")
        return voter

    def close(self, vote):
        Vote.objects.filter(pk=vote.pk).update(closes_at=timezone.now() - datetime.timedelta(seconds=1))
        vote.refresh_from_db()

    def answers(self, vote, picks=(), motion="for", **kw):
        data = {"asn": "64496", "authorized": "yes", "step": "cast"}
        for q in vote.questions.all():
            data[f"q{q.pk}"] = [c.pk for c in picks] if q.is_election else motion
        return data | kw

    def cast(self, vote, voter, follow=True, **kw):
        return self.client.post(reverse("voting:ballot", args=[vote.pk, voter.pk]), self.answers(vote, **kw), follow=follow)

    def put(self, voter, choices, user=None):
        """A ballot without going through the pages."""
        user = user or self.login("robo")
        return Ballot.objects.create(voter=voter, choices=choices, authorized=True, asn=64496, user=user, name="R", email="r@example.org")

    def do(self, view, pk, /, **data):
        return self.client.post(reverse("voting:" + view, args=[pk]), data, follow=True)


class PolicyTests(Base):
    ADMIN_ONLY = "vote_admin"

    def test_every_view_has_the_policy_its_url_implies(self):
        found = list(_views())
        self.assertGreater(len(found), 15)
        for p in found:
            want = self.ADMIN_ONLY if str(p.pattern).startswith("admin/") else "signed_in"
            self.assertEqual(getattr(p.callback, "voting_policy", None), want, p.name)

    def _urls(self):
        for p in _views():
            n = str(p.pattern).count("<")
            yield p, reverse("voting:" + p.name, args=[1] * n)

    def test_signed_out_goes_to_login(self):
        for _p, url in self._urls():
            r = self.client.post(url)
            if r.status_code != 405:
                self.assertIn("/login/", r["Location"], url)

    def test_admin_pages_refuse_members_and_volunteers(self):
        self.make()
        for groups in ([], ["IX Volunteers"]):
            self.login("bob", [64496], groups)
            for p, url in self._urls():
                if p.callback.voting_policy == self.ADMIN_ONLY:
                    for r in (self.client.get(url), self.client.post(url)):
                        self.assertIn(r.status_code, (403, 405), url)

    def test_a_vote_is_hidden_from_others(self):
        v = self.make()
        for asns in ([], [64510]):
            self.login("eve", asns)
            for url in (reverse("voting:vote", args=[v.pk]), reverse("voting:ballot", args=[v.pk, self.one.pk])):
                self.assertEqual(self.client.get(url).status_code, 404)
            self.assertNotContains(self.client.get(reverse("voting:mine")), "Board election")

    def test_session_without_networks_is_told_to_use_peeringdb(self):
        v = self.make()
        self.login("eve")
        self.assertContains(self.client.get(reverse("voting:vote", args=[v.pk])), "choose PeeringDB", status_code=404)

    def test_an_administrator_has_no_vote(self):
        v = self.make()
        self.admin()
        r = self.client.get(reverse("voting:vote", args=[v.pk]))
        self.assertEqual(r.status_code, 200)
        self.assertNotContains(r, reverse("voting:ballot", args=[v.pk, self.one.pk]))
        self.cast(v, self.one)
        self.assertEqual(Ballot.objects.count(), 0)

    def test_pages_are_not_cached(self):
        self.login()
        self.assertEqual(self.client.get(reverse("voting:mine"))["Cache-Control"], "no-store")

    def test_a_rehearsal_is_reached_only_by_its_link(self):
        v = self.make(status=Vote.NOMINATING, rehearsal=True)
        self.login("ada", [64496])
        url = reverse("voting:vote", args=[v.pk])
        for status in (Vote.NOMINATING, Vote.OPEN):
            Vote.objects.update(status=status)
            r = self.client.get(reverse("voting:mine"))
            self.assertNotContains(r, "Board election")
            self.assertFalse(r.context["show_votes"])
            self.assertContains(self.client.get(url), "This is a rehearsal")
        self.login("eve", [64510])
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_nav_link_only_with_something_to_see(self):
        self.login("ada", [64496])
        link = '<a href="/votes/" class="site-nav-link">Votes</a>'
        self.assertNotContains(self.client.get(reverse("voting:mine")), link, html=True)
        self.make()
        self.assertContains(self.client.get(reverse("voting:mine")), link, html=True)


class BallotTests(Base):
    def test_review_then_cast(self):
        v = self.make(motion=True)
        self.login("ada", [64496])
        kim = self.people[0]
        r = self.cast(v, self.one, picks=[kim], step="review")
        self.assertContains(r, "Not cast yet")
        self.assertEqual(Ballot.objects.count(), 0)
        r = self.cast(v, self.one, picks=[kim])
        b = Ballot.objects.get()
        self.assertEqual((b.voter, b.asn, b.email, b.authorized), (self.one, 64496, "ada@example.org", True))
        self.assertEqual(b.choices, {str(kim.question_id): [kim.pk], str(v.questions.last().pk): "for"})
        self.assertContains(r, "has been cast")

    def test_going_back_keeps_the_choices(self):
        v = self.make()
        self.login("ada", [64496])
        r = self.cast(v, self.one, picks=[self.people[1]], step="edit")
        self.assertContains(r, f'value="{self.people[1].pk}" checked')
        self.assertEqual(Ballot.objects.count(), 0)

    def test_a_colleague_finds_the_vote_cast_and_final(self):
        v = self.make()
        self.login("ada", [64496])
        self.cast(v, self.one, picks=[self.people[0]])
        self.login("bob", [64497])
        url = reverse("voting:ballot", args=[v.pk, self.one.pk])
        r = self.client.get(url)
        self.assertContains(r, "A vote has already been cast for Example Networks, Inc.")
        self.assertContains(r, "Ada Example voted for AS64496")
        self.assertContains(r, "Kim Kind")
        r = self.cast(v, self.one, picks=[self.people[1]], asn="64497")
        self.assertContains(r, "Your choices were not counted")
        self.assertEqual(Ballot.objects.get().choices, {str(self.people[0].question_id): [self.people[0].pk]})

    def test_two_at_once(self):
        v = self.make()
        rival = self.login("bob")
        self.login("ada", [64496])
        real = Ballot.objects.create

        def beaten(**kw):
            real(**kw | {"user": rival, "name": "Bob Example"})  # just before ours, in the same instant
            return real(**kw)
        with mock.patch.object(type(Ballot.objects), "create", side_effect=beaten):
            r = self.cast(v, self.one, follow=False)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.session["voting_flash"][0][0], "error")

    def test_the_database_allows_one_ballot(self):
        self.make()
        self.put(self.one, {})
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.put(self.one, {})

    def test_a_ballot_cannot_be_changed_or_deleted(self):
        self.make()
        b = self.put(self.one, {})
        self.assertRaises(TypeError, b.save)
        self.assertRaises(TypeError, b.delete)

    def test_one_person_two_organizations(self):
        v = self.make()
        self.login("ada", [64496, 64498])
        r = self.client.get(reverse("voting:vote", args=[v.pk]))
        for voter in (self.one, self.two):
            self.assertContains(r, reverse("voting:ballot", args=[v.pk, voter.pk]))
        self.cast(v, self.one)
        self.cast(v, self.two, asn="64498")
        self.assertEqual(Ballot.objects.count(), 2)

    def test_two_networks_choose_which_is_recorded(self):
        v = self.make()
        self.login("ada", [64496, 64497])
        self.assertContains(self.client.get(reverse("voting:ballot", args=[v.pk, self.one.pk])), '<option value="64497"')
        self.cast(v, self.one, asn="64497")
        self.assertEqual(Ballot.objects.get().asn, 64497)

    def test_refused(self):
        v = self.make(motion=True)
        self.login("ada", [64496])
        for kw, text in (({"picks": self.people}, "Choose at most 1"), ({"authorized": ""}, "Confirm that you are authorized"),
                         ({"motion": "maybe"}, "Choose for, against or abstain"), ({"asn": "64498"}, "Choose the network")):
            self.assertContains(self.cast(v, self.one, **kw), text)
        self.assertEqual(Ballot.objects.count(), 0)

    def test_only_accepted_candidates_count(self):
        v = self.make()
        bad = Candidate.objects.create(question=v.election, name="Not Accepted", email="n@example.org")
        self.login("ada", [64496])
        self.assertNotContains(self.client.get(reverse("voting:ballot", args=[v.pk, self.one.pk])), "Not Accepted")
        self.cast(v, self.one, picks=[bad])
        self.assertEqual(Ballot.objects.get().choices, {str(v.election.pk): []})

    def test_after_the_deadline(self):
        v = self.make()
        self.close(v)
        self.login("ada", [64496])
        self.assertContains(self.cast(v, self.one), "Voting has closed")
        self.assertEqual(Ballot.objects.count(), 0)

    def test_deadline_between_loading_and_saving(self):
        v = self.make()
        self.login("ada", [64496])
        states = iter([True, False])
        with mock.patch.object(Vote, "is_open", new_callable=mock.PropertyMock, side_effect=lambda: next(states, False)):
            self.cast(v, self.one, follow=False)
        self.assertEqual(Ballot.objects.count(), 0)

    def test_ballot_page_explains_the_rule_and_hides_emails(self):
        v = self.make()
        self.login("ada", [64496])
        r = self.client.get(reverse("voting:ballot", args=[v.pk, self.one.pk]))
        self.assertContains(r, "at least <b>2 votes</b>")
        self.assertContains(r, "it is final")
        self.assertNotContains(r, "secret@example.org")

    def test_statement_is_escaped(self):
        v = self.make()
        Candidate.objects.filter(pk=self.people[0].pk).update(statement="<script>alert(1)</script>")
        self.login("ada", [64496])
        self.assertNotContains(self.client.get(reverse("voting:vote", args=[v.pk])), "<script>alert(1)")


class PrivacyTests(Base):
    def test_administrators_never_see_choices(self):
        v = self.make(seats=1, motion=True)
        self.login("ada", [64496])
        records = []
        handler = logging.Handler()
        handler.emit = lambda r: records.append(r.getMessage())
        logging.getLogger().addHandler(handler)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        self.cast(v, self.one, picks=[self.people[0]], motion="against")
        self.assertNotIn("against", " ".join(records))
        self.admin()
        r = self.client.get(reverse("voting:manage", args=[v.pk]))
        self.assertContains(r, "Example Networks, Inc.: Ada Example")
        self.assertNotIn("results", r.context)
        self.assertNotContains(r, "Elected")
        self.assertEqual(self.client.get(reverse("voting:ballot", args=[v.pk, self.one.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse("voting:minutes", args=[v.pk])).status_code, 302)
        self.assertFalse(v.events.filter(what__icontains="against").exists())
        self.close(v)
        text = self.client.get(reverse("voting:minutes", args=[v.pk])).content.decode()
        self.assertIn("[voted] Example Networks, Inc.", text)
        for line in text.splitlines():
            self.assertFalse("Example Networks" in line and ("Kim" in line or "gainst" in line), line)
        self.assertNotIn("Ada", text)

    def test_members_wait_for_certification(self):
        v = self.make()
        self.put(self.one, {str(v.election.pk): [self.people[0].pk]})
        self.close(v)
        self.login("ada", [64496])
        url = reverse("voting:vote", args=[v.pk])
        self.assertNotContains(self.client.get(url), "Results</h2>")
        self.admin()
        self.do("certify", v.pk)
        self.login("ada", [64496])
        self.assertContains(self.client.get(url), "Results</h2>")


class CountTests(Base):
    def test_rounding(self):
        for n, q in ((1, 1), (9, 1), (10, 1), (11, 2), (88, 9), (90, 9), (94, 10)):
            self.assertEqual(count.quorum(n), q, n)
        for n, m in ((1, 1), (2, 2), (3, 2), (84, 43), (88, 45), (89, 45)):
            self.assertEqual(count.majority(n), m, n)

    def tally(self, seats, votes, voters, quorum=1):
        """votes: how many ballots name each candidate, dealt out one ballot at a time."""
        v = self.make(seats=seats, candidates=[f"C{i}" for i in range(len(votes))])
        extra = [self.voter(v, f"V{i}", 65000 + i) for i in range(voters - 2)]
        user, q = self.login("robo"), str(v.election.pk)
        for i, voter in enumerate([self.one, self.two, *extra][:max(votes)]):
            self.put(voter, {q: [c.pk for c, n in zip(self.people, votes) if i < n]}, user)
        Vote.objects.filter(pk=v.pk).update(quorum=quorum)
        v.refresh_from_db()
        r = count.results(v)["questions"][0]
        return r, {x["candidate"].name for x in r["rows"] if x["elected"]}

    def test_most_votes_but_too_few(self):
        r, elected = self.tally(1, [4, 3], voters=8)
        self.assertEqual((r["needed"], elected, r["unfilled"]), (5, set(), 1))

    def test_just_enough(self):
        self.assertEqual(self.tally(1, [5, 3], voters=8)[1], {"C0"})

    def test_more_reach_it_than_there_are_seats(self):
        r, elected = self.tally(2, [6, 7, 5], voters=8)
        self.assertEqual((elected, r["tie"]), ({"C0", "C1"}, False))

    def test_tie_for_the_last_seat(self):
        r, elected = self.tally(2, [7, 5, 5], voters=8)
        self.assertEqual((elected, r["tie"], r["unfilled"]), ({"C0"}, True, 1))
        self.assertEqual({x["candidate"].name for x in r["rows"] if x["tied"]}, {"C1", "C2"})

    def test_tie_above_the_last_seat_is_no_tie(self):
        self.assertEqual(self.tally(2, [6, 6, 5], voters=8)[1], {"C0", "C1"})

    def test_no_quorum_no_result(self):
        self.assertEqual(self.tally(1, [5], voters=8, quorum=6)[1], set())

    def test_motions(self):
        v = self.make(seats=0, motion=True)
        q = v.questions.get()
        extra = [self.voter(v, f"V{i}", 65000 + i) for i in range(4)]  # six voters
        user = self.login("robo")
        for voter, a in zip([self.one, self.two, *extra], ["for", "for", "abstain", "against"]):
            self.put(voter, {str(q.pk): a}, user)
        for rule, needed in (("majority", 3), ("two_thirds", 3), ("all_members", 4)):
            Question.objects.update(rule=rule)
            r = count.results(v)["questions"][0]
            self.assertEqual((r["needed"], r["yes"], r["no"], r["abstain"], r["passed"]), (needed, 2, 1, 1, False), rule)
        self.put(extra[2], {str(q.pk): "for"}, user)
        Question.objects.update(rule="majority")
        self.assertTrue(count.results(v)["questions"][0]["passed"])


class CandidateTests(Base):
    def seeking(self, **kw):
        v = self.make(candidates=(), status=Vote.NOMINATING, **kw)
        Vote.objects.filter(pk=v.pk).update(nominations_close=timezone.now() + DAY, closes_at=None)
        v.refresh_from_db()
        return v

    def submit(self, v, **kw):
        return self.client.post(reverse("voting:candidacy", args=[v.pk]),
                                {"name": "Kim Kind", "email": "kim@example.org", "statement": "Hello"} | kw, follow=True)

    def test_anyone_signed_in_can_come_forward_and_withdraw(self):
        v = self.seeking()
        self.login("kim")
        self.assertContains(self.client.get(reverse("voting:vote", args=[v.pk])), "Become a candidate")
        self.assertContains(self.submit(v), "You are down as a candidate")
        self.submit(v, statement="Better")
        c = Candidate.objects.get()
        self.assertEqual((c.statement, c.status, c.user), ("Better", "submitted", self.users["kim"]))
        self.submit(v, withdraw="1")
        c.refresh_from_db()
        self.assertEqual(c.status, "withdrawn")

    def test_affiliation_is_suggested_free_text_and_shown_to_administrators(self):
        v = self.seeking()
        url = reverse("voting:candidacy", args=[v.pk])
        self.login("kim", [64496, 64498])
        with mock.patch.object(roll, "organizations", return_value={a: ORGS[a] for a in (64496, 64498)}):
            r = self.client.get(url)
        for name in ("Example Networks, Inc.", "Sunny Peering Co-op"):
            self.assertContains(r, f'data-org="{name}"')
        self.submit(v, affiliation="Knitting Circle")
        self.admin()
        manage = reverse("voting:manage", args=[v.pk])
        self.assertContains(self.client.get(manage), "Affiliation: <b>Knitting Circle</b>")
        Candidate.objects.update(affiliation="")
        self.assertContains(self.client.get(manage), "none given")
        # An administrator entering someone else is not offered their own organizations.
        self.admin(asns=[64496])
        self.assertNotContains(self.client.get(reverse("voting:candidate_add", args=[v.pk])), "data-org")

    def test_suggestions_without_peeringdb_or_networks(self):
        tenants = [{"name": "AS64498", "description": "Sunny Peering"}]
        with mock.patch.object(roll, "organizations", side_effect=roll.RollError), \
                mock.patch.object(roll.services, "get_participants_for_asns", return_value=tenants):
            self.assertEqual(roll.names_for({64498}), ["Sunny Peering"])
            self.assertEqual(roll.names_for(set()), [])

    def test_changing_an_accepted_entry_reviews_it_again(self):
        v = self.seeking()
        self.login("kim")
        self.submit(v)
        Candidate.objects.update(status="accepted")
        self.submit(v, statement="Something new")
        self.assertEqual(Candidate.objects.get().status, "submitted")

    def test_not_after_the_closing_date(self):
        v = self.seeking()
        Vote.objects.update(nominations_close=timezone.now() - DAY)
        self.login("kim")
        self.assertContains(self.submit(v), "has passed")
        self.assertFalse(Candidate.objects.exists())

    def test_review(self):
        v = self.seeking()
        self.login("kim")
        self.submit(v)
        c = Candidate.objects.get()
        self.admin()
        self.assertContains(self.do("candidate_decide", c.pk, to="declined"), "Give a reason")
        self.do("candidate_decide", c.pk, to="declined", reason="Spam")
        c.refresh_from_db()
        self.assertEqual((c.status, c.reason), ("declined", "Spam"))
        self.do("candidate_decide", c.pk, to="accepted")
        c.refresh_from_db()
        self.assertEqual((c.status, c.reason), ("accepted", ""))

    def test_an_administrator_does_not_decide_or_certify_their_own(self):
        v = self.seeking()
        self.admin()
        self.submit(v)
        c = Candidate.objects.get()
        self.assertContains(self.do("candidate_decide", c.pk, to="accepted"), "Another administrator")
        c.refresh_from_db()
        self.assertEqual(c.status, "submitted")
        Vote.objects.update(status=Vote.OPEN, closes_at=timezone.now() - DAY)
        self.do("certify", v.pk)
        v.refresh_from_db()
        self.assertIsNone(v.certified_at)
        self.admin("other")
        self.do("certify", v.pk)
        v.refresh_from_db()
        self.assertIsNotNone(v.certified_at)

    def test_entered_for_someone_else(self):
        v = self.seeking()
        self.admin()
        for name in ("Pat Pleasant", "Lee Lovely"):  # more than one without a login
            self.client.post(reverse("voting:candidate_add", args=[v.pk]), {"name": name, "email": "p@example.org"})
        self.assertEqual(Candidate.objects.filter(user=None).count(), 2)


class RollTests(Base):
    def build(self, people=PEOPLE, **kw):
        v = Vote.objects.create(title="V", **kw)
        with mock.patch.object(roll, "participants", return_value=[dict(p) for p in people]), \
                mock.patch.object(roll, "organizations", side_effect=lambda asns: {a: o for a, o in ORGS.items() if a in asns}):
            n = roll.build(v)
        return v, n

    def test_one_voter_per_organization(self):
        v, n = self.build()
        self.assertEqual(n, 2)
        got = {x.name: [y.asn for y in x.networks.all()] for x in v.voters.all()}
        self.assertEqual(got, {"Example Networks, Inc.": [64496, 64497], "Sunny Peering Co-op": [64498]})
        self.assertEqual([(p["asn"], p["undecided"]) for p in v.left_out], [(64499, False), (64500, False)])

    def test_free_network_of_a_member_organization_joins_its_vote(self):
        people = [dict(PEOPLE[0]), PEOPLE[1] | {"voting": False, "type": "Exempt"}]
        v, n = self.build(people)
        self.assertEqual((n, v.voters.get().networks.count(), v.left_out), (1, 2, []))

    def test_network_unknown_to_peeringdb_stands_alone(self):
        v, n = self.build([PEOPLE[0], {"asn": 65001, "name": "New Pals", "type": "Member", "voting": True}])
        self.assertEqual(n, 2)
        self.assertTrue(v.voters.filter(name="New Pals", pdb_org_id=None).exists())

    def test_undecided_blocks_opening(self):
        v, _ = self.build([*PEOPLE, {"asn": 64511, "name": "Undecided Friends", "type": "Exempt", "voting": None}])
        Question.objects.create(vote=v, kind="motion", text="Plant a tree")
        self.admin()
        r = self.do("open", v.pk, closes_at=(timezone.now() + 20 * DAY).strftime("%Y-%m-%dT%H:%M"))
        self.assertContains(r, "not marked as voting members or not")
        v.refresh_from_db()
        self.assertEqual(v.status, Vote.DRAFT)
        self.assertContains(self.client.get(reverse("voting:voters", args=[v.pk])), "Undecided Friends")

    def test_a_rehearsal_has_the_real_list_and_sfmix(self):
        v, _ = self.build(rehearsal=True)
        self.assertEqual({x.name for x in v.voters.all()}, {"Example Networks, Inc.", "Sunny Peering Co-op", "Example IX"})
        self.assertEqual([p["asn"] for p in v.left_out], [64499])

    def test_merge_and_split(self):
        v, _ = self.build()
        self.admin()
        one, two = v.voters.all()
        self.do("voter_merge", two.pk, into=one.pk, reason="Same company")
        self.assertEqual(v.voters.get().networks.count(), 3)
        self.do("network_split", v.voters.get().networks.get(asn=64498).pk, reason="Not after all")
        self.assertEqual(v.voters.count(), 2)
        self.assertEqual(v.events.count(), 2)

    def test_participants_from_netbox(self):
        def tenant(i, asn, voting=None):
            return {"id": i, "name": f"AS{asn}", "description": f"Net {asn}",
                    "custom_fields": {"as_number": asn, "participant_type": "Member", "voting_member": voting}}
        data = {"tenants": [tenant(1, 64496, True), tenant(2, 64497, False), tenant(3, 64498)],
                "peering_ports": [{"custom_fields": {"participant": {"id": 1}}}],
                "ip_addresses": [{"tenant": {"id": 2}, "custom_fields": {"participant_lag": {"id": 9}}},
                                 {"tenant": {"id": 3}, "custom_fields": {"participant_lag": None}}]}
        with mock.patch.object(roll.services, "refresh_cache", return_value=True), \
                mock.patch.object(roll.services, "_get_data", return_value=data):
            got = roll.participants()
        # The third has no port yet, so it is not connected.
        self.assertEqual([(p["asn"], p["voting"]) for p in got], [(64496, True), (64497, False)])

    def test_sources_down_leave_the_list_alone(self):
        v = self.make(status=Vote.DRAFT)
        self.admin()
        with mock.patch.object(roll.services, "refresh_cache", return_value=False):
            self.assertContains(self.do("roll_build", v.pk), "NetBox did not answer")
        real = httpx.Client
        down = httpx.MockTransport(lambda r: httpx.Response(429))
        with mock.patch.object(roll, "participants", return_value=PEOPLE), \
                mock.patch("voting.roll.httpx.Client", lambda **kw: real(**kw | {"transport": down})):
            self.assertContains(self.do("roll_build", v.pk), "PeeringDB did not answer")
        self.assertEqual(v.voters.count(), 2)

    def test_organizations_from_peeringdb(self):
        def pdb(req):
            if req.url.path.endswith("/net"):
                self.assertEqual(req.url.params["asn__in"], "64496,64498")
                return httpx.Response(200, json={"data": [{"asn": 64496, "org_id": 1}, {"asn": 64498, "org_id": 2}]})
            return httpx.Response(200, json={"data": [{"id": 1, "name": "One"}, {"id": 2, "name": "Two"}]})
        real = httpx.Client
        with mock.patch("voting.roll.httpx.Client", lambda **kw: real(**kw | {"transport": httpx.MockTransport(pdb)})):
            self.assertEqual(roll.organizations({64496, 64498}), {64496: (1, "One"), 64498: (2, "Two")})


class RunningTests(Base):
    """An administrator takes an election from nothing to certified."""

    def when(self, days):  # an hour of daylight saving does not matter here
        return timezone.localtime(timezone.now() + days * DAY, datetime.timezone(datetime.timedelta(hours=-8))).strftime("%Y-%m-%dT%H:%M")

    def test_the_whole_way(self):
        self.admin()
        self.client.post(reverse("voting:vote_new"), {"title": "2027 board election", "seats": "1"})
        v = Vote.objects.get()
        self.assertEqual((v.election.seats, v.election.rule), (1, "all_members"))
        self.assertContains(self.do("nominations", v.pk, nominations_close=self.when(7)), "Call for candidates")
        self.login("kim", [64498])
        self.client.post(reverse("voting:candidacy", args=[v.pk]), {"name": "Kim Kind", "email": "kim@example.org"})
        self.admin()
        with mock.patch.object(roll, "participants", return_value=[dict(p) for p in PEOPLE]), \
                mock.patch.object(roll, "organizations", return_value=ORGS):
            self.do("roll_build", v.pk)
        self.assertContains(self.do("open", v.pk, closes_at=self.when(20)), "Wait until the closing date")
        Vote.objects.update(nominations_close=timezone.now() - DAY)
        self.assertContains(self.do("open", v.pk, closes_at=self.when(20)), "Accept or decline every candidate")
        self.do("candidate_decide", Candidate.objects.get().pk, to="accepted")
        for days in (5, 70):
            self.assertContains(self.do("open", v.pk, closes_at=self.when(days)), "10 to 60 days")
        r = self.do("open", v.pk, closes_at=self.when(20))
        self.assertContains(r, "Please vote: 2027 board election")
        self.assertContains(r, "That is 2 of 2")
        v.refresh_from_db()
        self.assertEqual((v.status, v.quorum), (Vote.OPEN, 1))
        self.do("notice", v.pk, notice_sent_on="2027-01-10", notice_how="Announcement list")
        kim = Candidate.objects.get()
        one, two = v.voters.all()
        self.login("ada", [64496])
        self.cast(v, one, picks=[kim])
        self.login("kim", [64498])
        self.cast(v, two, picks=[kim], asn="64498")
        self.close(v)
        self.admin()
        self.assertContains(self.client.get(reverse("voting:manage", args=[v.pk])), "Elected")
        self.do("certify", v.pk)
        text = self.client.get(reverse("voting:minutes", args=[v.pk])).content.decode()
        for want in ("2  Kim Kind  ELECTED", "Quorum: 1, met", "by Admin Example", "AS64499 Friendly Root DNS: Not a voting member"):
            self.assertIn(want, text)

    def test_frozen_once_open(self):
        v = self.make(motion=True)
        self.admin()
        motion = v.questions.get(kind="motion")
        for view, pk, data in (("motion_add", v.pk, {"text": "x", "rule": "majority"}), ("motion_delete", motion.pk, {}),
                               ("nominations", v.pk, {"nominations_close": self.when(3)}), ("roll_build", v.pk, {}),
                               ("candidate_decide", self.people[0].pk, {"to": "declined", "reason": "x"}),
                               ("voter_merge", self.one.pk, {"into": self.two.pk, "reason": "x"}),
                               ("network_split", self.one.networks.first().pk, {"reason": "x"}),
                               ("open", v.pk, {"closes_at": self.when(20)}), ("vote_edit", v.pk, {"title": "x"}),
                               ("candidate_add", v.pk, {"name": "x", "email": "x@example.org"})):
            self.assertContains(self.do(view, pk, **data), "can no longer be changed", msg_prefix=view)
        self.assertEqual((v.questions.count(), v.voters.count(), Candidate.objects.count()), (2, 2, 2))

    def test_an_old_list_must_be_rebuilt(self):
        v = self.make(status=Vote.NOMINATING)
        Vote.objects.update(roll_built_at=timezone.now() - 2 * DAY)
        self.admin()
        self.assertContains(self.do("open", v.pk, closes_at=self.when(20)), "more than a day old")

    def test_cancel(self):
        v = self.make()
        self.admin()
        self.assertContains(self.do("cancel", v.pk), "Give a reason")
        self.do("cancel", v.pk, reason="Wrong list")
        self.login("ada", [64496])
        self.cast(v, self.one)
        self.assertEqual(Ballot.objects.count(), 0)

    def test_certify_only_after_the_deadline(self):
        v = self.make()
        self.admin()
        self.do("certify", v.pk)
        v.refresh_from_db()
        self.assertIsNone(v.certified_at)

    def test_editing_seats_and_rehearsal(self):
        v = self.make(status=Vote.DRAFT)
        self.admin()
        url = reverse("voting:vote_edit", args=[v.pk])
        self.client.post(url, {"title": "V", "seats": "3"})
        self.assertEqual((v.election.seats, v.voters.count()), (3, 2))
        self.client.post(url, {"title": "V", "seats": "3", "rehearsal": "on"})
        v.refresh_from_db()
        self.assertEqual((v.rehearsal, v.voters.count(), v.roll_built_at), (True, 0, None))
        r = self.do("nominations", v.pk, nominations_close=self.when(3))
        self.assertContains(r, "[REHEARSAL]")
        self.assertNotContains(r, "to the announcement list")
