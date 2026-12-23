# 023 — Member voting

Status: Live since 2026-12-23; not rehearsed yet, and no vote created. Portal work item 46 (was Jira WEB-5). The first use is the election of
directors for three seats, for which candidates are being sought now.

## Problem

Members elect the directors and sometimes vote on motions. Past elections used a Google Form, which could not tell who was
voting or hold each organization to one vote. In 2024 we looked at a hosted voting service, but it could not let one person
vote for two organizations.

The portal already signs participants in through PeeringDB and knows every ASN they represent (doc 003). Only the voting is
missing.

## Proposal

A `voting` app in the portal. For an election, an IX Administrator first opens it for candidates, who put themselves
forward in the portal. The administrator then freezes the list of voters and opens the vote. Members vote in the portal
until the deadline. The portal then counts, checks quorum and produces a record for the minutes. NetBox records
which participants are voting members.

Out of scope for now: nominating someone else, proxies, write-ins, votes taken live at a meeting, and sending email.

## Decisions

| Question | Decision |
|---|---|
| Who can be a candidate? | Anyone who can sign in puts themselves forward. An administrator can add someone who cannot |
| Who gets a vote? | Each member organization gets one, however many networks it has |
| Do fee-exempt networks vote? | Nonprofits on a free port do not. Members whose services offset their fee do |
| Where is that recorded? | In NetBox, in a new `voting_member` field on each participant |
| Who may cast it? | Anyone PeeringDB lists in the organization. We keep no list of named voters |
| Can a vote be changed? | No, a vote is final once cast. Changing it may come later (see "Later: changing a vote") |
| Is the voter recorded? | Yes: who voted, for which network, and when |
| What wins a seat? | Votes from a majority of all voting members, as §4.3 says. The ballot page explains it |
| Is it secret? | Not from the voter's own organization. The portal never shows one organization's choices to anyone else |

## What the bylaws require

From the [2015 bylaws](https://sfmix.org/docs/SFMIX_Bylaws_20150525.pdf):

| Section | Rule | In the portal |
|---|---|---|
| 3.3.1 | One vote per member on each issue | One ballot per organization |
| 3.3.2 | In an election, one vote for each of as many people as there are seats; no cumulative voting | Pick up to N different candidates |
| 3.7 | Notice 7 to 60 days before a meeting. State law says 10 to 90 (Corp. Code §5511) | Voting must stay open for 10 to 60 days, which meets both |
| 3.9 | Quorum is 10% of members entitled to vote | Worked out when the list is frozen, rounded up |
| 3.10 | A motion needs a majority of the votes of the members represented | For-votes must exceed half of the ballots cast, so abstaining does not help a motion pass |
| 4.3 | A director needs "a majority vote of all members entitled to vote" | More than half of all voters, whether or not they voted |
| 3.14 | A vote may be held by electronic ballot, sent to every member. It must state the responses needed for quorum, the approval needed for each motion, and the deadline | Shown on the ballot and in the notice text |

## Candidates

An administrator creates an election with a number of seats, then opens it for candidates until a date. The portal gives them
a link and the text of the call for candidates to send to the announcement list.

- **Putting yourself forward.** Anyone signed in to the portal can fill in their name, affiliation, contact email and a
  statement. The bylaws set no qualifications beyond being elected, so there is no membership check. They can change
  or withdraw it until the closing date. The affiliation is free text, with buttons to fill in the organizations
  PeeringDB lists them for.
- **Without a login.** Someone who has no PeeringDB account writes to us, and an administrator enters it for them.
- **Review.** An administrator accepts or declines each one, with a reason for declining. This is to stop spam and
  mistakes, not to choose candidates. Nobody reviews their own.
- **On the ballot.** Voters see each accepted candidate's name, affiliation and statement, never the email. The order is
  shuffled for each voting organization, so that nobody gains from being listed first.

The closing date can be moved while candidates are being sought. Voting cannot open until it has passed, every
submission has been decided, and at least one candidate is accepted. A vote with only motions skips all this.

## Who votes

**In NetBox.** The participant tenant gets a custom field, `voting_member`: yes, no, or empty for not decided. It is
defined in `ansible/netbox_schema.playbook.yml` with the others.

`participant_type` cannot answer this, because Exempt covers two different things. The board resolved on 2017-01-25, and
again on 2020-06-07, that nonprofits using a free port are non-voting participants, and that they become voting members
if they pay for more. Another 2017-01-25 resolution lets members offset their fee with services such as transport; they
are still members. Bylaws §3.2 fits this: a connection is needed to qualify, but the board appoints members.

| Participant type | `voting_member` starts as |
|---|---|
| Member | Yes |
| Exempt | Set by hand for each one, with a NetBox journal entry saying why |
| Infrastructure | No |

`scripts/new_participant.py` sets it to yes along with the Member type. Participants created by `discovery.py` start
empty, so someone has to decide. The field does not change `participant_type`, which the looking glass and the IX-F export
read, and it is not shown publicly.

**Building the list.** The portal takes every participant with a peering port and `voting_member` set to yes, and groups
them by their organization in PeeringDB (`org_id` on its `net` records). An organization votes if any of its networks is
a voting member. A vote cannot be opened while any connected participant is undecided.

On 2026-12-23 there were 94 organizations. Leaving out the six that look like nonprofits on a free port gives 88 voters, a
quorum of 9, and 45 votes to win a seat.

An administrator reviews the list and can merge organizations (one company with two PeeringDB organizations) or split
one, with a reason. To add or remove a voter, change NetBox and rebuild the list. Participants left out are listed too,
with why.

**Freezing it.** Opening the vote freezes the voters, their ASNs, the questions, the quorum and the votes needed to win.
A network that joins later does not vote in it, and one that leaves still can. If something is wrong, the vote is
cancelled and a new one made. If PeeringDB cannot be reached, the list cannot be built, and the vote waits.

**Matching people to voters.** A signed-in person may vote for every voter on the list that has one of the ASNs in their
session (`oidc_asns`). Someone who represents several organizations sees one ballot for each and casts them separately.
Being an IX Administrator gives nobody a vote.

Voters must sign in through PeeringDB. Signing in through GitHub gives a session only the SFMIX roles and no ASNs, so the
voting page tells anyone it cannot match to sign out and come back through PeeringDB.

PeeringDB's `networks` claim holds every network of every organization the person belongs to, as a member or an admin,
whether or not they can edit it (checked in PeeringDB's source, 2026-12-23). So any colleague in the PeeringDB
organization can vote for it. We accept that: the organization controls who is in it, and its members can see who voted.

Corp. Code §5056 has a member that is not a person authorize, in writing, whoever votes for it. So each ballot has a box
the voter must tick, "I am authorized to vote for Example Networks", and it is stored with the ballot.

## Casting a vote

The first person from an organization fills in the ballot, ticks the authorization box and sees a summary of their choices.
It says the vote is final, and that nobody in the organization can change it. Only then can they cast it.

After that, everyone from the organization, including the person who voted, sees this and the ballot as it was cast:

> **A vote has already been cast for Example Networks.** Alex Example voted for AS64496 on May 3 at 2:14 PM. Votes are final
> and cannot be changed.

- **Two people at once.** Only the first is saved. The second person sees the message above, and that their own choices were
  not counted.
- **The network recorded** is the one the person voted through. If they represent several networks of the same
  organization, they choose which; it is still one vote.
- **Disputes.** If an organization says the person was not authorized, that is for the board to settle. The portal has no
  way to remove or alter a ballot.

The deadline is checked on the server in the transaction that saves the ballot, so it does not depend on a scheduled job.

## Explaining what it takes to win

Any election shows this above the candidates, with the numbers from the frozen list. The notice text has it too:

> **Every vote matters.** Our bylaws (§4.3) say a director must win the votes of a majority of all voting members, not
> just of those who vote. There are 88 voting members, so each candidate needs at least 45 votes. Not voting has the same
> effect as not choosing any candidate. You can vote for up to 3.

If more candidates reach that number than there are seats, those with the most votes win. If a seat is not won, the
sitting director stays until a successor is elected (Corp. Code §5220), and the board can fill a vacancy (§4.18). Results
say so.

## Privacy

Everyone is told this on the ballot page before voting:

> Others in your organization can see this vote. SFMIX administrators can see that you voted, but the portal does not show
> them your choices.

Ballots are stored with the organization and the person, so that an organization can see what was cast for it, and so that
changing a vote can be added later. Someone with access to the database or its backups could therefore look up a vote, and
operators may themselves be candidates. We accept this and do not call it a secret ballot.

While voting is open, administrators see turnout and nothing about how it is going. Errors, logs and the audit trail
never contain choices.

## Results

After the deadline, administrators see the counts. An administrator who is not a candidate checks and certifies them;
after that, everyone who could vote sees them too.

- **Quorum:** ballots cast against ballots needed. Without quorum, nothing passes.
- **Motions:** for, against and abstain, and whether it passed. A motion can instead be set to need two thirds of the ballots
  cast, or a majority of all voting members.
- **Elections:** votes for each candidate, as a share of ballots cast and of all voters, and whether each one reached
  the number needed to win. A tie for the last seat is reported as a tie.

The export for the minutes has the questions, the voter list with its changes and reasons, who voted, the counts, and who
certified them. It leaves out how anyone voted.

## Data

All in the portal's SQLite database, which is backed up every 6 hours (doc 013).

| Table | Holds |
|---|---|
| `Vote` | Title, introduction, status (draft, seeking candidates, open, cancelled), whether it is a rehearsal, closing dates, quorum, when the notice went out, who opened and certified it. "Closed" is an open vote past its deadline |
| `Question` | Its vote, order, text, kind (election or motion), seats, votes needed to pass or win |
| `Candidate` | Its question, name, affiliation, email, statement, who submitted it, whether accepted, reason if declined |
| `Voter` | Its vote, organization name, PeeringDB org id, reason if merged or split |
| `VoterNetwork` | Its voter, ASN, name. An ASN appears once per vote |
| `Ballot` | Its voter, choices, the authorization tick, ASN voted through, portal user, their name and email at the time, when |
| `VoteEvent` | Every administrator action, with who and when |

A voter has at most one `Ballot`, which the database enforces. That is also what stops two people saving at once. Ballots are
never updated or deleted.

## Access policy

`voting/policy.py` names each ability, as in `work/policy.py`, and a test checks that every view uses it.

| | Public | Signed in, not on the list | On the list | IX Administrator |
|---|---|---|---|---|
| Put yourself forward while candidates are sought | No | Yes | Yes | Yes |
| See candidates' emails, accept or decline them | No | No | No | Yes, but not their own |
| See an open vote and its questions | No | No | Yes | Yes |
| Cast or see a ballot | No | No | Own organizations only | No, unless also on the list |
| Set up, open, cancel, certify | No | No | No | Yes |
| See turnout while open | No | No | No | Yes |
| See results | No | No | Once certified | After the deadline |

IX Volunteers have no special access. The pages are in English only, because the ballot's wording is what counts. Pages
are sent with `Cache-Control: no-store`.

## Notice

An administrator sends the notice by hand to the SFMIX announcement list. There is no automated mailing or CRM, and this
design does not add one. The call for candidates goes out the same way. The portal helps with:

- **One link for everyone.** It carries no token: the recipient signs in through PeeringDB and sees their own ballots, so it
  is safe to send to a list or forward.
- **The text to paste:** the questions, how to vote, the deadline, the quorum and the approval needed.
- **A record** of when it was sent, how, and by whom.
- **A list of organizations that have not voted**, on the turnout page, for deciding on a reminder.

§3.14 requires the ballot to go to every member, and the portal cannot tell who is on the announcement list. So before
sending, someone checks the list against the frozen voter list and contacts any organization that is missing directly.

## Rules we apply

Worked out on 2026-12-23 from the bylaws, the articles, the published minutes and the California Corporations Code. This is
our own reading, not legal advice.

- **Which bylaws.** The 2015 bylaws, adopted on 2015-10-09. We found no later amendment in the published minutes, which
  end in 2022, and the 2025 members meeting still listed revising them as future work.
- **Which law.** The Nonprofit Public Benefit Corporation Law, as the articles say. Being a 501(c)(12) is the federal tax
  status and does not conflict with it.
- **Electing directors by electronic ballot is allowed.** Corp. Code §5513 permits it where the bylaws authorize it and
  voting is not cumulative. §3.14 covers any action a meeting could take and mentions electing directors, and §3.3.2
  rules out cumulative voting.
- **Nominations.** Corp. Code §5520 asks for reasonable procedures for an organization of our size. We use an open call
  to the announcement list, with anyone able to put themselves forward.
- **Winning a seat takes a majority of all voting members.** State law elects whoever has the most votes unless the
  bylaws say otherwise (§5616), and §4.3 does.
- **A ballot is final.** Corp. Code §5513(d) says a written ballot may not be revoked unless the articles or bylaws
  provide otherwise, and ours do not.

## Later: changing a vote

We would like anyone who may vote for an organization to be able to replace its vote until the deadline. That needs two
things:

1. **Bylaws:** a sentence in §3.14 allowing a ballot to be replaced until the deadline.
2. **Portal:** ballots numbered for each voter, with the highest number counting and the earlier ones kept as history. The
   form would refuse to save over a vote cast since it was loaded.

## Rollout

Steps 1 to 3 were done on 2026-12-23. The live data gives 88 voters from 97 connected participants (89 voting
networks), nobody undecided, a quorum of 9 and 45 votes to win a seat. The board has not reviewed the list yet.

| Step | What | Done when |
|---|---|---|
| 1 | `voting_member` in NetBox, filled in for every participant | No connected participant is undecided, and the board agrees with the list |
| 2 | Models, policy, candidates, voter list, set-up pages | A draft built from live data gives the voter list we expect |
| 3 | Ballot, turnout, results, export | Tests pass for the cases below |
| 4 | Rehearsal on the live portal: a vote marked as one. Its voter list is the real one plus SFMIX itself, so administrators can try a ballot. Members do not see it listed, and get to it by its link | Two people from one organization have tried to vote, only the first counted, and the count is right |
| 5 | The election of directors | The results are certified |

Tests must cover: candidate submissions before and after the closing date; an administrator deciding their own; a second
person finding a vote already cast; two people saving at once; one person with two organizations; two networks in one
organization giving one vote; an undecided participant blocking a vote; an ASN not on the list; an administrator with no
network; a session with no ASNs; a ballot just after the deadline; too many candidates picked; quorum and majority
rounding; a candidate with the most votes but too few to win; a tie; and no page, log or export showing an administrator
anyone's choices.

Fixtures use invented organizations and documentation ASNs.
