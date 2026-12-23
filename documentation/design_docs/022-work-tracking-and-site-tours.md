# 022 — Work tracking and site tours

Status: Accepted 2026-12-22. Steps 1 and 1b are live (portal `work` app, authentik directory sync, open Jira items imported; parts and spares in NetBox).

## Problem

We visit sites rarely, so each visit has to count. Today:

- Site work is remembered in Jira (possibly out of date), Slack and people's heads. Nobody can ask "what is waiting at
  `scl02`?" and trust the answer.
- Nothing records which parts a job needs, so nothing can say what to bring for a whole trip.
- Trips are arranged ad hoc, and finding a date that suits several volunteers is slow.
- Administrative work has no home next to the rest.

## Proposal

A `work` app in the portal, with three things in it:

1. **Work items**: anything that needs doing, tied to no site, one site or several.
2. **Parts**: what each item needs, added up across items into one equipment list.
3. **Tours**: a proposed trip to one or more sites. It gathers work items and people, finds a date with a poll,
   produces the packing list, and leaves a visit log behind.

It replaces Jira for SFMIX once the open items are moved. There is no sync between the two. AS40271 work sits alongside
the rest, with no separate marking.

Out of scope: participant-facing tickets, time tracking, sprints, configurable workflows, and purchasing.

## What lives where

| Data | Lives in | Why |
|---|---|---|
| Sites, devices, circuits, installed and spare serialized hardware | NetBox | Already there (docs 010, 016) |
| Work items, comments, history | Portal | NetBox has no place for them |
| Part types, spares, and where each spare is | NetBox | One place to ask "do we have one, and where?" |
| What each item needs, and whether it is ordered or packed | Portal | It belongs to the job, not the hardware |
| Tours, polls, attendance, visit logs | Portal | Ours alone |
| Who the operators are | authentik | Already there (doc 003) |

As in doc 020, the portal stores NetBox ids and site codes, never copies of NetBox fields. The site list comes from the
looking glass's `/api/v1/sites`, which also gives the address and metro for planning a route between stops.

Everything is in the portal's SQLite database, which is already backed up every 6 hours (doc 013).

## Work items

| Field | Notes |
|---|---|
| Title, description | |
| Sites | None, one or several. Several is for work that spans both ends, such as an optic swap |
| Needs a visit | Yes or no. A job at a site can often be done remotely or by remote hands |
| Status | Open, blocked, done, dropped. Blocked asks for a reason |
| Priority | Low, normal, high |
| Owner | Optional |
| Due date | Optional, for things like contract dates |
| People needed, rough duration | Optional. Lets a tour show whether its day is overfull |
| Links | NetBox device or circuit ids, and URLs |
| Tour | At most one at a time |
| Jira key | Set on imported items |

"In progress" and "scheduled" are not statuses: having an owner, or being on a dated tour, already says it.

**Attachments.** Items take photos and files, which are operator-only and kept on the private `db` volume. Rack photos and
sample documents were common in Jira.

**Splitting lists.** The biggest Jira tickets were lists: one held about 14 jobs for one site. A job buried in a list
cannot have its own parts, owner or tour. So a pasted list can be turned into one item per line, all on the same site.

An item left undone when its tour finishes goes back to the open list, and its history keeps the tour it missed. Every
change is recorded in full with who made it, as `CircuitEvent` does for circuits, and each item shows that history. Items also take comments.

## Parts

Free-text parts cannot be added up: "LC-LC 3m" and "3m LC patch" are the same thing. So each need points at a **NetBox
type**: a module type for optics, power supplies, cords, supplies and tools, or a device type for whole devices. Typing an
unknown name in the portal creates the module type in NetBox, so the list fills through use.

A type is one of two kinds, and they add up differently. The kind comes from the module type's profile in NetBox (`Tool`, or
anything else):

- **Consumed** (optics, cords, drives): quantities are **summed**. Three jobs needing 2 cords each means bring 6.
- **Tool** (label maker, fiber scope, console cable): take the **largest** single need. Three jobs needing the scope
  means bring 1.

Each need has a state: needed, ordered, on hand, and packed. Needs also record who has the part or which place it is at.

The equipment list groups all needs by part, for a tour or for any set of sites. It works before a tour exists, so
"what would a trip to San Jose take?" is always answerable.

## Tours

A tour has a name, an organizer, ordered stops, work items, people and notes.

| Status | Meaning |
|---|---|
| Proposed | Has a date range; the poll is open |
| Scheduled | A date and start time are set |
| Done | Each item was marked done, or returned to the open list |
| Cancelled | All items return to the open list |

**Building one.** Choose sites, and the page offers their open items that need a visit. Choosing items first works too,
and suggests the stops.

**The poll.** The organizer gives a range, such as "late February", and may exclude days. Each remaining day is offered
as morning, afternoon and evening. People drag across the grid to paint yes, if needed, or no. The page ranks slots by
who can come, and shows who has not answered. The organizer picks one; the portal never picks for them.

**Your calendar, on the poll.** Anyone may connect Google Calendar to see their busy times behind the grid while they
paint:

- It asks only for free/busy times (`calendar.freebusy`), never event titles.
- It runs entirely in the browser. The short-lived access token and the busy times stay in that tab, never reach the
  portal, and are gone when the tab closes. The page gives the access back to Google as soon as it has read the times, so
  no connection is left behind, and connecting again asks again.
- It reads the main calendar only. Listing a person's other calendars would need a broader permission.
- Only the answers a person paints are saved. Nothing is filled in for them.

**Into your calendar.** A scheduled tour offers an "Add to Google Calendar" link and an `.ics` file. Neither needs any
access to the calendar, so the portal never asks for permission to write.

This needs a Google OAuth client. Most volunteers keep their calendar in a personal or work Google account, and only the
most active have an `sfmix.org` one, so the app must be registered as external, not internal to our Workspace. Google lists `calendar.freebusy` as
non-sensitive, so a published app needs no review, has no cap on users and shows no warning. Some employers block outside apps, so
painting by hand must always work as well.

Google's own script is needed, and may not be self-hosted. Only the poll page loads it, after a click. The client is
published, so any Google account can connect, but its project is outside the sfmix.org organization for now.

**People.** Each person is on site or supporting remotely. The page warns when an item needs more people than are coming.

**Stops.** A stop is a site, or a pickup place for equipment. Each site stop has a checklist line for whether facility
access has been arranged, and for whom. Never store badge numbers, access codes or ID details here.

**On the day.** One page, usable on a phone, shows each stop with its address, items to tick off, and packing list.

**Its Slack channel.** Each tour gets a private channel, as `#operations` is, named `#tour-<year>-<month>-<name>` and made
when the tour is proposed. The bot invites every IX administrator and volunteer, and pins a link to the tour page. Each is
invited once, so whoever isn't coming may leave; people on the tour are brought back. New operators are invited within a
day. It is archived a week after the tour is closed.

**The visit log.** Slack keeps messages only for a short time, so the portal saves the channel:

- Messages, threads and photos are copied every day while the tour is open, and once more when it closes. Waiting until
  the end would lose the planning of a tour proposed months earlier.
- On closing, the portal drafts a log: who went, when, what was done at each stop, what was left, parts used, and
  anything new that was found. The organizer edits and publishes it. New findings can become work items from there.
- The full copy stays attached, so the log can be checked against it. The channel's pinned message says it is saved.
- A message deleted in Slack after it was copied stays in the portal. So does one that Slack itself removes with age.
- The logs also show on each site, so "what happened at `scl02` last time?" has an answer.

The facts in the draft (items, people, times, parts) come from the tour itself. A language model drafts the summary of the
conversation. SFMIX runs no inference service, so this uses an outside one:

- It starts on donated OpenRouter credits. If it proves useful, SFMIX may get Google Gemini credits through its existing
  accounts. The endpoint, model and key are settings, so switching is not a code change.
- On OpenRouter, each request sets `zdr: true`, which limits it to providers that keep no data.
- Only the text of the tour channel is sent, with who wrote it and when; never photos or files. The channel's pinned message says so.
- The summary waits beside the draft until the organizer adds it, so it never overwrites their typing and is never published
  unread. It can be written again.
- With no key, no credits, or a failed request, the draft has the facts alone and the organizer writes the rest. Closing a
  tour never waits on the model.

## Access policy

| | Participant, public | IX Volunteer | IX Administrator |
|---|---|---|---|
| See items, parts, tours, visit logs | No | Yes | Yes |
| Create and edit items and parts, comment, answer polls | No | Yes | Yes |
| Propose a tour | No | Yes | Yes |
| Schedule, cancel or close a tour | No | Yes | Yes |

The two roles are the same here today but may diverge. So the policy module names each ability separately, as
`circuits/policy.py` does, and each lists both groups. Splitting them later is a one-line change. A test checks that every
view uses the module.

## The directory

The portal only learns a person's groups when they sign in, and keeps them in that session. It cannot list who the
administrators and volunteers are, which assigning work and polls both need. So it will read them from authentik:

- A service account whose role can view users and groups, and nothing else. Terraform defines it; its token goes in the
  Ansible vault.
- An hourly job lists the members of the two groups (`/api/v3/core/users/?groups_by_name=...`) into an `Operator` table:
  authentik's id, name, email, which groups, and whether active. Everything that names a person points at that row.
- Someone who leaves both groups is marked inactive, never deleted, so history keeps their name.
- If authentik is unreachable, or lists no administrators, the last list is kept.
- An operator also gets a row on first opening the work pages, so the tracker works before the first sync. The sync then
  adopts that row by email. **Access checks never use this table.** They keep using the groups
  from sign-in.

View permission on users covers the whole directory, participants included, because limiting it
would mean granting access person by person. The job asks for the two groups only, and stores nothing else. The portal never writes to authentik:
volunteer membership comes from GitHub (doc 003).

People are matched to Slack by email. Where the two differ, that person is not invited until an operator sets their Slack
account by hand; the tour page asks for it.

## Slack

One Slack app for the portal, with a bot token rather than a webhook, because it has to create channels, invite people
and read history. Messages go to `#operations` when a tour is proposed, scheduled or cancelled, with a link, and
with a link to the tour's channel while it is open (it is private, so only its members can follow that one). When the
organizer publishes the visit log, its text goes there too, with a link; later edits stay in the portal. There is
nothing per item edit.

The channel and the prefix of tour channels are settings, so a test can use other ones. Development never posts at all unless a token is set.

## Moving from Jira

1. Read the SFMIX Jira through Atlassian's MCP server, read-only. Done.
2. Sort every open issue into port, already done, obsolete, or needs a decision, checking claims against NetBox and live
   services where possible. Propose sites and parts for those to port. Done 2026-12-22: of 86 open issues, 39 were
   closed with a comment and 2 new ones opened, which leaves 49. Four of those are "Won't Fix", which Jira counts as open,
   so 45 are left to port. Re-read Jira at import time.
3. An administrator reviews that list. Done 2026-12-22.
4. Import the approved ones once, keyed by Jira key so a rerun does not duplicate. Done 2026-12-22: 45 items with their
   comments, by a one-time script that is not in this repo. Financial attachments stay in Jira, named on their items.
   Jira itself was not changed, and its issues stay open for now.
5. Closing the Jira issues, or making the project read-only, is a separate decision.

This repo is public. Jira contents, and the sorted list, are **never committed**; fixtures are synthetic.

## Stock

Spare hardware is spread over cabinets at every site, the SFMIX storage room at Hurricane Electric FMT2, and two
volunteers' homes. Some of it is recorded nowhere.

**NetBox is the source of truth** for part types, spares and locations. NetBox alone can only record a module that is
installed in a device, so spares use the `netbox-inventory` plugin, whose assets have a storage location instead.

- **A location** is a NetBox location: a cabinet, a storage room, or a person. People's locations are under the existing
  `unassigned` site, which is kept off the map, and are just their name: never a home address.
- **A spare** is an asset with a type, a location and a status. Anything with a serial number is one asset each.
- **Bulk parts** are one asset per type and location, with a `quantity` custom field. The plugin has no count of its own.
- **Tools** are assets too, under module types with the `Tool` profile.
- **Whole devices** stay as NetBox devices with status `inventory`, as five already are. They are not recorded a second time
  as assets. The portal reads both.
- **Installed hardware is never an asset.** The nightly hardware discovery (doc 010) records it. Installing a spare lowers
  its quantity, or deletes its asset.

**Editing.** Volunteers can only read NetBox, so counting and moving spares happens in the portal. It writes with its own
NetBox account (`portal-stock`), which can add part types and change assets and nothing else. NetBox's change log then
shows that account, so each change carries a message with the person's name. The portal keeps no log of its own.
A count or a move is refused if the quantity changed since the page was loaded.

**New locations** are added in NetBox: a cabinet or room under its site, a person under `unassigned`. The portal lists only
module types that have a profile, because the imported library has hundreds nobody here uses.

**When NetBox is down**, work items still open, with the part names last seen. Only changing parts and spares waits.

**Cost.** Every NetBox upgrade has to wait for a plugin release that supports it. To back out, delete the assets, then
undo the migrations: they cannot be undone while an asset has no serial number.

A tour can list pickups: for each part, which place on or near the route has it. Counting what is at a place is itself a
work item, so stock-taking happens on tours that pass by. The storage room is the natural first one.

## Rollout

| Step | What | Done when |
|---|---|---|
| 0 | Jira survey | Done 2026-12-22 |
| 1 | Directory sync; work items, attachments, parts, per-site view, equipment list | Done 2026-12-22 |
| 1b | Part types, spares and locations in NetBox; the portal reads and edits them there | Done 2026-12-22 |
| 2 | Tours, poll with calendar, packing list, day page, Slack channel, visit log | One real tour is run from it, and messages move to `#operations` |
| 3 | Pickups planned as tour stops | The storage room is counted, and a packing list says where to collect each part |
| 4 | Links to the rest: open items on circuit pages, received pledges (doc 010) into stock | |

**Step 2, so far.** Live 2026-12-22: tours, the poll painted by hand, calendar links, packing list, day page, closing,
the Slack channel with its daily copy, and the visit log drafted from the facts. Messages go
to `#operations`. Busy times from Google are on the poll. The conversation is summarized by Claude Sonnet 5.6 through OpenRouter. Next: a client in the sfmix.org organization, and one real tour.

**Step 1b, plugin trial.** `netbox-inventory` 2.7.2 was tried on 2026-12-22 on a restored copy of production NetBox 4.7.2:
migrations add only its own tables, types without serials and quantities work, an account limited to assets is refused
everything else, and removing it leaves nothing behind. It went live in production the same day, with the `quantity` field and the `Cord`, `Supply`
and `Tool` profiles, and passed the same checks there. The portal side
followed on the same day. No spares are counted yet.
