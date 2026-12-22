# 020 — Circuits in the portal

Status: Rollout steps 1–4 built 2026-12-22. Steps 1–3: policy module, read-only Circuits page at `/admin/circuits/`, scheduled checks, route store with upload, route map, trimmed canonical files, and every carrier file on the drive imported. Step 4: shared-risk proposals and reconciliation at `/admin/circuits/shared-risk/`, waiting for decisions. Steps 5–6 not started. Doc 021 (backbone capacity planning) depends on this doc.

## Problem

NetBox records each circuit: provider, ID, type, status, terminations, cables. It does not record the things that
matter most to how SFMIX runs one:

- **What it carries.** Which backbone links ride it, at what speed, and how busy they are. Most circuits carry one
  link today. Wavelength multiplexing (DWDM) on dark fiber will put several links on one circuit.
- **Where it runs.** Carriers send route files (KMZ) under NDA. Today these sit in Google Drive and on laptops, with
  nothing tying a file to its circuit.
- **What it shares.** Which circuits one dig could cut together. Doc 021 needs this to plan for failures, and nothing
  records it yet.
- **Whether it is set up our way.** SFMIX conventions exist, but scripts and people check them only when someone
  remembers. Examples:
  - cross-connect cable labels
  - the `Map: Exclude` tag
  - a complete cable trace from switch to switch (`scripts/netbox_backbone_lint.py`)
  - sFlow on backbone ports
  - a route for the network map

Adding, changing or retiring a circuit means editing several NetBox objects by hand, remembering those conventions,
and doing the planning somewhere else.

## Proposal

**The portal becomes where operators go to work on circuits.** It wraps NetBox's primitives with SFMIX's conventions,
data and checks:

1. one Circuits page: every circuit, how it is used and how busy it is, and the detail of any one of them
2. guided actions for each step in a circuit's life, which write to NetBox and record who did what
3. checks, run on a schedule and after every action
4. carrier route files, and the exact routes mined from them
5. shared-risk reconciliation on a map

NetBox stays the source of truth, and its UI keeps working for anything the portal does not wrap.

Out of scope: changing who can reach NetBox.

## What lives where

| Data | Lives in | Why |
|---|---|---|
| Circuits, providers, IDs, types, status, terminations | NetBox | Already there, and Ansible, the looking glass and the map read it |
| Cables, patch panels, DWDM line systems and channels, switch interfaces | NetBox | Already there; NetBox traces paths through them |
| Route files, and the exact routes mined from them | Portal | Under NDA, and NetBox cannot protect plugin files (see "Alternatives considered") |
| Shared-risk proposals, decisions and groups | Portal | Evidence and history that NetBox has no place for |
| Check results, and the history of every action | Portal | Ours alone; each action also leaves a note in NetBox |

**The portal keeps no second copy of NetBox.** Its own records hold NetBox ids, never copied NetBox fields. It reads
NetBox when a page or job needs it. A short-lived cache for page speed is allowed. It is never edited, and it is
refreshed after every portal write and on each scheduled run. If a NetBox object is deleted, the portal records that
point at it become orphans, and a check reports them.

**The portal writes NetBox directly**, through its own NetBox service user. That user can change circuits, circuit
terminations, cables and journal entries, and nothing else. The portal's existing token stays read-only. NetBox's
change log will show the service user, so every portal write also adds a NetBox journal entry on the circuit: what
changed, who did it, and why. Only IX Administrators can take these actions.

Edits made directly in NetBox stay possible. The next scheduled check run catches anything they break.

The portal never configures switches. Changes on devices stay manual and approved (AGENTS.md). Where an action needs
one, the portal shows the intended configuration for the operator to apply. The checks then confirm it through the
looking glass.

## Access policy

| | Anonymous | Participant | IX Volunteer | IX Administrator |
|---|---|---|---|---|
| Circuits page, utilization, checks, history | No | No | View | View |
| Route files, exact routes, review map | No | No | View and download | View and download |
| Actions: create, change status, upload, decide | No | No | No | Yes |

Route files and exact routes are under carrier NDA: **SFMIX operators only, never participants or the public.** For
now that means IX Administrators and IX Volunteers. We may later narrow it to administrators.

The policy lives in one module, and every view in the app uses it:

```python
# portal/circuits/policy.py
#
# Carrier route files (KMZ) and the exact routes mined from them are under NDA.
# Only SFMIX operators may see them: never participants, never the public.
# Membership comes from the authentik groups claim, read at sign-in.
# To narrow route access to administrators, remove IX Volunteers below.

ROUTE_VIEWERS = frozenset({"IX Administrators", "IX Volunteers"})
CIRCUIT_VIEWERS = frozenset({"IX Administrators", "IX Volunteers"})
CIRCUIT_EDITORS = frozenset({"IX Administrators"})
```

- Views are wrapped by decorators from this module (`require_route_viewer`, and so on). None checks groups itself.
- **A test walks every URL pattern in the app and fails if a view has no policy decorator.** Other tests sign in as
  each role and check the table above, row by row.
- The groups claim already carries `IX Volunteers` (`terraform/authentik/property_mappings.tf`). The portal keeps it
  in the session, and the check reads from there. Being in a participant's ASN group grants nothing here.
- The portal reads groups at sign-in, and sessions last 9 hours. To revoke access, remove the person from the group
  and end their portal sessions.

Rules for route data:

- Store files and exact routes on the portal's private `db` volume, never under a path nginx serves, and never in
  `map.json` or `map-links.json`. A test checks that the public map build never reads them.
- Responses carry `Cache-Control: no-store`. These views accept no API tokens and load no third-party scripts.
- The basemap is served by the portal itself, so no tile provider sees which places a reviewer looks at. The
  street-level tiles (a Protomaps OpenStreetMap extract of the Bay Area, made on a laptop with
  `network-map/basemap/fetch_tiles.py` and copied by the portal role) are served by the host nginx to route viewers
  only, through an `auth_request` to a fixed Django URL, with no access log: tile coordinates would record where a
  reviewer was looking.
- Exact routes never go in this repo, the public map, metrics, logs or Slack. Synthetic routes only in tests and
  fixtures.
- Add the `db` volume to the fleet backups (doc 013). Access to the backup host counts as access to the routes.

## Circuits page

One page. A table lists the circuits, and choosing one opens its detail beside the table (on narrow screens, a full-screen
sheet over it). Clicking a column header sorts by it, and the sort carries into the detail and filter links. A filter picks types and
statuses. By default it shows backbone circuits (dark fiber and transport) that are not decommissioned.

| Column | Detail when opened |
|---|---|
| Circuit ID, provider, type, status | NetBox facts, with a link to NetBox |
| Sites, A and Z | Terminations, patch panels, DWDM line systems |
| Carries: the links on it, or another use | Each link with its switch and interface at both ends; for DWDM, every channel, used or free |
| Speed and utilization: 30-day p95 and peak in each direction, as a share of speed | A 30-day traffic chart per link. After doc 021, the worst case after any single failure, and which failure. |
| Route: as-built, planned, derived or none | Route files, and a map of the exact route with its sites |
| Shared risk: groups, proposals waiting | The groups it is in, and its open proposals |
| Checks failing | Each failing check, with what to fix |
| Status age | History: every action and status change, with who and when |
| | Actions available in its current status |

Every circuit's detail opens with where it is in its life, and what comes next:

```
Planned ─► Ordered ─► Active ─► Retiring ─► Decommissioned
                       ▲   │
                       └ Offline
```

These are NetBox's statuses (Ordered is NetBox's "provisioning", Retiring its "deprovisioning"). The current stage is
highlighted. Beside it are the next action, and the warnings that would show if it were taken now.

The map builder already traces circuits to switch interfaces (`portal/mapbuild`), and the portal already queries
Prometheus (`dashboard/prom_client.py`). The page reuses both.

## Many links on one circuit

Today most circuits carry one backbone link. With DWDM on dark fiber, one circuit carries several.

We use Arista's 400ZR DCI solution
([datasheet](https://www.arista.com/assets/data/pdf/Datasheets/400ZR_DCI_Solution_Datasheet.pdf)). At each end of a
dark fiber pair:

- **400ZR optics** (`OSFP-400G-ZR`, `QDD-400G-ZR`) in switch ports, one per 400G link. Each is tuned to its own
  wavelength.
- **A pluggable amplifier** (`OSFP-AMP-ZR` or `QSFP-AMP-ZR`) in a switch port. It holds the booster and pre-amplifier,
  and is powered and managed by that switch.
- **A passive coupler-splitter cable** (`CAB-LC8-CS`) joining up to eight optics to the amplifier. It is colorless: any
  leg takes any wavelength, and each optic picks its own by tuning.

The system is point to point: up to eight 400G waves at 200 GHz spacing on one fiber pair, up to 120 km and 25 dB of
span loss, with no amplifier sites in between. Every link on the fiber runs between the same two sites. The switches at
each end may differ.

**In NetBox**, so that its cable trace still runs from switch to switch:

- Each end's coupler and amplifier together form one passive device, the *line system*. It has eight front ports, one
  per channel, mapped to one rear port with eight positions: the line side.
- The dark fiber circuit terminates on the two line systems' rear ports, through patch panels as today.
- Each 400ZR interface is cabled to a channel's front port. NetBox traces switch interface, channel, fiber, the same
  channel at the far end, and the far switch interface.
- **Convention: channel number is wavelength.** The coupler does not care which leg an optic uses, but NetBox's trace
  matches channel *n* at one end with channel *n* at the other. So channel *n* means the *n*-th wavelength of the
  200 GHz grid, and both optics of a link are cabled to the same channel and tuned to it.
- The amplifier occupies a port on a switch. The portal records which switch interface hosts each line system's
  amplifier.

What follows from this:

- The Circuits page lists each dark fiber's channels as used (by which link) or free, out of eight.
- Losing the switch that hosts an amplifier drops every link on that fiber, including links from other switches at
  that site. Doc 021 counts the line system in that switch's failure, and also fails each line system on its own.
- Failing the circuit fails every link on it.
- The switches report the optics and amplifiers through EOS, and the looking glass can read them. That gives checks:
  - both optics of a link tuned to their channel's frequency
  - span loss under the 25 dB limit, from the amplifier's input and output powers
  - margin on received OSNR and pre-FEC bit error rate
- The map builder currently assumes one cable per circuit and keeps only the first circuit it meets on a path. It must
  group links by circuit instead.

**Wavelengths bought from a carrier**, on the carrier's own optical system: each wave is its own circuit, of type
Transport, as today. We cannot see which of a carrier's waves share equipment, so those groups are added by hand
during review.

NetBox's virtual circuits are meant for logical services across a provider's network, such as a carrier Ethernet
service. They are not needed for either case above.

## User stories

These describe the actions the portal offers. An operator starts each one on the Circuits page. NetBox's UI remains for
anything the portal does not wrap.

**1. Plan a new circuit.** An administrator chooses "New circuit" and enters:
- the provider, picked from NetBox's providers as they type. If it is missing, a link opens NetBox's form for a new
  provider, and the list refreshes on return.
- the type
- the two buildings it joins, picked from NetBox's sites
- the links it should carry, and their expected speed

The portal creates the circuit in NetBox as planned. The carrier has not assigned an ID yet, so the portal gives it a
placeholder that cannot be mistaken for a real one: `zayo-placeholder-01`, `-02`, and so on per provider.

A route is not needed yet; carriers often send one only later. We ask every carrier for one, and until it arrives the
page warns that the route is missing. When it arrives, story 7 applies. The portal then:
- compares that route with every existing circuit and shows the overlaps
- after doc 021, models the network with the new links added

Most of the work of deciding where a circuit should land happens here, before signing.

**2. Order it.** The administrator marks it ordered. The portal:
- replaces the placeholder with the carrier's circuit ID
- moves it to provisioning
- records the order note

Anything keyed by NetBox id, such as the map atlas, is unaffected by the new ID.

**3. Turn it up.** The carrier hands over. The administrator records terminations and cross-connects, and the portal
writes the cables with SFMIX's labels. They upload the as-built route. For each link, they choose the switch
interfaces, and for DWDM the channel, which sets the wavelength both optics are tuned to. The portal then shows:
- the switch configuration to apply by hand: description, sFlow sampling, OSPF cost
- the checks still failing

When the trace is complete and LLDP agrees, the administrator marks it active.

**4. Add a link to an existing circuit.** For DWDM, the administrator picks a free channel and the switch interfaces.
The portal writes the cables and shows the configuration to apply, including the frequency to tune both optics to. Its
checks confirm the new link like any other.

**5. A circuit goes down, or the carrier schedules work on it.** Short outages need no action: the page shows the link
down, from Prometheus and LLDP. For a long outage, or for planned work, the administrator marks it offline with the
carrier's ticket. Before planned work, the page shows how much traffic would move, from doc 021's model. It also gives
the drain steps for the operator to run by hand. Marking it active again runs the turn-up checks.

**6. Retire a circuit.** The administrator starts the retirement, and the circuit moves to deprovisioning. The page
lists:
- the links on it
- their current traffic
- what doc 021 predicts once they are gone

The operator drains and shuts the links by hand. The portal confirms zero traffic. When the carrier confirms the
disconnect, the administrator marks it decommissioned. The portal then:
- removes its cables in NetBox
- takes it out of its shared-risk groups, closing any group left with one circuit
- drops it from the map

Its route files are kept for reference and history.

**7. A new or corrected route file arrives.** An administrator uploads it and picks the circuits it describes. The
portal proposes each circuit's path from the file (see "Route files") and shows it on the map. The administrator
accepts it, or picks the right lines by hand. The comparisons then run again, and decisions on stretches that moved
reopen.

**8. Review shared risk.** An administrator or volunteer opens the proposals waiting for review, and looks at each on
the map. An administrator decides. See "Shared risk".

## Status changes and checks

| From | To | Action | Must pass first |
|---|---|---|---|
| (none) | Planned | New circuit | Provider, type, both sites |
| Planned | Provisioning | Order | A carrier circuit ID |
| Provisioning | Active | Activate | Terminations and cables at both ends; every link traced from switch to switch; LLDP agrees |
| Active | Offline | Mark offline | A note or carrier ticket |
| Offline | Active | Restore | The same as Activate |
| Active or Offline | Deprovisioning | Start retirement | (none) |
| Deprovisioning | Decommissioned | Decommission | No traffic on its links |
| Planned | Decommissioned | Cancel | (none) |

**For now nothing blocks.** A failed condition shows as a warning, and the action asks for a note, which goes in the
history and the NetBox journal. Each check carries a `blocking` flag in `checks.py`, off for all of them. Turning one on
later is a one-line change.

Candidates to block once the checks have proven themselves, because each is either physically impossible or would cut
live traffic:

| Action | Block when | Why |
|---|---|---|
| Decommission | Its links still carry traffic | The one action here that can cut participants off |
| Add a DWDM link | The channel is taken, or all eight are | Two optics on one wavelength break both links |
| Order or Activate | The circuit ID is still a placeholder | A placeholder must never reach the carrier or the map |
| Activate | A link does not trace from switch to switch | The map, checks and doc 021's model cannot see the link |

Everything else stays a warning.

Every check is a function in `portal/circuits/checks.py`. It takes the circuit, its NetBox objects and the portal's
records, and returns pass, warn or fail with a message. Which checks apply depends on the status. An active circuit,
for example, needs:
- a route on file or marked none
- shared risk reviewed
- sFlow sampling on its backbone ports
- labelled cross-connects
- a place on the map unless tagged `Map: Exclude`

**Checks run as a scheduled portal job**, like the map build, and again after every action. LLDP neighbours come from
the looking glass's API (`/api/v1/lldp/neighbors`), which owns device access. The portal never logs in to switches. The
job:
- keeps the latest result per check
- records changes in the circuit's history
- reports the number of failing checks to Prometheus, so a regression alerts in Slack like other alerts

The scheduled run also catches what was changed in NetBox directly. `netbox_backbone_lint.py` moves into this job, and
the script is retired in the same change, so there is one implementation.

## Route files

| Record | Holds |
|---|---|
| Route file | The KMZ, who uploaded it and when, a checksum, and its kind: as-built or planned (drawn before construction, e.g. a change order) |
| File to circuit | Which circuits a file describes. One file can describe many. |
| Circuit route | The exact route mined for one circuit, its source file, its canonical (trimmed) file, and how far to trust it: as-built, planned, derived, or none |

Files are kept after their circuit is retired, for reference and history. We delete one only if its carrier asks.

Carrier files are untidy. One file often holds a whole regional network for context, and a circuit's path may be
split into fragments or spread across folders. Finding the right path takes the heuristics the map tooling already
has in `scripts/map_kmz_mine.py`:
- anchor on the circuit's buildings, and any passive sites, from NetBox
- keep the lines that run between them
- match placemark and folder names against the circuit ID
- stitch fragments into one path from A to Z
- use per-carrier profiles where a carrier's files need them

The portal shows the proposed path, how far its ends fall from each site, and the other candidates, so the
administrator can accept it or pick lines by hand.

The mining code moves from `scripts/map_kmz*.py` into the portal. The scripts that build the public atlas then call it
from there, so there is one copy.

Checks on upload: the file parses, holds lines, and lies inside the Bay Area. Warn if neither end of the route comes
within 500 m of its circuit's sites.

Later, the portal could produce the coarsened public routes itself, which would end the committed-atlas step.

**Trim on accept, keep the original.** Accepting a route also stores the carrier's file trimmed to that one circuit:
the carrier's lines along its route and the carrier's points at its two sites. That file is the circuit's canonical
reference for automation and shared-risk analysis, next to the exact path in the circuit route record. The carrier's
original stays as uploaded, as the trimmed file's source: carrier files are often a whole regional network, other
customers' proposals, cancelled paths and legends, and are no use as a reference for one circuit. `circuits/trim.py`:
- keep each carrier line's stretches within 25 m of the accepted route
- prefer the line the route was mined from, then built fiber, then the longest stretch; drop a stretch that adds less
  than 50 m of route not already covered (a copy in another file, or a neighbouring cable in the same street)
- keep the carrier's point nearest each end of the route, within 300 m of the site
- keep names, descriptions, styles and folders (folder names carry Boldyn's built status); drop overlays and images
- mine the result again, and keep it only if it gives back the same route (within 30 m)

Every kept vertex is the carrier's own, as written. A trimmed file is still the carrier's data, under the same NDA. It
is never mined itself and does not count as a carrier file. A new decision for the circuit (another route, or none)
deletes the trimmed file it replaces; originals are deleted only if their carrier asks, and deleting one deletes the
files trimmed from it. If trimming fails, the route is still accepted, without a canonical file, and the route page
offers to accept it again. `scripts/kmz_trim.py` runs the same trimming over a laptop folder of carrier files, to
review the results before uploading.

## Shared risk

The standard name is a shared risk link group (SRLG): a set of links that one event can take down.

### Proposals

A background job compares every pair of circuit routes:

1. Measure the length of each route that runs within 25, 50 and 100 m of the other.
2. Leave out the last 500 m at each site. Everything meets there, so doc 021 handles it as a site failure.
3. Propose a group for each shared stretch longer than 200 m at 50 m, listing every circuit in that stretch.

Group by stretch, not by chaining pairs: if A runs beside B, and B beside C somewhere else, A and C share nothing.

### Reconciliation

Distance alone cannot settle it. Two routes 40 m apart may be two sides of one street or rail line, and one event can
still cut both. Files differ in accuracy, and a planned route may not be what was built. So the decision is made on a
map:

- **Proposals waiting**, oldest first, with shared length in each band, closest distance, and each route's trust level.
- **Map:** the exact routes of the circuits involved. The shared stretch is colored by distance band, and sites are
  marked with their 500 m circles. Other routes show faintly for context. The basemap shows roads, rail lines, bridges,
  water and their names (the street-level basemap, below).
- **Decide** (administrators): group, clear (the routes are separate), or ask the carrier. Each needs a note.
- Some groups do not come from routes, and are added by hand:
  - cores of one leased fiber
  - circuits through one building entrance or splice site
  - carrier wavelengths on one optical system

**When in doubt, group them, then ask the carrier.** A changed file or circuit reopens its decisions.

### Groups

The portal stores the groups:

- each group's neutral name (`srlg-012`, with no locations, because names become metric labels)
- its kind and member circuits
- its evidence: shared length and closest distance
- the decision, who made it, when, and the note

Doc 021's failure model runs as a portal job too, so it reads the groups directly. No other service needs them.

A circuit with no route is unknown, not separate, and the model reports it that way.

## Rollout

| # | Step | Done when |
|---|---|---|
| 1 | Policy module and its tests; the Circuits page, read-only, with utilization | The role tests pass; the page matches NetBox |
| 2 | Checks as a scheduled job; retire `netbox_backbone_lint.py` | Every active circuit passes, or its failures are known and listed |
| 3 | Route store, upload, route map | Refusal tests pass before any real upload; then every backbone circuit has a file or is marked as having none |
| 4 | Shared-risk proposals and reconciliation | Every pair of circuits is grouped, cleared, or listed as unknown |
| 5 | NetBox service user and the actions in the user stories, starting with retire and turn-up | Each story done once end to end on a real circuit |
| 6 | Line systems and channels, for the first DWDM circuit | Its links trace from switch to switch through the channels; the optical checks pass |

Step 1 as built: a scheduled job (every 30 minutes, and on demand) traces every core port in NetBox, as the map builder
does, and queries Prometheus for each link's 30-day p95 and peak of 5-minute means. It writes one snapshot file to the
`db` volume, and the page reads only that. A path that runs through two circuits via a passive site appears on both.
The route and shared-risk columns arrive with their steps.

Step 2 as built: the same job runs the checks in `portal/circuits/checks.py` on every circuit: placeholder ID,
terminations at both ends, cross-connect labels, traced from switch to switch, LLDP agrees, sFlow counters on its ports,
and on the network map. LLDP comes from the looking glass anonymously, since core ports are public there. The
backbone lint runs in the same pass and lists LLDP links that NetBox cannot trace; `netbox_backbone_lint.py` is gone. A
changed result, or a NetBox status change, is written to the circuit's history (`CircuitEvent`). `/metrics/` exports
`sfmix_circuit_checks_failing{check}`, `sfmix_circuit_fabric_findings{kind}` and
`sfmix_circuit_snapshot_timestamp_seconds`. No alert rule: decided 2026-12-22 to leave check failures on the page
until the known ones are worked off. A circuit in provisioning (delivered but still being turned up) runs the in-service
checks too, as its turn-up list: a failure there is a warning prefixed "Before Activate", and the network map draws it
as planned rather than down. Likewise a circuit ending at a site NetBox has as planned or staging warns "Before <site>
is live" instead of failing.

Step 3 as built: the KMZ library and the mining heuristics moved from `scripts/` into `portal/circuits/kmz.py` and
`mining.py`; the laptop scripts (`map_kmz_mine.py`, `map_coarsen.py`, `map_boldyn_route.py`) import them. An
administrator uploads a file at `/admin/circuits/routes/upload/` and picks its circuits. `/admin/circuits/routes/` lists
every file with the circuits it covers, and the backbone circuits still without a route. `routes.py` refuses anything
that is not a KMZ or KML, declares XML entities, holds no lines, or has no line in the Bay Area. It keeps the file
under its checksum in `db/circuits/routes/` (mode 0600), then a task mines each circuit's path from it, anchored on
the NetBox site coordinates now in the snapshot. A carrier without a profile gets the generic one: the line named for
the circuit, else the one line spanning both sites, else a route over the carrier's lines. Each circuit's route page
(`/admin/circuits/<id>/route/`) shows the proposals on a map drawn from the committed basemap (water and major roads)
with vendored MapLibre, lists and serves its files, and lets an administrator accept a proposal or mark the circuit as
having no file. A graph-routed proposal is accepted as derived; otherwise the file's kind (as-built or planned) is the
trust. Picking lines by hand is not built yet. A `route` check warns for every backbone circuit with no accepted route
or with proposals waiting. Refusal tests (`circuits/tests_routes.py`) cover every role on every route URL, file modes,
that nothing nginx serves holds the files, that `mapbuild` never reads them, and that the pages load only the portal's
own assets. The portal's third-party scripts are all vendored now (`portal/static/VENDOR.md`); Alpine.js was the last
CDN hotlink. The `db` volume is in the fleet backups (doc 013) since 2026-12-22, and nginx accepts 64 MB bodies on the
upload URL only.

Trimming built 2026-12-22 (`circuits/trim.py`, `scripts/kmz_trim.py`, `circuits/tests_trim.py`), and run on accept
since the same day (`CircuitRoute.canonical`, `RouteFile.trimmed_from`, migration `0003`). From the 14 carrier KMZs on
the drive the laptop run made 18 files, one per leased-fibre group, each mining back to its route: 3 to 6 KB each, where
the Boldyn network map alone is 116 KB. DLR-Metro, DLRMXC770107 and HE #4757047 have no carrier file (waves or
cross-connects); FBDK/532999//ZFS has no A site in NetBox yet. The Boldyn backhaul circuits (SO-00000231-0001 to -0003,
DF-00000231-0004) are routed over Boldyn's customer network map of 2025-11-13, so they are derived until Boldyn sends
as-built files.

Street-level basemap built 2026-12-22: the route map draws roads by class, rail, buildings, parks, water and street
and place names from a Protomaps OpenStreetMap extract (z0–15, Bay Area box), with labels in Noto Sans, when the role
sets `ixp_portal_basemap_build`; otherwise it falls back to the committed water and freeways.

Every backbone circuit in service or on order now has an accepted route except six: DLRMXC770107 and HE #4757047
(cross-connect and wave: to be marked as having none), FID-2025-0763-1/-2 (BIG has not sent a file),
DF-00000231-0000-0002 (no Z site in NetBox, so nothing to mine against) and FBDK/532999//ZFS (no A site yet). Route trust after import: one as-built (Zayo F22M-0204477), BIG's all planned (change-order drawings, until
BIG sends as-builts), Boldyn's derived.

Step 4 as built: `circuits/risk_geom.py` does the geometry in plain Python: routes projected to metres, sampled every
10 m, nearest points found through a 100 m grid. Sharing is measured away from each circuit's own sites (500 m), in
the 25, 50 and 100 m bands. Groups are found per stretch: along each route, the set of routes within 50 m at each
sample; a set that holds for more than 200 m is a candidate, and a subset of a group is kept only where it shares a
stretch of its own. `circuits/shared_risk.py` stores them as `SharedRisk` records, one per set of circuits, updated in
place by a job that runs after every snapshot and every route decision (20 routes took 0.7 s). It also proposes the
cores of each leased fiber (same carrier, sites and circuit-id stem), with or without routes. Circuits being retired
are left out.

A record is open until an administrator groups it, clears it or records that the carrier was asked, with a note. It
reopens when a member's path, trust or sites change (a fingerprint of them is kept with the decision), or when the job
stops finding it. A reopened group keeps its name. If the job no longer finds a group, keeping it turns it into a
hand-added group, and clearing it deletes it. Every decision and reopening goes into each member circuit's history.
Names are `srlg-NNN`, given on first grouping and never reused. Hand-added groups (one entrance, one optical system,
or anything else) are grouped at once.

The list page counts every pair of backbone circuits as grouped, to review, asked, cleared, apart (both have routes
and nothing was found) or unknown (one has no route), lists the circuits with no route, and lists pairs within 100 m
for over 200 m that were not proposed (two sides of one street, perhaps). The detail page draws the member routes,
the shared stretches coloured by band, the 500 m site circles and the other routes faintly, on the same basemap as
the route page (`static/js/basemap.js`, shared by both maps). For review, each member route is its own layer: chips
above the map (and keys 1–9) hide or show one, double-click or Alt shows only that one, and hovering a chip or a line
names the circuit. Each shared stretch gets a numbered pin; the stepper (and `[` `]`) frames one stretch at a time.
Pieces that meet end to end are one stretch, so the steps match the lengths under Evidence, which also link to the
map. The Circuits page shows each circuit's group names and a
count to review. `/metrics/` exports `sfmix_circuit_shared_risk{state}`: counts only. Task results and history
entries carry ids, names and lengths, never geometry. Tests: `circuits/tests_risk.py`.

`shared_risk.counted()` is what doc 021's failure model fails: every group, and every open proposal, because when in
doubt they are grouped. Cleared records are left out.

On the first run against the real routes the job proposed 11 groups from 20 routes, the longest the two Boldyn
DF-00000231-0004 cores with BIG FID-2023-0407 (15 km within 50 m). The FID-2025-0741 cores share only 60 m away from
their sites, though they are one fiber: worth checking their two routes against each other.

Later: NetBox webhooks, so checks run as soon as NetBox changes; the portal builds the public coarse routes; route
access narrowed to administrators.

## Risks

| Risk | Handling |
|---|---|
| A portal bug exposes route data | One policy module, the URL-pattern test and the role tests, run in every portal build |
| Someone keeps access after leaving | Remove them from the group and end their portal sessions |
| A portal action leaves NetBox half-changed | Each action writes in a fixed order and stops at the first error. Rerunning it continues from where it stopped. The journal entry says what was done. |
| An edit made directly in NetBox breaks a convention | The scheduled check run reports it |
| The portal's NetBox user is misused | It can change only circuits, terminations, cables and journal entries; its token lives only in the portal's vaulted settings |
| A route file is wrong or out of date | Record its trust level; confirm with the carrier before relying on two paths being separate |
| The portal's `db` volume is lost | Fleet backups. Until then, the files stay in Google Drive too. |

## Alternatives considered

| Option | Why not |
|---|---|
| Operators keep editing circuits in NetBox, and the portal only checks | Every convention stays something to remember, and the checks only find mistakes afterwards |
| The portal keeps its own copy of circuits | Two sources that drift apart. The portal holds NetBox ids instead. |
| KMZ files as NetBox attachments ([netbox-attachments](https://github.com/Kani999/netbox-attachments)) | Plugin files bypass NetBox permissions, so it needs an nginx block and a patch. The plugin must match each NetBox minor version. The review map would still need the files. |
| Shared-risk groups as NetBox circuit groups | Evidence and decision history would be split across two systems. They can be mirrored to NetBox later if wanted. |
| NetBox virtual circuits for DWDM channels | Meant for a provider's logical services; front and rear port positions model our own line systems and keep the trace |
| Django's built-in admin | Gated on Django staff flags, not the SSO groups, and no good place for the review map |
| A separate operator app | Another login, deploy and backup, for what the portal already has |
| Keep files in Google Drive and link to them | The portal would need Drive access, and nothing ties a file to its circuit |

## Open questions

1. Which of the candidate blocks under "Status changes and checks" to turn on, and when.
