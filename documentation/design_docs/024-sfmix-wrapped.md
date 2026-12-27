# 024 — SFMIX Wrapped

Status: Live 2026-12-27 for everyone, 2026 edition, rebuilt daily until January 1, and a last time on January 15.

## What it is

A yearly, swipeable story in the portal. `/wrapped/` lists the years, each with its headline numbers. Each year has two versions:

- **The exchange's year**, public, at `/wrapped/2026/`.
- **Your network's year**, signed in, at `/wrapped/2026/AS64496/`. It ends in a card that the participant can
  download and post.

It should take about a minute to view, be fun, and hold up when a network engineer checks the numbers.

Out of scope: email, public pages about a single participant, rankings of participants, and live data.

## What the data supports

Checked against Thanos on 2026-12-27:

| Data | Covers | Good for | Not good for |
|---|---|---|---|
| SNMP counters by participant (`sfmix:participant_bps:*`) | Since the first half of July 2026 | Volumes, peaks, daily rhythm | Anything before July |
| SNMP exchange total (`sfmix:ixp_bps:total`) | Since the second half of July 2026 | The record, the busiest day | Growth over the year |
| sFlow participant pairs (`sflow_ixp_peering_bps`) | Since 2026-03-01 | Peer counts, each peer's share | Volumes, growth, peaks |
| BGP session state (`bgp:session_up`) | Since 2026-12-27 | Next year | This year |

What follows from that:

- **sFlow never supplies a volume.** In spot samples it read 13–33% above the counters up to September and 40–50%
  above them from October. The gap itself changed, so it would show growth that did not happen. sFlow also has
  single-sample spikes about ten times too high.
- **Traffic is always labelled with its start date.** 2026 has no comparison with 2025. LibreNMS goes back further, but
  its daily totals ran 5–15% above the counters, because it also counts ports that do not carry peering. Each year's file
  is the next year's baseline, so this gap is for 2026 only.
- **Never read `sfmix:ixp_bps:alltime_max` for the record.** It was reset during the year. Take the maximum of
  `sfmix:ixp_bps:total` instead.
- **A peak is a moment, not a sustained rate.** It is the highest 2-minute reading, timed to the nearest 5 minutes. The
  2026 record of 483 Gbps stood out from 320–410 Gbps around it.
- **The counters depend on NetBox.** Traffic counts only while NetBox names the right port. A port move recorded late
  leaves a hole: one large network lost a week of December. The builder repairs these from the switch's own port labels.
- **Only active switches are polled.** One switch was marked as decommissioning in September while a participant was
  still on it, and its counters stop there. LibreNMS kept them, and matched ours to 0.01% on that port beforehand.
- **No uptime slide this year.** The history does not exist.

## The slides

The exchange (public, totals only): opening, data moved, the record, every day, the week by the hour, networks that
joined, the whole field (networks, sites, port capacity, pairs), thanks.

Your network (signed in): opening, data moved, your fastest moment, your rhythm, every day, your peers, new
peers, and the card.

Rules for the copy:

- Rhythm names are always flattering, and come from the network's own pattern, never from comparison with others.
- A slide with too little data is left out. A nearly idle network gets the opening and its card.
- "Joined this year" is a NetBox tenant created in the year. Someone checks the list, and `--not-joined` drops mistakes.
  PeeringDB dates are no use here: it reuses old records.
- A newcomer is only announced if its port carried traffic in the last two weeks of the period. That leaves out one that
  has already left, and one that is set up but has never connected.

## The 2026 edition

2026 was the Year of the Fire Horse, and Muybridge photographed a galloping horse in Palo Alto in 1878. The Bay Bridge
turned 90. So everything is drawn in lights: the horse gallops, numbers sit on a tote board, and the days hang as the
bridge's cables. The horse is on fire (the rider is not), and tapping it pauses it. Colours are racing silks, one per slide, and rhythms are named after horses. It ends with one shower
of lights. The pages have their own colours, so the portal's light and dark setting does not apply.

An amount of data comes with three comparisons, such as DVDs or hours of 4K video. They are the ones whose count lands nearest
100, so a small network and the whole exchange both get numbers people can picture.

The logo is one more ribbon wound through the SFMIX letters, which are themselves drawn as folded ribbon.

A cable's length is only the bridge's shape, so traffic is shown by how bright it glows.

## A new look every year

What stays: the data file, the player (moving between slides), access, number formatting and how a rhythm is worked out.

What changes: one edition per year. It is six things, and nothing outside them mentions the year:

| File | Holds |
|---|---|
| `editions/y2026.toml` | All the words, and the comparisons for amounts of data. Edit copy here |
| `editions/y2026.py` | Which slides, in what order |
| `templates/wrapped/2026/` | The layout of each kind of slide |
| `static/wrapped/2026/` | `theme.css`, `art.js`, fonts, pictures, and `mark.svg`, the year's own SFMIX Wrapped logo for the header and the card |
| `static/wrapped/2026/share.png` | Background of the link preview (Slack and others), drawn once with `art.js`. The portal adds the numbers when `/wrapped/2026/card.png` is asked for, so they follow the data file. Only the public pages have a preview |
| `devmock/2026.json` | Synthetic data, which the tests run every edition against |

To keep it fresh:

- Start each edition from something that happened that year in the Bay Area, and one way of drawing that suits it.
  Do not start from last year's files.
- Change the pictures, type, colours and names. Keep two or three numbers constant so people can compare years.
- Add at least one slide the last edition did not have. For 2027: growth over 2026, and uptime. It is the Year of the Goat.
- Old editions stay up as they were, with their own art and file.

## Logos

`portal/wrapped/logos.json` holds one line per ASN, and `static/wrapped/logos/` the pictures. Every edition shares them.

- Each network has a file for `light` and for `dark` backgrounds, often the same one. `paper` is the colour of the rounded
  tile behind a logo that would be hard to read, or that has a background of its own. Without it, the logo sits straight on the slide.
- `from` says where it came from: PeeringDB, the network's own site, Wikimedia Commons or Simple Icons.
- They are WebP pictures, never SVG, because a file from someone else's site could carry a script. Each fits in 640x280.
- A network without a good logo gets a plain box beside its name. Check that a site really belongs to the network before taking its logo.
- Logos belong to their networks. Replace or remove one if they ask.

## Privacy

- The participant page uses the same check as `participant_metrics`: the ASN must be in the session's `oidc_asns`, or
  the user must be an IX Administrator. Tests cover another network's member and a signed-out visitor.
- Peers are named only on the signed-in page, which already shows them in its traffic charts.
- **The card names no peers.** It carries the participant's own name, volume, peak, type and peer count.
- The browser draws the card and downloads it as a PNG. There is no public URL for a participant's numbers, so sharing
  is always the participant's own act.
- The public story gives exchange totals only, and never says which network caused a record.

## How it works

```mermaid
flowchart LR
  TQ["Thanos Query<br/>(loopback on metrics.sfo02)"] -- "SSH tunnel" --> B["build_wrapped<br/>on an operator's machine"]
  N["NetBox: join dates"] --> B
  X["IX-F export: names, ports"] --> B
  B --> F["2026.json"]
  F -- "reviewed, then copied" --> P["portal<br/>/app/db/wrapped/"]
  P --> V["/wrapped/2026/"]
```

- **A frozen file, computed once.** `manage.py build_wrapped 2026` writes one JSON file with an `exchange` object and
  one object per ASN. The pages only read it. There are no models, no schedule and no queries when a page loads.
- **The builder runs on an operator's machine**, through an SSH tunnel. The portal reaches Prometheus, which keeps only
  30 days, and opening Thanos to it for a job that runs once a year is not worth it.
- **The file is private.** It lives on the portal's `db` volume, which nginx cannot read, like `map-links.json`. It is
  never committed. Only the `exchange` object is ever passed to the public page.
- **Gentle on Thanos.** One query at a time. Peers are read one network at a time over the whole year. Reading every pair
  at once takes 20 seconds even for one day, and times out for recent weeks.
- **sFlow uses hourly averages**, which flattens the spikes. A pair counts as peers once it averages
  1 Kbps over a whole week. sFlow has samples for a pair only while it has traffic, so the builder divides the sum by
  a full week of samples. `avg_over_time` skips the gaps, and let a few minutes of traffic count as a week.
- **The peer matrix stops 11 days before the build**, where hourly data ends. Newer weeks would read every 5-second
  sample of every pair.
- **An unfinished year is a preview.** The file says whether its year is over. Until then only IX Administrators can
  open it, so copying a trial file to production publishes nothing. `/wrapped/` leaves it out for everyone else, and is
  not found while there is no year to list.
  To show a year early, set `"complete": true` in the file on the portal, as was done for 2026 on December 27. A file from
  `build_wrapped` hides it again before the year is over; the scheduled rebuild keeps it as it was.
- **Scheduled rebuilds.** `wrapped-rebuild.timer` on the portal VM runs at 06:00 Pacific on the dates listed in it
  (`ansible/roles/ixp_portal/files/`, tag `wrapped_rebuild`). It builds inside the portal container, checks the result
  against the live file, publishes it, and puts the old file back if the page breaks. January 15 is for the peers, whose
  data trails by 11 days. The private inputs (`names.json`, `counters.json` and `args`) are on the portal's volume in
  `/app/db/wrapped-inputs`, placed by hand. Try it with `wrapped-rebuild --dry-run`; its log is
  `journalctl -u wrapped-rebuild`.
- **The year is Pacific time**, from January 1 to December 31.
- **Renumbered networks.** A participant that changed ASN during the year is merged through a mapping given to the
  builder at run time, and not committed.
- **Moved ports.** NetBox can learn of a move days late, but the switch's label, `Peer: Example (AS64496)`, is right from
  the start. The builder adds the traffic of any port labelled for a participant while NetBox recorded no owner for it,
  to the network and to the exchange total. It logs each one. The exchange's record is left as measured.
- **Missing counters.** `--counters` takes hours that Prometheus never had, saved from LibreNMS. LibreNMS keeps two-hour
  detail for 120 days only, so save it early.
- **Friendly names.** `--names` replaces formal names, such as `EXAMPLE-NET`, with what people call the network.
- **Check every network against sFlow before publishing.** sFlow knows networks by MAC address, not by port, so days when
  the counters fall well below it point to a hole.

The app is `portal/wrapped/`. Slides work by swipe, a tap on either side of the screen, buttons and arrow keys, and honour `prefers-reduced-motion`. They
are designed for a phone first, checked from 320 px wide and in landscape. A slide taller than the screen scrolls.

## Phases

1. **Numbers first.** Done: for a week in November, sFlow's copy of the port counters gave 302 Gbps against our 305.
2. **The exchange story**, against synthetic data. Done.
3. **The participant story and card**, with the access tests. Done.
4. **Review.** Build the final file after December 31. An operator reads the exchange story and a sample of
   participants: large, small, new, renumbered and nearly idle.
5. **Launch.** Deploy the portal, copy the file, and check the live pages both signed out and signed in. The portal's
   navigation links to it, and its logo replaces the ones in the sfmix.org header and homepage until January 15, 2027
   (`website/layouts/partials/nav.html`, which lists what to remove afterwards).

Aim to launch in the week of January 4, 2027. If time runs short, launch the exchange story first: it is useful alone.

## Before next year

- Session history is now being recorded, so 2027 can have an uptime slide.
- The counters will cover a full year, so "since July" goes away.

## Open question

Translations: English at launch. The portal has translations, but jokes need a person to translate them.
