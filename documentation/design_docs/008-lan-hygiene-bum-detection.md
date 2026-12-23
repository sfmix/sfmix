# 008 — LAN Hygiene: BUM-Traffic Misbehavior Detection

Status: Implemented & deployed; event recording enabled 2026-09-02 (b5e4368). Peering-port ingress-filter rollout: see below.

## Overview

A companion to the neighbor-discovery sensor of [Design Doc 005](005-nd-anomaly-detection.md)
that watches the **broadcast / unknown-multicast (BUM)** traffic on the SFMIX peering LAN and
records, per source MAC, every protocol heard that has no business on an exchange: IPv6 router
advertisements, DHCP, OSPF/IS-IS/EIGRP hellos, VRRP/HSRP, spanning tree, CDP/LLDP, MikroTik
discovery, mDNS, and so on. Detections become durable **LAN events** in lg-server, attributed to
the owning participant via our own switch MAC tables, with a small evidence pcap, and are shown
publicly on the participant's portal page together with a remediation hint.

It reuses the three codebases of doc 005 (sensor, lg-server/lg-http, portal) plus the Prometheus
role, and renames the user-facing surface from "ND events" to **LAN events** since the one store
and page now hold both ND anomalies and hygiene detections.

### Background

An exchange is one big broadcast domain, so a member's misconfiguration — a router advertising
itself as the default gateway, a DHCP server, an IGP speaking hello to strangers — reaches every
other member. In 2026 roughly a dozen SFMIX members were sending IPv6 router advertisements into
the LAN without anyone noticing. We already run a passive sensor on the route server VM
(`rs-linux`, `ens19`) for ARP/NDP; extending it costs one classifier and a membership change on
the capture socket. The constraint that shaped every decision below: the sensor shares a host
with BIRD, so it must stay receive-only, bounded, and cheap under a flood.

### Goals

1. Detect the common offenders on a peering LAN (see [Detection catalog](#detection-catalog)).
2. Attribute each detection to a participant using the switch MAC tables + NetBox port map,
   falling back to the MAC's own ARP/NDP sightings on assigned IPs.
3. Durable events with a two-hour liveness window, a bounded set of sanitized sample details
   (advertised prefix, MikroTik identity, …), and the first frames as evidence.
4. Public participant-page banners with the fix and a public event log with filters (evidence
   pcaps stay admin-only); Prometheus metrics for the sensor and detections.
5. Host sympathy: in-kernel prefilter, bounded tables, per-second rate sampling, drop counters,
   and an alert when the kernel starts dropping frames.

### Non-goals

- Mitigation. The sensor never transmits and nothing here filters or quarantines.
- Inspecting unknown-unicast payloads. In promiscuous mode unknown unicast is *counted* per
  source for the flood heuristic, never classified or stored.
- Perfect coverage of link-local protocols (STP, LLDP, LACP are often consumed at the
  participant's switch port and never reach the route server). Best-effort by design.

## Architecture

```
 peering VLAN (ens19 on rs-linux)
       │  every frame the kernel prefilter passes
       ▼
┌────────────────────────────────────────────────────────────────┐
│ lg-neighborhood-watch (rs-linux)          CAP_NET_RAW only      │
│  afpacket.rs  AF_PACKET + PACKET_MR_PROMISC + cBPF prefilter   │
│               (drops this host's own unicast IP in-kernel)     │
│  capture.rs   ─► parse_frame (ARP/NDP)  ─► store.rs /neighbors │  (doc 005, unchanged)
│               ─► ringbuf tee (ARP/NDP)                         │
│               ─► bum::classify(frame)   ─► bum.rs table        │  /bum
│               ─► per-src rate counts (1 s) ─► flood rows       │  /bum/{mac}/{proto}/pcap
│                                                                │  /metrics (+ bum counters)
└──────────────┬─────────────────────────────────────────────────┘
               │ GET /bum (each poll, 60 s)          ▲ GET /bum/{mac}/{proto}/pcap (new event)
               ▼                                     │
┌────────────────────────────────────────────────────┴───────────┐
│ lg-server (lg-web)                                             │
│  discovered.rs  attribute_mac: mac_table → PortMap → ASN,      │
│                 else owner_of_mac (ND sightings); infra → skip │
│  anomaly.rs     record_bum (kind bum_protocol, 2 h window),    │
│                 evidence_pcap BLOB, EventFilter                 │   nd-anomalies.sqlite
│  rpc_server.rs  /rpc/v1/lan-events[/{id}[/pcap]]               │
└──────────────┬─────────────────────────────────────────────────┘
               │ RPC (X-RPC-Secret)
               ▼
┌────────────────────────────────────────────────────────────────┐
│ lg-http (lg-web) /api/v1/lan-events[/{id}[/pcap]]              │
└──────────────┬─────────────────────────────────────────────────┘
               │ HTTPS (OIDC bearer; listing is also anonymous-safe)
               ▼
┌────────────────────────────────────────────────────────────────┐
│ portal   LAN Events, public (kind/protocol/MAC/active filters)  │
│          participant page: public hygiene banners + fix        │
│          participants list: ⚠ LAN badge per network            │
└────────────────────────────────────────────────────────────────┘
 Prometheus (metrics.sfo02) scrapes 10.1.1.18:29185 → lan-hygiene.rules.yml
   → Alertmanager → #networkalerts (sensor health only; detection alerting is commented out)
```

## Components

### Sensor — `lg-neighborhood-watch`

- **`afpacket.rs`** (new). A hand-rolled AF_PACKET receive socket, replacing pnet's datalink
  channel (pnet's packet *parsers* are still used). It binds to the interface, joins a per-socket
  membership (`PACKET_MR_PROMISC` by default; `allmulti` / `unicast` selectable via
  `capture_mode`), attaches a classic-BPF prefilter, sets a 2 MiB receive buffer and a 1 s receive
  timeout, and exposes `PACKET_STATISTICS` (kernel-side frames/drops). All of this needs only
  `CAP_NET_RAW`: memberships are socket-scoped, unlike `SIOCSIFFLAGS`. The prefilter accepts
  broadcast/multicast, ARP, 802.1Q/802.1ad, IPv6 ICMPv6 and (promiscuous only) unicast whose
  destination is not our own MAC; **it drops the route server's own unicast IP traffic — BGP and
  management — before it reaches userspace**. The filter is unit-tested with a small cBPF
  interpreter.
- **`bum.rs`** (new). `classify(frame, ctx) -> Option<Detection>` is one bounded decode
  (Ethernet → optional 802.1Q → LLC/SNAP | ARP | IPv4 | IPv6 with up to two extension headers →
  UDP/ICMPv6/IGMP) followed by a match against the catalog. Normal IX traffic (ARP for in-prefix
  addresses, NS/NA, MLD/IGMP *reports*) decodes to `None`. Frames from the interface's own MAC or
  any `ignore_src_macs` entry are skipped before classification. Sample details are extracted only
  for a handful of trivially-safe fields (RA prefix/lifetime/flags, MNDP identity/platform/version,
  CDP device-id, LLDP system name, DHCP hostname, OSPF router-id/area, VRRP vrid/prio, STP root,
  VID, hex EtherType) through `sanitize()` (printable ASCII else `?`, ≤ 64 bytes); every TLV walk
  is slice-bounded and capped at 32 iterations. The aggregate `Table` folds detections into one row
  per `(src_mac, protocol)` with first/last seen, count, ≤ 8 distinct details and the first ≤ 8
  frames (≤ 512 B each) as evidence; rows decay after `bum_ttl_secs` and the table is capped at
  2048 keys (oldest evicted). Capture threads also send one `RateSample` per second per interface
  (per-source broadcast/multicast and unknown-unicast counts); a 60 s window over
  `bum_flood_pps` synthesizes the `bum_flood` / `unknown_unicast_flood` rows.
- **`capture.rs`** — now opens the `RawSocket`, fans each frame out to the ND parser, the ring tee,
  the classifier and the rate counters (all non-blocking with drop counters), and flushes rate
  samples + kernel stats once a second.
- **`lgpoll.rs`** — additionally fetches `/rpc/v1/peering-vlans` and publishes the IX prefixes into
  the `ClassifyCtx` (atomic swap). Until the first sync the prefix list is empty and the
  `foreign_*` heuristics stay off — no cold-start false positives.
- **`http.rs`** — `GET /bum` (rows), `GET /bum/{mac}/{protocol}/pcap` (in-memory classic pcap of the
  stored frames; MAC syntax and catalog key validated first), `/healthz` gains `capture_mode` and
  `bum_rows`, `/metrics` gains the counters below.

### lg-types — the catalog

`lg_types::structured::BUM_CATALOG` is the single source of truth: `key`, `label`, `severity`,
`why`, `remediation` per protocol. The sensor classifies into it, lg-server stores the key and
severity, and fills `label`/`why`/`remediation` onto the event at read time so the CLI and the
portal never carry a copy. `EVENT_KIND_BUM_PROTOCOL = "bum_protocol"`.

### lg-server

- **`anomaly.rs`** — same SQLite store and `nd_events` table (name kept; it is internal), with
  additive columns `protocol`, `severity`, `detail` (JSON array), `evidence_pcap` (BLOB ≤ 16 KiB)
  and indexes on `last_seen` and `(new_mac, protocol)`. `record_bum(mac, protocol, severity, asn,
  tenant, details, count, now)` rolls up on `(mac, protocol)` within `bum_active_secs` (default
  7200): advances `last_seen`, takes the sensor's cumulative count as `flap_count`, unions details,
  COALESCEs attribution; otherwise closes the stale event and opens a new one. Open BUM events are
  re-seeded on restart. `list_events(&EventFilter, now)` replaces the positional signature and adds
  `mac`, `kind`, `protocol` and `active_only` (a per-kind `last_seen >` cutoff evaluated in SQL, so
  "what does ASN X have open" is one indexed query). `closed` is computed at read time with the
  ND cooldown for ND kinds and the 2 h window for hygiene.
- **`discovered.rs`** — `fetch_bum()`; `attribute_mac()` walks the device-state cache's MAC tables
  and classifies the learning port through the NetBox `PortMap`: a **participant** port attributes,
  an **admin-only** port marks the MAC as infrastructure (detection suppressed), a **core** port
  says nothing (the MAC is behind another switch), and the fallback is
  `DiscoveredNeighborStore::owner_of_mac` (clean sightings on assigned IPs). The poll loop, after
  the ND fold and when `bum_enabled`, records each `/bum` row and queues newly-opened events to the
  existing serialized snapshot worker, which for hygiene events fetches the sensor's tiny pcap and
  stores it inline (`set_evidence_pcap`, write-once).
- **`rpc_server.rs`** — `/rpc/v1/lan-events[?asn&ip&mac&kind&protocol&active&limit&offset]`,
  `/rpc/v1/lan-events/{id}`, `/rpc/v1/lan-events/{id}/pcap` (inline BLOB for hygiene events, sensor
  stream for ND events). **`lg-http`** proxies the same paths under `/api/v1/`, passing only
  token-safe filter values through.
- **CLI** — `show lan-events [<asn>|ip <ip>|detail <uuid>|evidence]` (was `show nd-events`);
  hygiene rows show `protocol (severity)` as the subject and detail prints why/remediation.

### Portal

- **LAN Events** (`/lan-events/`, public, née the admin ND Events page): kind, protocol, IP, MAC,
  ASN and "active only" filters carried through paging; hygiene rows show a severity-toned protocol
  badge, the catalog label, sample details and the fix as one line per vendor. The evidence pcap
  column and download (`/lan-events/{id}/pcap/`) render only for IX admins. Public so a participant
  can follow the banner on their own page to the full record.
- **Participant page** (public): one banner per active protocol, ordered critical → warning →
  info, with why-it-matters, sample details, the remediation as code, source MAC(s), last heard and
  frame count; a sticky-bar chip counts the issues. Visible to anyone.
- **Participants list**: a ⚠ LAN badge per network with an active detection (worst severity),
  from one anonymous `active=1&kind=bum_protocol` call.

## Detection catalog

Severity: **critical** protocols can redirect other members' traffic, merge routing tables or
disrupt the port and page to Slack; **warning** is information leakage / misconfiguration shown on
the portal; **info** is chatter worth telling the participant about.

Catalog (key, match, severity, remediation): `looking-glass/lg-types/src/structured.rs` (`BUM_CATALOG`), classifier `looking-glass/lg-neighborhood-watch/src/bum.rs`.

Adding a protocol = one `BUM_CATALOG` row (lg-types), one match arm in `bum::classify`, one
hand-built-frame test in `bum.rs`, and the key in the portal's `_BUM_PROTOCOLS` dropdown list.

## Peering-port ingress filters

The sensor detects and reports. These switch ACLs stop the worst of the same traffic at the port,
before it is flooded to every member. The intended configuration is in the EOS templates: the
definitions in `ansible/roles/sfmix_network_devices/templates/eos/general.j2` and the
`access-group` lines in `eos/interface.j2`. As with all switch config, it is pushed to the gear by
hand. The templates are the reference for what the source of truth says a port should look like.

**Where they apply.** On the peering port itself: a standalone port, the Port-Channel, or a
reseller's `.998` encapsulated sub-interface. They do not go on LAG members, where EOS accepts the
`access-group` line but ignores it: `show ip access-lists … summary` lists it as "Configured", not
"Active". They do not go on a reseller's encapsulating parent either, which carries more than the
peering LAN.

LLDP is permitted on purpose: it tells us what is on the far end of each port. It is link-local and never forwarded, so passing it
costs the other members nothing. It reaches the CPU whether or not the ACL passes it, and on
switch01.fmt01 Et5/Po105 neighbors were still learned behind the old deny-all rule. The explicit
`permit` documents the intent and keeps it working if that ever changes. Our own catalog still
lists `lldp` as a warning ("`no lldp transmit`"). That advice concerns frames the sensor sees
flooded, which is a different case.

**History.** Matt added the three ACLs by hand on switch01.fmt01 only, on 2026-09-02 between
00:52 and 05:25 UTC (Loki `%SYS-5-CONFIG`; Oxidized commits 23223b2 and c57963a). As of
2026-10-26 they are active only on that switch's Et20, Et27, Po12-15, Po105, Po119 and Po124.998,
and inert on 22 LAG members. Po105 (AS400587) and Po119 (AS397131) send RAs, and those are
dropped. The templated version differs from that live version in five ways:

1. The catch-all `deny any 01:00:00:00:00:00 fe:ff:ff:ff:ff:ff` was rule 30. It shadowed the
   CDP/STP/PVST+/MOP rules after it, so their `log` never fired. It moves to 900, after the
   specific rules.
2. An explicit LLDP `permit` is added ahead of the catch-all.
3. The MAC ACL gets `counters per-entry`. It had none, so nothing showed what it matched.
4. RA and RS deny logging is dropped. Ten or so participants send RAs, so per-packet syslog is
   noise. The per-entry counters carry the rate. As a result, the disabled Loki alert
   `PeeringPortDiscoveryProtocolDropped` (`roles/grafana/templates/loki-rules.yml.j2`) would now
   see only the rarer logged rules.
5. Remarks are corrected; the second "STP" remark was actually for PVST+.

**Open question.** It is not verified whether EOS also runs IP frames through a port's MAC ACL
when an IP ACL is attached as well. If it does, the catch-all also drops IP multicast (MLD, mDNS,
DHCP, …). If it does not, only non-IP multicast is dropped, and anything IP-based has to go in
the V4/V6 ACLs. The NS `permit` (rule 20) suggests the original author expected the former. The
rule 900 counter during the trial below answers it. Settle it before relying on the MAC ACL for
anything IP.

**Trial and rollout (switch01.fmt01 first, nothing fabric-wide before that's clean).**

1. **Baseline.** Capture `show ip access-lists DROP_DISCOVERY_PROTOCOLS_V4`,
   `show ipv6 access-lists DROP_DISCOVERY_PROTOCOLS_V6`,
   `show mac access-lists DROP_L2_DISCOVERY_PROTOCOLS`, `show lldp neighbors`,
   `show port-security` and the route-server session list for the participants on the
   filtered ports.
2. **Replace the MAC ACL in a config session.** Use `configure session`, then
   `no mac access-list DROP_L2_DISCOVERY_PROTOCOLS`, the templated version, `show session-config
   diffs`, and `commit timer 00:10:00`. The access-groups reference the ACL by name and stay in
   place. If anything looks wrong, let the timer roll it back.
3. **Watch for ten minutes.** ARP and NS should keep working: rule 10/20 counters climb, and the
   affected members' BGP sessions and ND state on rs-linux are unchanged. LLDP neighbors should
   be unchanged and rule 30 should count. Rule 900 should count, which settles the open question.
   CDP/STP logging (if any) should appear in Loki. Then `configure session … commit` and
   `write memory`.
4. **Swap the V6 ACL** the same way, then check that RA counters still climb with no syslog.
5. **Fabric-wide.** One switch at a time: the ACL definitions, then the three `access-group`
   lines on each peering port as `eos/interface.j2` renders them (never on members). Start with
   the switches whose ports the sensor has seen sending RAs. Check the counters and LLDP after
   each switch. Agree the rollout with Matt beforehand, since this changes his live config.

**Rollback.** Remove the access-group from a port with `no mac access-group
DROP_L2_DISCOVERY_PROTOCOLS in` (and the same for `ip`/`ipv6`). Any change made under
`commit timer` reverts by itself if it is not confirmed.

**Effect on detection.** The sensor on rs-linux only sees what is flooded. Once a port is
filtered, its RAs stop appearing as new LAN events, even though the participant is still
misconfigured. From then on, the per-entry ACL counters are the record of who is still sending
them.

## Data model, API, configuration

- Schema: `looking-glass/src/anomaly.rs`; event type: `looking-glass/lg-types/src/structured.rs` (`AnomalyEvent`).
- Endpoints: `looking-glass/lg-neighborhood-watch/src/http.rs`, `looking-glass/lg-server/src/rpc_server.rs`, `looking-glass/lg-http/src/rest.rs`.
- Config: `looking-glass/lg-neighborhood-watch/src/config.rs`, `looking-glass/src/config.rs`; Ansible vars in `ansible/inventory/group_vars/{rs_linux,looking_glass_rust}.yml`; alerts in `ansible/roles/prometheus/templates/rules/lan-hygiene.rules.yml.j2`.

The per-detection alert (`IxLanCriticalProtocolSeen`) is **commented out**: with a dozen-plus RA senders at any time
it is a standing condition, not an incident, and paged too much; only the sensor-health alerts
(`NeighwatchCaptureDrops`, `NeighwatchDown`) are active.

## Deployment & rollout

Same model as doc 005: static musl binaries built off-host and copied; never build on rs-linux.
The `lan-events` rename spans lg-server, lg-http and the portal, so deploy the `looking_glass`
role first, then the portal (the portal 404s on the old path only for that window).

Staged, deliberately slow:

1. **Sensor first, hygiene events off** (`looking_glass_discovered_bum_enabled: false` as
   committed). Deploy the sensor with `capture_mode: promisc`; watch `neighwatch_capture_*`, the
   unit's CPU/RSS, and `neighwatch_bum_dropped_observations_total`. Fall back to `allmulti` if
   the host shows strain.
2. **Dry-run week.** Read `GET /bum` on the sensor (or `neighwatch_bum_sources` in Prometheus).
   Expect SFMIX's own switches (LLDP, LACP, IGMP/MLD querier, possibly STP) and the sibling route
   server to appear; collect those MACs into `ignore_src_macs`. Sanity-check the RA sender set
   against a manual tcpdump on the sensor host.
3. **Enable.** Deploy Prometheus (scrape + rules), flip `bum_enabled: true`, deploy lg-server,
   then the portal. Events and banners go live together; re-enable the detection alert only once
   the fabric is clean enough that a new critical source is worth a page.

## Security & safety

- Still **receive-only** and **`CAP_NET_RAW` only**: promiscuous membership is socket-scoped and
  released when the process exits; nothing here can transmit.
- The cBPF prefilter means the route server's BGP sessions are never copied to userspace, in any
  capture mode.
- **Everything in a frame is attacker-controlled.** The classifier is a bounded, allocation-light
  decode with slice-checked reads and iteration-capped TLV walks; sample details are `sanitize()`d
  to printable ASCII (≤ 64 bytes) before they are stored, exported as metrics, or rendered (Django
  escapes them again). Malformed/truncated inputs are unit-tested to never panic.
- **Bounded everywhere:** ≤ 2048 rows, ≤ 8 frames × 512 B per row (≈ 8 MiB worst case under the
  unit's `MemoryMax=128M`), ≤ 8 details, per-thread rate map cleared beyond 2048 sources, ≤ 16 KiB
  evidence per event in SQLite, bounded channels with drop counters.
- Public exposure of a network's hygiene issues is an explicit product decision: what a network
  leaks onto the shared LAN is already visible to every other member. Only the catalog text, the
  source MAC, sanitized details and counts are shown.

## Operations

- **Is it working?** Sensor `/healthz` shows `capture_mode` and `bum_rows`; `/bum` lists rows;
  Prometheus `neighwatch_bum_sources`; `show lan-events` on the LG; the portal LAN Events page with
  kind = LAN hygiene (public page).
- **A detection is SFMIX infrastructure.** Add the MAC to
  `sfmix_route_server_linux_lg_neighborhood_watch_ignore_src_macs`, redeploy the sensor. MACs
  learned on NetBox admin-only ports are already suppressed by `attribute_mac`.
- **Host under load** (`NeighwatchCaptureDrops`): switch `capture_mode` to `allmulti`; the flood
  rows on the sensor name the storm source.
- **Delete a test event:** remove the row from `nd-anomalies.sqlite` (the BLOB goes with it).

## Verification

- `cargo test --workspace` (sensor: classifier per catalog row, negatives, malformed input,
  table fold/cap/prune, flood synthesis, cBPF encoding; lg-server: BUM rollup vs ND cooldown,
  `EventFilter`, evidence write-once, restart re-seed, schema migration, `owner_of_mac`) and
  `cargo clippy --workspace --all-targets` — clean.
- `python manage.py test dashboard` — LAN Events rendering, filter validation, admin gating,
  hygiene issue grouping/ordering, list badges.
- **Lab only — never inject on the production IX.** veth pair on a dev box, sensor on one end in
  `promisc`, `tcpreplay`/scapy on the other with RA, DHCP Discover, OSPF Hello, MNDP, CDP
  (Dot3/LLC/SNAP), 802.1Q-tagged and RoMON frames. Check `/bum`, open the `/pcap` in Wireshark,
  scrape `/metrics`, watch lg-server open `bum_protocol` events with inline evidence, load the
  participant page.

## Future work

- Per-switch-port attribution via sFlow or a port mirror, for link-local protocols the route
  server never sees.
- A `lan_hygiene` public JSON feed (IX-F style) for members who want to poll their own status.
- Historical trending of `neighwatch_bum_frames_by_protocol_total` in Grafana.

## Source map

- Sensor: `looking-glass/lg-neighborhood-watch/src/{afpacket,bum,capture,config,http,lgpoll,main}.rs`
- Catalog/types: `looking-glass/lg-types/src/structured.rs` (`BUM_CATALOG`, `EVENT_KIND_BUM_PROTOCOL`, `AnomalyEvent`)
- lg-server: `looking-glass/src/{anomaly,discovered,config,service,format,policy}.rs`, `looking-glass/config/grammar.yml`, `looking-glass/lg-server/src/rpc_server.rs`
- lg-http: `looking-glass/lg-http/src/rest.rs`
- Peering-port filters: `ansible/roles/sfmix_network_devices/templates/eos/{general,interface}.j2`
- Portal: `portal/dashboard/{views,urls,lg_client}.py`, `portal/templates/dashboard/{lan_events,participant_detail,participants_list}.html`, `portal/templates/base.html`, `portal/tailwind.input.css`, `portal/dashboard/devmock/fixtures/lg/lan-events.json`
- Deploy: `ansible/roles/sfmix_route_server_linux/{defaults/main.yml,templates/lg-neighborhood-watch.yml.j2}`, `ansible/inventory/group_vars/{rs_linux,looking_glass_rust}.yml`, `ansible/roles/looking_glass/templates/lg-server.yml.j2`, `ansible/roles/prometheus/{templates/prometheus.yaml.j2,templates/rules/lan-hygiene.rules.yml.j2,tasks/main.yml}`
