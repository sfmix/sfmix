# 021 — Backbone capacity planning

Status: Steps 1–4 deployed 2026-12-22: the tee and `sflow-demand` run on metrics.sfo02, and the failure model runs in
the portal (see Rollout record). Each step's week of comparison against port counters is under way. Alerts and steps 5–6
are not built.

## Problem

Participants decide how much traffic they send, and to whom. The economics of the IX are such that we must
oversubscribe: aggregate participant ports add up to more than the backbone can carry at one time, so we rely on them
not all being busy at once. We need to know:

> For normal operation and for each single failure, does any backbone link go over its limit?

Port counters show load on today's paths only. They cannot say where that load goes when a link fails, because that
depends on where each part of it enters and leaves.

With a demand matrix `D`, load for each failure is `routing(failure) × D`. The routing half is predictable: one OSPF
area, equal-cost multipath, and costs we set. The work is in measuring `D`.

`D` must cover the peering LAN, transport and private VLANs, and later IP transit.

"Each single failure" includes links that look independent in OSPF but share a trench, bridge or conduit, so one cut
takes them all down. Finding those needs the carriers' route files, which are under NDA; doc 020 covers them.

## Recommendation

**Measure switch-to-switch demand from the sFlow we already export, then replay it over the OSPF topology with each
link, and each group of links that could be cut together, failed in turn.** Use free software where it fits, write
only the narrow pieces nothing else does, and leave the existing IXP metrics alone.

| Job | Tool | New? |
|---|---|---|
| Receive sFlow once, copy it to each analysis stack | pmacct `sfacctd`, `tee` plugin | Yes |
| IXP metrics (participant matrix, port counters) | sFlow-RT | No, only its port changes |
| Demand by switch pair and VLAN | `sflow-demand`, a small purpose-built binary | Yes, ours |
| Storage, graphs, alerts | Prometheus, Thanos, Grafana | No |
| Failure simulation | [pyNTM](https://github.com/tim-fiola/network_traffic_modeler_py3), run as a portal job | Yes |
| Route files, and which circuits share a path | The portal's Circuits section (doc 020) | Yes, ours |

No switch needs a config change for any of this: they keep their single sFlow destination.

## How we measure demand

Every backbone port samples incoming packets at 1 in 50,000, with the VXLAN outer header intact. That header holds:

- outer source address: the switch where the frame entered
- outer destination address: the switch where it leaves
- VNI: the VLAN, and so the service

A frame can be sampled at every switch it crosses. **Count a sample only on the switch that owns the outer destination
address.** Each frame then counts once, and no MAC lookup is needed.

Properties of this method:

- Traffic between two ports on one switch is left out. It never touches the backbone.
- Sizes include the VXLAN header, so they compare directly with backbone port counters.
- Flooded frames count once per copy, which is what the links carry.
- It keeps working after EVPN (doc 018), which keeps VXLAN over IPv4.

### Evidence

60 seconds of live sFlow, 2026-12-15 at 23:00 Pacific, 184,700 samples:

| Check | Result |
|---|---|
| Backbone load, sFlow against port counters | 845.7 against 850.2 Gbps, summed over ports |
| Prototype model against sampled load, per switch pair and direction | Within 1.5 Gbps |
| pyNTM against the prototype, every link, every single-link failure | Within 0.002 Gbps |
| Total demand | 352 Gbps: 304 on the peering LAN, 48 on other VLANs |

## Design

```
switches ──► 100.100.100.102:6343   sflow-tee      pmacct, copies datagrams, nothing else
             (metrics.sfo02)          ├─► 127.0.0.1:6344   sFlow-RT       IXP metrics, as today
                                      ├─► 127.0.0.1:6345   sflow-demand   D, served as /metrics
                                      └─► later: other stacks, on any host
```

### Tee

```
! sflow-tee.conf
daemonize: false
sfacctd_port: 6343
sfacctd_pipe_size: 16777216
plugins: tee[all]
tee_receivers[all]: /etc/pmacct/receivers.lst
```

```
! receivers.lst
id=1  ip=127.0.0.1:6344
id=2  ip=127.0.0.1:6345
```

- **Copy whole datagrams, no filters.** sFlow-RT also needs the interface counters and drop notices inside them.
- **No source address spoofing** (`tee_transparent`). Receivers identify the switch from the agent address inside the
  datagram. sFlow-RT does: in step 1 every datagram came from 127.0.0.1 and it still kept each agent apart.
- Adding a stack is one line in `receivers.lst` and a `SIGUSR2`, sent with `docker exec`, not `docker kill`.
- Load is about 550 datagrams per second.

### Demand collector: `sflow-demand`

The tee sits in front of the IXP metrics, so it should be a widely used program we never touch: pmacct. The demand
collector is different. It runs all the time, its output feeds planning decisions, and it must not grow with traffic.
pmacct could do it, but only with a second `sfacctd`, a JSON file written each minute, and a script started each
minute that has to keep running totals between runs. One small binary is easier to bound and to test.

`sflow-demand` is written in Rust, like the looking glass, and built the same way: a static musl binary, built locally
or in CI and copied to the host.

What it does:

1. Receive datagrams from the tee. Decode only flow samples with a raw packet header: Ethernet, optional 802.1Q,
   IPv4, UDP port 4789, VXLAN. Skip everything else, including counter samples, without allocating.
2. Look up the agent address and the outer destination address in a switch map: agent address to switch name, and
   VTEP address to switch name. Keep the sample only if both are known and the destination is that same switch.
3. Add `frame length × sampling rate` to a counter for (source switch, destination switch, VNI).
4. Serve the counters at `/metrics`:
   `sfmix_backbone_demand_bytes_total{src="switch01.scl02", dst="switch02.sfo02", vni="998"}`

Rules that keep it predictable:

- **Memory is fixed at start.** The counter table has a hard cap on entries, allocated once. An entry that would not
  fit is dropped and counted. The table can only hold switch names and VNIs, so participant addresses are never kept,
  even in memory.
- **Its health is exported:** datagrams and samples per switch, decode errors, samples skipped and why, table drops,
  and gaps in each switch's sFlow sequence numbers. Those gaps measure loss anywhere between the switch and us,
  including the tee.
- **The switch map is a file.** `topology.py`, which already runs on the metrics host every 12 hours, writes it: for
  each active peering switch in NetBox, the agent address from `show sflow` and the VTEP from `show interfaces
  Vxlan1`. A switch it cannot reach keeps its previous entry. The binary rereads the file when it changes, and holds
  no NetBox token.
- **Tests use made-up datagrams**, built in the test code, never captured from the network.

This is at most a few thousand series. Thanos (doc 012) keeps the history.

### Failure model

A portal background job, scheduled like the map build, runs every five minutes:

1. **Topology:** links and the circuits under them from the portal's NetBox cable traces (doc 020), checked against
   LLDP from the looking glass. Speeds come from NetBox, and so do OSPF costs: each port's `ospf_cost` field, or
   auto-cost from the speed where it is empty.
2. **Demand:** the last five minutes of `sfmix_backbone_demand_bytes_total`, through the portal's Prometheus client.
3. **Simulate** with pyNTM: no failure, each link, each circuit, each DWDM line system, each shared-risk group
   (next section), and each switch. A switch's failure includes any line system whose amplifier it hosts (doc 020).
4. **Keep** the latest results for the Circuits page, and **publish**
   `sfmix_backbone_failure_utilization_ratio{failure, link, direction}`, traffic cut off per failure, and the gap
   between predicted and actual load. Publishing uses a metrics endpoint on the portal that Prometheus scrapes with the
   same kind of credentials as other exporters. It carries results only, never routes.

Running in the portal means the model reads circuits, links and shared-risk groups in-process, with no token to fetch
them. It also means planning a new circuit can rerun the model with the planned links added. The job runs for seconds
on a model of tens of links, so its memory is set by the topology, not by traffic.

**As built (step 4).** `portal/circuits/failure.py`, run by the `circuits-failures` schedule every five minutes, results
in `db/circuits/failures.json`, page at `/admin/circuits/failures/` (circuit viewers; "Run now" for administrators).
Names on the page are links: circuits to the Circuits page, groups to their shared-risk page, links to their row in the
links table, switches and ports to NetBox.

- Topology: the snapshot's `backbone` list, every traced link between two IXP switches, intra-site links included,
  AS40271 routers left out. A link whose ends report LLDP but not each other is left out and listed.
- Cost: the port's `ospf_cost` in NetBox, per direction, else OSPF auto-cost from the link speed, reference bandwidth
  3.2 Tbps (400G = 8, 100G = 32). NetBox is where a cost is decided: the EOS template renders the same field.
  `scripts/netbox_ix_lint.py`, run by hand, compares it with the switches. Without that, a cost set only on a switch
  shows up as a predicted-against-actual gap if it moves traffic, but not on a link that is idle until something fails.
- Demand: `sum by (src, dst)` of the 5-minute rate, so every VNI together. Each pair is scaled up by the destination
  switch's datagram loss from the sequence gaps, since that is where `sflow-demand` counts it.
- Cases: nothing failed, each link, each circuit, each shared-risk group or open proposal, each switch. No line
  systems yet: none exist in NetBox. A switch failure drops the demand to and from that switch; everything else that
  loses its path is reported as cut.
- Published on the portal's `/metrics/`: `sfmix_backbone_failure_utilization_ratio{failure, link, direction}`,
  `sfmix_backbone_failure_cut_bps{failure}`, `sfmix_backbone_model_predicted_bps` and `_actual_bps{link, direction}`,
  `sfmix_backbone_model_error_ratio`, `sfmix_backbone_links_left_out`. About 4,000 series.
- pyNTM 5.0.0 (`FlexModel`, for the parallel links). Its constructor shares default sets between instances, so the
  job passes fresh ones.
- Grafana: "Backbone Capacity" (`/d/sfmix-backbone-capacity`), generated by `nms_backbone_dashboards.py` in the NMS
  folder. It reads rollups from `rules/backbone.rules.yml`: `sfmix:backbone_failure_worst_ratio` (worst link per
  failure, so the 30-day p95 query stays small), demand by pair and by VNI, and sFlow loss per switch.

Prometheus then answers planning questions directly, such as p95 over 30 days for each failure. Taking p95 of each
switch pair and adding those up would overstate load, because pairs do not peak together.

**If predicted load does not match actual load with no failure, do not trust the failure results.** Alert on that gap.

## Shared risk

Two links that look independent in OSPF can run through the same trench, bridge or rail corridor, and one dig can cut
both. The standard name is a shared risk link group (SRLG): a set of links that one event can take down.

Doc 020 finds the groups. The portal keeps the carriers' route files, compares the routes, and an operator decides
each case on a map. The failure model runs in the same portal and reads the groups directly: circuit IDs and group
names only, never routes or files.

For each group, the model fails every link that uses any circuit in it. A link can cross several circuits, joined at
sites with no switch, and with DWDM one circuit carries several links. So the job must follow every link's whole cable
path. The map builder keeps only the first circuit it meets, so it cannot be reused for this as it is.

The model reads them with `circuits.shared_risk.counted()`: every group, plus every proposal still open, because
when in doubt they are grouped. Cleared ones are left out.

**A circuit with no route is unknown, not separate.** Report it as a gap, so that a missing file never reads as good
news.

Shared-risk groups and the failure metrics show where one cut would hurt most. Keep them off participant pages, the
looking glass (including MCP) and public Grafana dashboards.

## Planning rules

Limit: **no backbone link above 80% at 30-day p95 after any single failure of a link, circuit, line system or
shared-risk group.**

Switch failures are left out of the limit. Most participants connect to one switch only, so losing a switch cuts them
off whatever the backbone does. The model still simulates each switch, and reports where traffic between other sites
would overload a link, because a switch can be a transit point and can host a line system's amplifier.

Measured demand shows what participants did, not what they could do. So test three cases:

| Case | Demand used | Answers |
|---|---|---|
| Observed | As measured | Do we meet the limit today? |
| Growth | Everything scaled up until a link reaches 80% | How long until we must upgrade? |
| Shift | One large participant or site rises towards its port capacity | What if traffic moves suddenly? |

The shift case is a simple form of the "hose" planning Meta describes: plan for site totals, not exact pairs.

Use the growth and shift cases to compare upgrades, and to check new ports before we turn them up.

## IP transit

Transit customer VLANs carried between switches already show up in `D` by VNI, as does the `cr1` core (VLAN 1407). That
is enough for backbone capacity.

Choosing upstreams needs a different matrix, by prefix and AS, which must come from the `cr1` routers. Their sFlow
exports counters only (doc 019), so they need a separate NetFlow/IPFIX export. The single sFlow destination therefore
covers the switches, not the `cr1`s. Akvorado suits that job, and we already have a role for it. Doc 002 covers how
the exports would reach a collector.

## Rollout

Steps 1–4 build the demand and failure model. Doc 020 builds the shared-risk data at the same time. Step 2 touches a
service in use: sFlow-RT.

| # | Step | Done when |
|---|---|---|
| 1 | Write `sflow-demand`. Locally, with made-up sFlow: run the tee, sFlow-RT on 6344, and `sflow-demand` | Both receivers get identical data; `sflow-demand` returns the matrix we put in, and its memory stays flat under a sustained replay |
| 2 | Put the tee in front of sFlow-RT, with sFlow-RT as the only receiver | IXP dashboards match the hour before |
| 3 | Add `sflow-demand` | Backbone load from `D` is within 2% of port counters for a week; no sequence gaps beyond today's drop rate |
| 4 | Add the failure model as a portal job, and a Grafana dashboard | Predicted load is within 5% of actual for a week |
| 5 | Fail the shared-risk groups from doc 020 in the model; add alerts and the growth and shift reports | First capacity review held |
| 6 | IP transit flow export | Separate design |

### Step 2: cutover and rollback

Pull the pmacct image first, pinned to a release. Then:

1. Restart sFlow-RT on port 6344 (`-Dsflow.port=6344`).
2. Start the tee on 6343.
3. Run `topology.py` and the `participants.json` import by hand. Their cron jobs run only every 12 hours, and we should
   not assume sFlow-RT keeps that data over a restart.
4. Check that every switch reports, then compare dashboards.

Expect a short gap in sFlow graphs. SNMP graphs are not affected.

Rollback: stop the tee, restart sFlow-RT on 6343, repeat 3 and 4.

`deploy_sflow.playbook.yml` (hosts `metrics`, role `sflow_rt`) does all of this in order. It installs and starts
`sflow-demand` first, stages the tee's config and image, recreates sFlow-RT, and starts the tee right after. A handler
then waits for sFlow-RT and runs 3. Rollback by hand: `docker rm -f sflow-tee`, then recreate sFlow-RT without `-Dsflow.port`, on 6343 (drop
the flag and the tee tasks from the role and rerun the playbook). `sflow-demand` can stay; it just stops receiving.

### Rollout record

**Step 1, 2026-12-22.** Done locally with pmacct `sfacctd` 1.7.9 (image `pmacct/sfacctd:v1.7.9`), sFlow-RT
`sflow/ixp-metrics` on 6344, and `sflow-demand` on 6345, fed by `examples/replay.rs`. 30 s at 600 datagrams per
second: both receivers got every datagram, and the matrix came out exact. 60 s at 5,000 per second (300,000
datagrams): no loss or duplicates at sFlow-RT, no sequence gaps at `sflow-demand`, and its memory stayed at 2.5 MB.

**Steps 2 and 3, 2026-12-22, together**, since `sflow-demand` listens on its own port and cannot disturb sFlow-RT.

- IXP metrics gap: no scrape from 10:42:35 to 10:43:10 UTC, then about 25 s while sFlow-RT's averages refilled.
  Member-pair series were back to their usual count, about 915, within 4 minutes. sFlow-RT kept the member map
  over the restart, so the `participants.json` import is a precaution.
- All 5 sFlow-RT scrape jobs up; all 14 switches report through the tee. switch02.sjc01, decommissioning in NetBox,
  still sends sFlow, so it shows up as an unknown agent at `sflow-demand`.
- First demand reading, 02:50 Pacific: 197 Gbps, 178 of it on the peering LAN (VNI 998).
- Sequence gaps: 2.5 to 3% of datagrams from switch03.sjc01, switch04.sjc01 and switch01.scl05, near zero
  elsewhere. The loss is before the metrics host: no socket on it dropped anything, and sFlow-RT sees the same loss
  from the same switches. Those switches' demand reads low by that much. Step 3's 2% target needs this fixed, or
  `D` scaled by each destination switch's loss.
- The tee logged about 660 refused sends to 6344 while sFlow-RT started. That is the gap above, not a new loss.

**Step 4, 2026-12-22.** First run against live demand at 03:00 Pacific, before deploying: 27 links in the model,
75 cases in 2.9 s. With nothing failed, predicted load against the port counters was off by 1.3% summed over every
link and direction, and by under 1 Gbps on every link. That is with costs from link speed only. The two nuq01 links
are left out: NetBox has them, LLDP does not.

## Risks

| Risk | Handling |
|---|---|
| The tee stops, and both IXP metrics and `D` stop with it | Restart automatically. Alert when sFlow-RT has no data from a switch. |
| Dropped datagrams bias the results | Large receive buffers; alert on `sflow-demand`'s sequence gaps. Today: 8,076 of 1.9 billion in 40 days. |
| A decoding bug in `sflow-demand` undercounts | The step 3 check against port counters, kept as a standing alert |
| Small demands are noisy at 1 in 50,000 | They barely affect link load. Do not read much into pairs under about 100 Mbps. |
| Multipath does not split evenly for a few large flows | Compare parallel links in the predicted-against-actual check |
| A switch is missing from the topology or the switch map | Alert when `D` names a switch the model does not have, and on samples skipped for an unknown switch |
| A route file is wrong or out of date | Doc 020 records how far to trust each route; confirm with the carrier before relying on two paths being separate |
| A route file reaches someone outside SFMIX | Doc 020's access policy and its tests |
| The model shows a steady state only | It says nothing about loss while OSPF converges. BFD in doc 018 covers that. |

## Alternatives considered

| Option | Why not |
|---|---|
| A second sFlow destination on each switch | A change on every switch for each new stack |
| Our own tee | pmacct already does it, and it sits in front of the IXP metrics |
| pmacct as the demand collector, with a script run each minute | Two moving parts, a file between them, and totals carried between runs. Harder to bound than one binary. |
| Build `D` in sFlow-RT | Likely possible, but ties planning to the IXP metrics we want to leave alone |
| Akvorado for `D` | Reads the inner or the outer header, and we found no VNI field, so no split by service. Also heavier to run. |
| [DD-IX's `sflow_exporter`](https://github.com/dd-ix/sflow_exporter) | Built by an IXP, but counts by MAC pair, with no VXLAN |
| Estimate `D` from port counters (tomogravity) | An estimate, when we can measure |
| [NetGraph](https://github.com/networmix/NetGraph) | Capable. pyNTM is simpler and already checked against our data. |
| Commercial planning tools | No budget |
| Compare routes using the committed atlas | Blurred by up to a few hundred meters, wider than the distances that matter |
| A separate geographic database (PostGIS) | About 20 routes compare in a second in plain Python |

## Open questions

1. Which carriers will confirm as-built routes?

## References

- Telkamp, *Best Practices for Determining the Traffic Matrix in IP Networks*:
  [NANOG 35](https://archive.nanog.org/meetings/nanog35/presentations/telkamp.pdf),
  [NANOG 39](https://archive.nanog.org/meetings/nanog39/presentations/Telkamp.pdf). Start here.
- Feldmann et al., [*Deriving traffic demands for operational IP networks*](https://conferences2.sigcomm.org/sigcomm/2000/conf/abstract/8-1.htm),
  SIGCOMM 2000. The closest match to our method.
- Zhang et al., [*Fast accurate computation of large-scale IP traffic matrices from link loads*](https://www.cs.utexas.edu/~yzhang/papers/tomogravity-sigm03.pdf), 2003 (tomogravity)
- Fortz and Thorup, [*Robust optimization of OSPF/IS-IS weights*](https://dipot.ulb.ac.be/dspace/bitstream/2013/145410/1/RobustoptimizationofOSPFISISweights.pdf), 2003.
  Choosing costs that hold up under single link failures.
- Meta, [*Network hose*](https://engineering.fb.com/2021/06/15/data-infrastructure/network-hose/), 2021
- [IXP Manager sFlow](https://docs.ixpmanager.org/latest/features/sflow/): member-to-member accounting at IXPs
- [RFC 4202](https://www.rfc-editor.org/rfc/rfc4202), section 2.3: the definition of a shared risk link group
- [pmacct](https://github.com/pmacct/pmacct): `QUICKSTART` section XV covers the tee
- [sFlow version 5](https://sflow.org/sflow_version_5.txt): the datagram format `sflow-demand` decodes
