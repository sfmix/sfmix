# 018 — EVPN and new underlay addresses on the Arista fabric

Status: Draft 2026-12-21. The window has no date yet, probably some time in 2027. Rehearsed on EOS 4.32.5.1M in the lab
copy of the fabric. Nothing applied to a real device, and nothing proven on switch hardware.
Device facts come from read-only `show` output on all 15 switches on 2026-12-20.

## Recommendation

**Keep OSPF and VXLAN. Replace the static flood lists with BGP EVPN, and give the whole underlay new addresses, on the
switches only, in one synchronized outage.** Every switch gets its complete new config in a single commit at the same
moment. Old and new never run side by side.

| Layer | Today | Target |
|---|---|---|
| IGP | OSPF area 0 | Same, plus OSPFv3 for IPv6 |
| Underlay addresses | 100.64.0.0/10, IPv4 only | 10.128.0.0/16 and 2620:11a:b001::/48 |
| Transport | VXLAN over IPv4 | Same |
| Who floods to whom | `vxlan flood vtep` with 14 addresses, on every switch | EVPN type 3 routes |
| Where a MAC lives | Learned from flooded traffic | EVPN type 2 routes |

**The Nokia `cr1` routers do not change.** They keep their VLAN handoffs on `Po98` and `Po131`, and their own core
on VLAN 1407, which the fabric treats like any other VLAN. Bringing them in is doc 019, for later.

In the lab, the cutover took the fabric down for about 20 seconds, and undoing it took the same. Neither ever looped or
duplicated a frame. A switch goes back to its old config by itself if nobody confirms the new one.

Most of the groundwork is already in place: OSPF runs everywhere, all 15 switches already use the `multi-agent`
routing model EVPN needs (so no reloads), and there are only about 200 MACs, 108 of them on the peering LAN.
Participants do nothing.

### What we get

- A new switch means editing that switch and the three reflectors. Today it means editing 14 others.
- Broadcast and unknown-unicast traffic for a VLAN goes only to switches that have that VLAN.
- When a port goes down, its MACs are withdrawn everywhere at once instead of aging out.
- A standard way for other vendors' devices to join later.
- An underlay outside 100.64.0.0/10, which Tailscale also uses (doc 001), and reachable over IPv6.

### What it costs

**Forwarding starts to depend on BGP.** Static flood lists cannot fail. With EVPN, a switch that loses every route
reflector loses its remote MACs and flood lists, and is cut off. Reflector placement and graceful restart limit that
risk.

EVPN does not reduce ARP/ND flooding on the peering LAN by itself. That needs proxy ARP/ND, which is out of scope.

## Design

### Addresses

A fresh plan that takes nothing from the old numbers:

| | IPv4 | IPv6 | Example |
|---|---|---|---|
| Loopback | 10.128.0.*N* | 2620:11a:b001::*N* | `switch02.sfo02`: 10.128.0.12, ::12 |
| Backbone link end | 10.128.1.*L*/31 | 2620:11a:b001:1::*L*/127 | 10.128.1.16 and .17 |

***N* is the site number times 10, plus the switch number.** Site numbers are the ones the management network uses:

| Site | sfo01 | sfo02 | fmt01 | sjc01 | scl01 | scl02 | scl04 | sjc02 | scl05 | nuq01 |
|---|---|---|---|---|---|---|---|---|---|---|
| Number | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
| Loopbacks | .1 | .11–.12 | .21–.23 | .32–.34 | .41 | .51 | .61 | .71 | .81 | .91 |

***L*** just counts up: 28 links in use and the two to `nuq01` take 0–59, and the next link takes 60.
`./migrate.py plan` in the lab prints every address. The prefixes are reserved in NetBox. The addresses go in shortly
before the window, because the links will change before then. From that point NetBox is the source.

- **10.128.0.0/16** is unused, and outside the management network (10.0.0.0/11, 10.200.0.0/24 and 10.255.0.0/16). The
  switches keep management routes in the same table as the underlay, so an overlap would break things.
  **A switch must never have a route for all of 10.0.0.0/8.** None has one today.
- **2620:11a:b001::/48** is a free /48 of our own /44. It is never announced. Its numbers copy the IPv4 ones digit for
  digit, so `::12` is written that way but is hexadecimal.
- **VXLAN stays on IPv4.** IPv6 is for reaching and monitoring the underlay. I could not confirm that a 7280SR can use
  IPv6 for VXLAN, and nothing needs it.
- Router IDs, route distinguishers and BGP sessions all use the new loopback.
- Seven ports have an old underlay address but no neighbor, including the two VLAN 10 links to the `cr1`s. They lose the
  address. Doc 019 gives the `cr1` links new ones.
- Not included: the 100.64 leftovers on the management network, and the sFlow collector at 100.100.100.102.

Nothing else uses the loopbacks. sFlow, NTP and SSH all use `Management1`. The `lo0` DNS records and NetBox follow the
change.

### Rules

1. VLAN *N* = VNI *N* = route target `12276:N`. The route distinguisher is `<loopback>:N`.
2. Every active fabric VLAN is configured on every switch. Only the loopback differs between switches.
3. Every switch peers with the same three route reflectors, by iBGP in AS12276.
4. No routing protocol that feeds the underlay ever runs over a VLAN that VXLAN carries.

We use one MAC-VRF per VLAN. One VLAN-aware bundle would be shorter, but Nokia SR OS uses the per-VLAN form, so this
keeps doc 019 open at no real cost.

### Route reflectors

`switch02.sfo02`, `switch03.sjc01` and `switch01.scl04`.

This placement comes from modelling the live OSPF topology. For every single-switch failure, and every
failure of any two site-to-site adjacencies, each surviving group of two or more switches still contains a reflector.

| Reflectors | Failure cases that leave a group with no reflector |
|---|---|
| sfo02 + sjc01 | 6 |
| The four ring switches | 4 (losing `switch01.scl02` strands scl01, scl04 and scl05) |
| **sfo02 + sjc01 + scl04** | **0** |

A full iBGP mesh also has no such gap, but it brings back the list of 14 addresses on every switch.

### Switch configuration

The underlay, on `switch01.scl02`:

```
ipv6 unicast-routing
!
interface Loopback0
   ip address 10.128.0.51/32
   ipv6 address 2620:11a:b001::51/128
   ospfv3 ipv6 area 0.0.0.0
!
interface Management1
   ipv6 nd ra disabled all
!
interface Ethernet24/1                  ! every backbone link
   ip address 10.128.1.16/31
   ipv6 address 2620:11a:b001:1::16/127
   ipv6 nd ra disabled all
   ip ospf network point-to-point
   ospfv3 network point-to-point
   ospfv3 ipv6 area 0.0.0.0
   ospfv3 bfd
!
router ospf 1
   router-id 10.128.0.51
   network 10.128.0.0/16 area 0
   timers spf delay initial 50 200 5000
   timers lsa rx min interval 100
   timers lsa tx delay initial 50 200 5000
   bfd default
!
router ospfv3
   router-id 10.128.0.51
   auto-cost reference-bandwidth 3200000
   log-adjacency-changes detail
   !
   address-family ipv6
```

OSPFv2 keeps its other lines, except `network 100.64.0.0/10`. Backbone links lose `ipv6 address auto-config`.

EVPN, replacing the `vxlan flood vtep` line:

```
router bgp 12276
   router-id 10.128.0.51
   no bgp default ipv4-unicast
   neighbor FABRIC peer group
   neighbor FABRIC remote-as 12276
   neighbor FABRIC update-source Loopback0
   neighbor FABRIC send-community extended
   neighbor FABRIC password 7 <vault>
   neighbor 10.128.0.61 peer group FABRIC
   neighbor 10.128.0.12 peer group FABRIC
   neighbor 10.128.0.33 peer group FABRIC
   graceful-restart restart-time 120
   graceful-restart
   !
   vlan 998
      rd 10.128.0.51:998
      route-target both 12276:998
      redistribute learned
   ! ... same four lines for each VLAN
   !
   address-family evpn
      neighbor FABRIC activate
      graceful-restart
      host-flap detection window 180 threshold 5 expiry timeout 60 seconds
```

Reflectors add `neighbor FABRIC route-reflector-client`, and list all the other switches as neighbors instead of just
the reflectors.

Three of those choices come from lab results:

- **Graceful restart.** With BGP crashing on all three reflectors at once, it cut the interruption from 3.8 s to 0.5 s.
- **Reflectors list their clients.** `bgp listen range` would save two edits per new switch, but a reflector then only
  waits to be called, and clients call back less and less often. After a 45 s outage, sessions took 63 s to return,
  against 3 s with explicit neighbors.

- **OSPF timers.** By default, OSPF waits up to 5 s before a second recalculation. Two failures 0.6 s apart took 4.5 s
  to heal, and 1.0 s with these timers.

`interface Vxlan1` keeps its VLAN-to-VNI lines, and the 7280CR3s keep
`vxlan qos dscp ecn propagation decapsulation disabled`. **Never configure `vxlan bridging vtep-to-vtep`.** It is the
one setting that lets a switch send VXLAN traffic back into VXLAN. No switch has it today.

### BFD on the backbone links

Today, a circuit that stops passing traffic while both ports stay up blackholes everything on it until OSPF's 40 s dead
timer runs out. In the lab that was 41 s of loss. With BFD it was 1.0 s. A link that goes down cleanly is already
fast (about 0.2 s), so BFD is for silent failures on carrier circuits.

`bfd default` turns it on for IPv4 on every backbone link. OSPFv3 needs `ospfv3 bfd` on each link and gets its own
session. Both use the EOS default timers: 300 ms, three misses, so about 0.9 s to detect.

**Both our platforms support it, in hardware.** On all 14 connected switches, `show bfd hardware acceleration` answers
"not running: no eligible sessions". cEOS, which has no switch chip, answers "not supported". No session has run on
our hardware yet, so check in the window that acceleration starts. Software BFD should also cope with the
18 sessions our busiest switch would have at these timers.

Turning it on or off lost nothing in the lab, including with only some switches done. OSPF does not wait for BFD, so a
link with BFD at one end works as before.

BFD can take down a healthy link if its packets are delayed. **So it goes on last, as its own commit,** once the new
fabric is steady.

## Can this create a forwarding loop?

**Changing who is on a flood list cannot, whatever we put on it.** A switch that receives a frame from VXLAN only
ever sends it to local ports, never back into VXLAN. So a frame crosses the fabric at most once. Static lists and
EVPN both rely on that same rule, and this migration does not touch it. A wrong list can lose frames or, at worst,
deliver them twice.

A loop needs a second path between two switches. There are only two ways to get one:

| Path | State on 2026-12-20 |
|---|---|
| Something outside bridges two ports in the same VLAN | Possible today, and EVPN does not change it. Both `cr1`s only route; neither bridges a VLAN. |
| The underlay is routed over a VLAN that VXLAN carries | Not happening. Hazard 2 closes the way it could start. |

Spanning tree does not protect us here: `Vxlan1` takes part in no VLAN's spanning tree, so it cannot see a loop
through the fabric. Port security, BPDU guard and storm control on the client ports are what contain one. A few
private VLAN ports lack all three, so a customer loop there would be uncontained, now or later.

The lab tests the rule instead of trusting it: `check.py` counts every copy of every frame at every host. Across the
window, the rollback and every failure below, it never saw a loop or a duplicate that we had not built on purpose.

We also bridged a customer's two ports together, in VLAN 1402, with EVPN running. That VLAN stormed, and the other 53
hosts lost nothing in any VLAN. cEOS has no storm control, so this shows the storm stays in its VLAN. It does not show
that a real one would leave the backbone's capacity alone.

## Hazards found on the live network

**1. Proxy ARP/ND is already configured and may wake up.** 13 of 15 switches have `router l2-vpn` with `arp proxy`
and `nd proxy` for the peering LAN (not scl05 or nuq01). It should do nothing without EVPN. In the lab it woke up as
soon as EVPN did: switches began advertising peering LAN address and MAC pairs they had snooped. We did not see one
answer for an absent host, but cEOS may not show that. One bad announcement could spread fleet-wide.
On `switch01.sfo02` the prefix-lists it refers to do not exist. *Fix: the cutover commit removes it.*

**2. The unused `cr1` links can start a VXLAN loop.** `switch01.scl02` and `switch03.sjc01` already run OSPF on the
VLAN 10 links to the `cr1`s. If someone enables OSPF on the `cr1` end while VLAN 1407 links the two `cr1`s, fabric
traffic would route through them, over a VLAN that is itself carried in VXLAN (path cost 20 against 24).
*Fix: the cutover removes
their addresses, and OSPF then only runs on 10.128.0.0/16.*

**3. A dead switch lingers when there is a management default route.** 10 of 15 switches have a default route via
`Management1` in the same VRF as the underlay. In the lab, losing a switch's loopback then left its routes, MACs and
flood entry in place, because BGP found the address "reachable" through that route. Without the default route they
went at once. A floating `Null0` route does not help; it counts as reachable too. This is no worse than static lists
today, so it does not block the move. *Fix, any time: replace the default with
routes to the management networks and the sFlow collector only, never one for all of 10.0.0.0/8.*

**4. The Ansible template would undo a prerequisite.** `eos/general.j2` still says
`service routing protocols model ribd`, while every live switch is `multi-agent`. A push followed by a reload would
take EVPN down on that switch.

**5. MAC-move protection can block a participant.** After five moves in 180 seconds, EOS stops advertising a MAC. In
the lab, a customer loop tripped this, and the MAC stayed blocked after the loop was gone. *Rule: set the expiry shown
above.* With a 30 s expiry, it recovered unaided about 25 s after the loop ended. Blocks made before the expiry was
set stay until `clear bgp evpn host-flap`.

**6. `switch03.fmt01` already has a BGP config.** It is a leftover EVPN trial in AS 65042 with one neighbor, shut
down. `router bgp 12276` cannot be added until it is gone. *Fix: the cutover commit removes it.*

## Why one window

**As soon as a switch has one VLAN in EVPN, it stops learning remote MACs from VXLAN traffic, in every VLAN.** EOS
reports `Remote MAC learning via EVPN`. From then on it knows only the MACs that other switches advertise. Traffic to
any other switch's MACs is unknown unicast, copied to all 13 or 14 others. We found no setting that keeps the old
learning on.

Backbone packets per client frame, across the lab fabric:

| State | Packets |
|---|---|
| All static, or all EVPN | 3.4 |
| 2 of 14 switches in EVPN | 7.4 |
| 1 of 14 switches still static | 8.9 |
| All EVPN, every reflector down, flood lists kept | 33 |

Nothing is lost in the lab, because cEOS has no storm control and the load is small. **On real switches we expect an
outage:** 105 ports limit unknown unicast to 0.01%, so a switch that no longer knows its MACs should drop most
of what those participants send. Where there is no such limit, the backbone carries the copies.

So a mixed state has to last seconds, not weeks. That rules out going VLAN by VLAN or switch by switch, and it means
**a trial VLAN on a production switch affects everything on that switch**, not just the trial.

**The new addresses remove the mixed state altogether.** Old and new share no subnet, so an old switch and a new one form
no OSPF adjacency and cannot exchange VXLAN at all. In the lab, we left out the busiest switch, which is also a
reflector. It was cut off, along with the one switch that hangs off it. The other 12 ran normally with no extra copies.
It joined cleanly when we committed it later.

## Migration

One announced window, with the whole fabric down on purpose and BGP moved away first. In the lab,
`./migrate.py show cull`, `cutover`, `bfd` and `uncull` print the exact config for every switch, except the BGP
password. It gets approval before the window.

### Before the window

No device changes:

- [x] Reserve the new prefixes in NetBox (2026-12-21).
- [ ] Put the new addresses in NetBox.
- [ ] Rebuild the lab from fresh switch configs and rehearse again, shortly before the window, using the EOS version each switch runs. Ten run
      4.32.4.1M; the results below are from 4.32.5.1M everywhere.
- [ ] Reconcile VLANs between NetBox and the switches. There are 41 VNIs across the fleet but only 34–37 active on any
      one switch. Drop VNI 1, which maps the suspended `DO_NOT_USE` VLAN.
- [ ] Write `scripts/evpn_check.py`: for every switch and VNI, compare the EVPN flood list and MACs with the MAC table
      saved before the window.
- [ ] **Check that every switch can be reached with the fabric down.** The management gateways normally talk to each
      other over VLAN 200, which the fabric carries.
- [ ] Bring the templates in line: the new config, `multi-agent`, OSPF reference bandwidth, no
      `default-information originate`.
- [ ] Alert on EVPN sessions down and on a switch's VTEP count dropping. We collect no BGP state from the switches
      today.
- [ ] Find out which addresses the jumbo LAN (VLAN 999) uses. The culling filter only matches the main peering LAN's.
- [ ] Announce the window to participants, and say that we will use BGP culling.

There is no separate hardware trial. A trial on two production switches would need its own special config and its own
outage. The first commit in the window answers the same questions, and undoes itself. If we get a spare 7280SR or
7280CR3, trying the config on it first is still worth doing.

### Moving traffic away first

Three things, in this order. The third is BGP session culling, as RFC 8327 (BCP 214) describes it for exchanges.

1. **Route servers, warning.** Rebuild both configs with arouteserver's `--perform-graceful-shutdown` and reload. Every
   route goes out with the `GRACEFUL_SHUTDOWN` community (RFC 8326), so networks that honor it move away
   before their session drops. Our templates already support it on BIRD and OpenBGPD.
2. **Route servers, shutdown.** Shut down each session with a reason (`birdc disable`, `bgpctl neighbor <address> down`).
   Do the same for the looking glass collector.
3. **Switches, culling.** Put `DROP_BGP_BCP214_RFC8327_V4` and `_V6` on every peering LAN port. This ends the sessions
   that participants have directly with each other. It blocks only BGP, so traffic keeps flowing while they move.

Sessions end when their hold timer runs out, usually 90 or 180 seconds. **Wait for the traffic to drain, not for the
clock.**

- 116 ports carry a peering LAN, and 115 get the filters. One is culled already, and stays that way.
- Seven ports have the discovery filters of doc 008 in the same place. Culling replaces them, and `uncull` puts them
  back.
- LAG members are left out, because EOS ignores access lists there.
- All 15 switches have the lists, and a TCAM profile that supports them on ports and subinterfaces where we need them.

**Culling does not reach BGP inside private and transit VLANs.** For AS40271, shut down the `cr1` sessions that cross the
fabric by hand. Its core link does too (VLAN 1407), so its routers lose each other during the outage. Networks with
their own private VLANs need the announcement.

### The window

Announce two hours. Put `switch01.nuq01` in too if it is connected by then; the config already includes it.

| Step | Do | Go on only if |
|---|---|---|
| 1 | Save MAC tables, BGP state and port traffic | Saved everywhere |
| 2 | Route servers: send `GRACEFUL_SHUTDOWN`, wait 10 minutes, shut down every session. AS40271: shut down the sessions that cross the fabric. | Sessions down |
| 3 | Commit `cull` on every switch, with no timer | The lists show as active on every port, and traffic has drained |
| 4 | `copy running-config flash:before-cutover`, then load the new config as a session named `cutover`. Commit nothing. | Every session loaded without errors, and its diff is as expected |
| 5 | On every switch at the same moment: `configure session cutover commit timer 00:10:00` | |
| 6 | Check: 56 OSPF and 56 OSPFv3 adjacencies, 72 BGP session ends, every switch a flood peer of every other in each VLAN, MACs as in step 1 | All of it, with minutes to spare on the timer |
| 7 | Confirm: `configure session cutover commit`, then `write memory` | |
| 8 | Commit `bfd` the same way, with its own timer | 112 BFD sessions up, in hardware, no adjacency lost |
| 9 | Commit `uncull`, then `write memory` | Direct sessions return |
| 10 | Route servers: normal config, sessions back up. AS40271 sessions back up. | Sessions and traffic as in step 1. Contact anyone still missing. |

With `nuq01`, expect 60 adjacencies, 78 BGP session ends and 120 BFD sessions.

**If step 6 fails, do nothing.** Every switch returns to its old config when its timer runs out, even one we cannot
reach. It is still culled then, so finish with steps 9 and 10.

**Confirm every switch or none.** If only some are confirmed when the timers run out, the fabric splits into an old half
and a new half that cannot talk. So do not start step 7 unless every switch answers, and leave a few minutes to fix one
that fails.

**If one switch misses the commit,** it is cut off, and so is anything behind it. Commit it late or let all of them
revert. It cannot disturb the rest.

**To go back after step 7:** `configure replace flash:before-cutover` on every switch at once. It is the same outage
again. In the lab, nothing of the new config was left behind. The saved config is culled, so step 9 follows here too.

### Afterwards

Update the `lo0` DNS records, mark 100.64.50.0/24 and 100.64.96.0/19 deprecated in NetBox, and delete the flood-list
code from the templates.

### Lab results

EOS 4.32.5.1M, 14 switches, 28 backbone links, 55 hosts, 36 VLANs. Every row passed with no unplanned loop, duplicate or
VLAN leak.

| Test | Traffic lost for |
|---|---|
| **The whole cutover, committed everywhere at once** (three runs) | 17–22 s |
| Nobody confirms: every switch reverts by itself | Reverted; not timed |
| Undo after confirming | 21 s |
| One switch misses the commit | That switch and one behind it, until it commits. The rest as above. |
| BFD turned on | None |
| Culling on, and off again | None. TCP 179 was blocked on IPv4 and IPv6, another port was not, and every access list ended as it began. |
| Backbone link cut, `sfo02`–`scl02` | About 0.2 s |
| Circuit fails silently, OSPF only | 41 s |
| The same with BFD | 0.5 to 1.0 s |
| The same with BFD, just after another failure: default OSPF timers | 4.5 s |
| The same, with the faster timers | 1.0 s |
| BGP process crash on one switch, no graceful restart | 2.5 s |
| BGP crash on all three reflectors, no graceful restart | 3.8 s |
| The same with graceful restart | 0.5 s |
| All three reflectors shut down | **Everything between switches, until they return** |
| The same, if the flood lists were kept | None, at about 10 times the backbone packets |

The lab cannot show ASIC behavior, storm control, real commit times or congestion. cEOS also has no access lists on
subinterfaces, which ten of the culled ports are.

## Alternatives considered

| Option | Why not |
|---|---|
| Stay as we are | Works. Every new switch keeps meaning edits on all the others, and the `cr1`s stay outside. |
| Keep the flood lists as a safety net | Survives losing every reflector, but by flooding everything, which storm control would mostly drop. Both must be maintained. |
| Move one VLAN or one switch at a time | Every switch already moved floods most of its unicast until the last one is done |
| Renumber without an outage, on a second loopback | Worked in the lab, but took four phases, 28 separate link changes and old addresses left over for weeks. An announced window makes it pointless. |
| EVPN over SR-MPLS | Moves every service to a new encapsulation. Mixing the two needs gateway hardware that 8 of our 15 switches (7280SR) lack. Also needs entropy labels for our parallel links, and breaks the backbone sFlow view our capacity planning uses. |
| IS-IS instead of OSPF | Worked in the lab, and one protocol would cover IPv4 and IPv6. But fewer people know it, and OSPF does the job. |
| Public IPv4 for the underlay (doc 002) | Nothing outside the switches ever sees these addresses |
| Full iBGP mesh | Brings back the list of 14 addresses on every switch |
| Route reflectors on VMs | The fabric would depend on hosts that depend on the fabric |

## Open questions

Every VLAN on every switch, or only where it is used? This doc says everywhere, for identical configs. Scoping
private and transit VLANs to the switches that need them would cut flooding further.

## References

- RFC 8327 (BCP 214, BGP session culling), RFC 8326 (graceful BGP session shutdown)
- RFC 7432 (EVPN), RFC 8365 (EVPN over VXLAN), RFC 9161 (EVPN proxy ARP/ND, written with IXPs in mind)
- [DE-CIX: Peering LAN 2.0](https://blog.apnic.net/2023/08/16/peering-lan-2-0-introduction-of-evpn-at-de-cix/):
  migrated LAN by LAN, smallest site first, with a one-week soak
- [Arista: VXLAN Static and EVPN Dual Configuration](https://www.arista.com/en/support/toi/eos-4-21-3f/14101-vxlan-static-and-evpn-dual-configuration) (login required)
- [Arista on VXLAN–MPLS gateways needing R3 hardware](https://github.com/ipspace/blog/blob/publish/content/posts/2023/11/arista-evpn-l3out-handoff.md)
