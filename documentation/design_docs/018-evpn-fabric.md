# 018 — EVPN on the Arista fabric

Status: Draft 2026-12-20. Rehearsed on EOS 4.32.5.1M in the lab copy of the fabric. Nothing applied to a real device,
and nothing proven on switch hardware.
Device facts come from read-only `show` output on all 15 switches on 2026-12-20.

## Recommendation

**Keep OSPF and VXLAN. Replace the static flood lists with BGP EVPN, on the switches only, in one maintenance window.**

| Layer | Today | Target |
|---|---|---|
| IGP | OSPF area 0 | Same |
| Transport | VXLAN over IPv4 | Same |
| Who floods to whom | `vxlan flood vtep` with 14 addresses, on every switch | EVPN type 3 routes |
| Where a MAC lives | Learned from flooded traffic | EVPN type 2 routes |

**The Nokia `cr1` routers do not change.** They keep their VLAN handoffs on `Po98` and `Po131`, and their own core
on VLAN 1407, which the fabric treats like any other VLAN. Bringing them in is doc 019, for later.

Moving a VLAN or a switch at a time is not safe: see "Why one window". In the lab, the whole window and its rollback
ran without losing, duplicating or looping a single frame.

Most of the groundwork is already in place: OSPF runs everywhere, all 15 switches already use the `multi-agent`
routing model EVPN needs (so no reloads), and there are only about 200 MACs, 108 of them on the peering LAN.
Participants do nothing.

### What we get

- A new switch means editing that switch and the three reflectors. Today it means editing 14 others.
- Broadcast and unknown-unicast traffic for a VLAN goes only to switches that have that VLAN.
- When a port goes down, its MACs are withdrawn everywhere at once instead of aging out.
- A standard way for other vendors' devices to join later.

### What it costs

**Forwarding starts to depend on BGP.** Static flood lists cannot fail. With EVPN, a switch that loses every route
reflector loses its remote MACs and flood lists, and is cut off. Reflector placement and graceful restart limit that
risk.

EVPN does not reduce ARP/ND flooding on the peering LAN by itself. That needs proxy ARP/ND, which is out of scope.

## Design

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

On every switch, replacing the `vxlan flood vtep` line:

```
router bgp 12276
   router-id 100.64.108.1
   no bgp default ipv4-unicast
   neighbor FABRIC peer group
   neighbor FABRIC remote-as 12276
   neighbor FABRIC update-source Loopback0
   neighbor FABRIC send-community extended
   neighbor FABRIC password 7 <vault>
   neighbor 100.64.105.1 peer group FABRIC
   neighbor 100.64.107.1 peer group FABRIC
   neighbor 100.64.113.1 peer group FABRIC
   graceful-restart restart-time 120
   graceful-restart
   !
   vlan 998
      rd 100.64.108.1:998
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

Two of those choices come from lab results:

- **Graceful restart.** With BGP crashing on all three reflectors at once, it cut the interruption from 3.8 s to 0.5 s.
- **Reflectors list their clients.** `bgp listen range` would save two edits per new switch, but a reflector then only
  waits to be called, and clients call back less and less often. After a 45 s outage, sessions took 63 s to return,
  against 3 s with explicit neighbors.

`interface Vxlan1` keeps its VLAN-to-VNI lines, and the 7280CR3s keep
`vxlan qos dscp ecn propagation decapsulation disabled`. **Never configure `vxlan bridging vtep-to-vtep`.** It is the
one setting that lets a switch send VXLAN traffic back into VXLAN. No switch has it today.

### BFD on the backbone links

Today, a circuit that stops passing traffic while both ports stay up blackholes everything on it until OSPF's 40 s dead
timer runs out. In the lab that was 41 s of loss. With BFD it was 1.0 s. A link that goes down cleanly is already
fast (about 0.2 s), so BFD is for silent failures on carrier circuits.

```
router ospf 1
   bfd default
```

That covers every backbone link, with the EOS default timers: 300 ms, three misses, so about 0.9 s to detect.

**Both our platforms support it, in hardware.** On all 14 connected switches, `show bfd hardware acceleration` answers
"not running: no eligible sessions". cEOS, which has no switch chip, answers "not supported". No session has run on
our hardware yet, so confirm on the first link that acceleration starts. Software BFD would also cope with nine links
per switch at these timers.

Turning it on or off lost nothing in the lab, including with only some switches done. OSPF does not wait for BFD, so a
link with BFD at one end works as before.

BFD can take down a healthy link if its packets are delayed. **So it goes on last, never during the EVPN cutover,**
whose burst of copied traffic lasts longer than BFD's 0.9 s.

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
On `switch01.sfo02` the prefix-lists it refers to do not exist. *Rule: remove it first.*

**2. The unused `cr1` links can start a VXLAN loop.** `switch01.scl02` and `switch03.sjc01` already run OSPF on the
VLAN 10 links to the `cr1`s. If someone enables OSPF on the `cr1` end while VLAN 1407 links the two `cr1`s, fabric
traffic would route through them, over a VLAN that is itself carried in VXLAN (path cost 20 against 24).
*Rule: make both links passive on the switches now. They have no neighbors, so nothing changes today.*

**3. A dead switch lingers when there is a management default route.** 10 of 15 switches have a default route via
`Management1` in the same VRF as the underlay. In the lab, losing a switch's loopback then left its routes, MACs and
flood entry in place, because BGP found the address "reachable" through that route. Without the default route they
went at once. A floating `Null0` route does not help; it counts as reachable too. This is no worse than static lists
today, so it does not block the move. *Fix, any time: replace the default with routes to the management networks only.*

**4. The Ansible template would undo a prerequisite.** `eos/general.j2` still says
`service routing protocols model ribd`, while every live switch is `multi-agent`. A push followed by a reload would
take EVPN down on that switch.

**5. MAC-move protection can block a participant.** After five moves in 180 seconds, EOS stops advertising a MAC. In
the lab, a customer loop tripped this, and the MAC stayed blocked after the loop was gone. *Rule: set the expiry shown
above.* With a 30 s expiry, it recovered unaided about 25 s after the loop ended. Blocks made before the expiry was
set stay until `clear bgp evpn host-flap`.

**6. `switch03.fmt01` already has a BGP config.** It is a leftover EVPN trial in AS 65042 with one neighbor, shut
down. `router bgp 12276` cannot be added until it is gone. *Rule: `no router bgp 65042` during cleanup.*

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

Moving everything at once keeps it short. In the lab, all 14 switches committed in one second and the extra load lasted
about 1.5 s, peaking at 16.5 packets per frame.

## Migration

| Phase | What | Effect on traffic | Rollback |
|---|---|---|---|
| 0 | Cleanup and hardware trial | Cleanup: none. Trial: one participant | Per item |
| 1 | BGP sessions up, no VLANs | None | `no router bgp 12276` |
| 2 | **The window:** every VLAN into EVPN, check, remove the flood lists, turn on BFD | A few seconds of loss expected on hardware | See the steps |

Exact commands get approval before each phase. `./migrate.py show ...` in the lab prints them for every switch, except
the BGP password.

### Phase 0 — Cleanup and hardware trial

Each production cleanup is its own change:

- [ ] Remove the proxy ARP/ND config from the 13 switches (hazard 1). **Required before the window.**
- [ ] Remove `router bgp 65042` from `switch03.fmt01` (hazard 6). **Required before phase 1.**
- [ ] Make `Po98.10` and `Po131.10` passive in OSPF (hazard 2).
- [ ] Set `ip ospf network point-to-point` on the four links that lack it: `switch01.scl05` Et51–54, `switch01.scl02`
      Et22 and Et23, `switch01.scl04` Et31 and Et32. Both ends together; each link's adjacency resets. Optional.
- [ ] Try BFD on one link between two switches that have others: `ip ospf neighbor bfd` on both ends. Check
      `show bfd peers` and `show bfd hardware acceleration`, then watch it for a week for false alarms.
- [ ] Reconcile VLANs between NetBox and the switches. There are 41 VNIs across the fleet but only 34–37 active on any
      one switch. Drop VNI 1, which maps the suspended `DO_NOT_USE` VLAN.

**Hardware trial.** Put every VLAN into EVPN on `switch01.sjc02` (7280SR) and `switch02.sjc01` (7280CR3) only, for an
hour, then roll back. They are the cheapest pair we have: the first carries almost no traffic, and the second has one
participant, receiving 2.4 Gbps and sending 0.1. **Expect that participant to lose service during the trial.** Warn them
and shut their route server sessions down first, or move them for the hour. A spare 7280CR3 would avoid this. The trial
must answer:

- Do both platforms keep forwarding with a static list and EVPN on the same VLANs?
- How long does the commit take on real hardware?
- Does a port's unknown-unicast limit act as described above?
- Do port security and `mac address limit` still work?

No device changes:

- [ ] Repeat the rehearsal on 4.32.4.1M, the version ten switches run, and with the 4.33, 4.34 and 4.35 images on the
      switches that run those. The lab results are from 4.32.5.1M everywhere.
- [ ] Bring the templates in line with the switches: `multi-agent`, OSPF reference bandwidth, no
      `default-information originate`. Add an EVPN template driven by NetBox.
- [ ] Write `scripts/evpn_check.py`: for every switch and VNI, compare the EVPN flood list and MACs with the static
      list and the live MAC table.
- [ ] Alert on EVPN sessions down and on a switch's VTEP count dropping. We collect no BGP state from the switches
      today.

### Phase 1 — Bring up BGP

Configure the three reflectors one at a time, then the other switches, with no `vlan` stanzas. No routes are
exchanged and MAC learning does not change.

**Done when** all 72 session ends are up (78 with `switch01.nuq01`) and stable for a week.

### Phase 2 — The window

Pick the quietest hour. Put `switch01.nuq01` in too if it is connected by then.

| Step | Do | Go on only if |
|---|---|---|
| 1 | Load every VLAN stanza on every switch as a config session. Commit nothing. | All sessions loaded without errors |
| 2 | Record MAC counts, route server BGP sessions and port traffic | All sessions from phase 1 are up |
| 3 | Commit on every switch at the same moment, with `commit timer 00:05:00` | |
| 4 | Check that every switch has every other as a flood peer in each VLAN **from EVPN**, that MAC counts match step 2, and that BGP sessions and traffic are back | All of it, on every switch. Then confirm the commits. |
| 5 | Remove `vxlan flood vtep` everywhere | Same checks again, steady for 15 minutes |
| 6 | Turn on BFD, one switch at a time | Every session up at both ends, no OSPF adjacency lost |

**If one switch fails to commit,** fix it or roll everything back. Do not leave it: it drags the whole fabric into the
mixed state.

**Never do step 5 with a reflector session down.** In the lab, removing the lists while BGP was still reconnecting cut
nearly every VLAN between switches until the sessions came back.

BFD is independent of EVPN: if the window runs long, skip step 6 and do it another night. Undo it with
`no bfd default`.

**Rollback, in this order:** BFD off, flood lists back, VLAN stanzas out, BGP out. The lab lost nothing that way. Removing BGP
first loses about a second.

Afterwards, delete the flood-list code from the templates.

### Lab results

EOS 4.32.5.1M, 14 switches, 28 backbone links, 55 hosts, 36 VLANs. Every row passed with no unplanned loop, duplicate or
VLAN leak.

| Test | Frames lost |
|---|---|
| Whole window: BGP, all VLANs, flood lists removed | None |
| Whole rollback, in order | None |
| Rollback with BGP removed first | Up to 1.0 s |
| Backbone link cut, `sfo02`–`scl02` | About 0.2 s |
| Circuit fails silently, OSPF only | 41 s |
| The same with BFD | 1.0 s |
| BFD turned on, half the switches and then the rest, and off again | None |
| BGP process crash on one switch, no graceful restart | 2.5 s |
| BGP crash on all three reflectors, no graceful restart | 3.8 s |
| The same with graceful restart | 0.5 s |
| All three reflectors shut down, no flood lists | **Everything between switches, until they return** |
| The same, with the flood lists kept | None, at about 10 times the backbone packets |

The lab cannot show ASIC behavior, storm control, real commit times or congestion.

## Alternatives considered

| Option | Why not |
|---|---|
| Stay as we are | Works. Every new switch keeps meaning edits on all the others, and the `cr1`s stay outside. |
| Keep the flood lists as a safety net | Survives losing every reflector, but by flooding everything, which storm control would mostly drop. Both must be maintained. |
| Move one VLAN or one switch at a time | Every switch already moved floods most of its unicast until the last one is done |
| EVPN over SR-MPLS | Moves every service to a new encapsulation. Mixing the two needs gateway hardware that 8 of our 15 switches (7280SR) lack. Also needs entropy labels for our parallel links, and breaks the backbone sFlow view our capacity planning uses. |
| IS-IS instead of OSPF | No benefit here |
| Full iBGP mesh | Brings back the list of 14 addresses on every switch |
| Route reflectors on VMs | The fabric would depend on hosts that depend on the fabric |

## Open questions

Every VLAN on every switch, or only where it is used? This doc says everywhere, for identical configs. Scoping
private and transit VLANs to the switches that need them would cut flooding further.

## References

- RFC 7432 (EVPN), RFC 8365 (EVPN over VXLAN), RFC 9161 (EVPN proxy ARP/ND, written with IXPs in mind)
- [DE-CIX: Peering LAN 2.0](https://blog.apnic.net/2023/08/16/peering-lan-2-0-introduction-of-evpn-at-de-cix/):
  migrated LAN by LAN, smallest site first, with a one-week soak
- [Arista: VXLAN Static and EVPN Dual Configuration](https://www.arista.com/en/support/toi/eos-4-21-3f/14101-vxlan-static-and-evpn-dual-configuration) (login required)
- [Arista on VXLAN–MPLS gateways needing R3 hardware](https://github.com/ipspace/blog/blob/publish/content/posts/2023/11/arista-evpn-l3out-handoff.md)
