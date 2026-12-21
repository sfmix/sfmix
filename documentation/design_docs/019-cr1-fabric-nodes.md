# 019 — Nokia `cr1` routers as fabric nodes

Status: Parked 2026-12-20, behind doc 018. A direction, not a plan to execute. Nothing here is tested.

## Goal

Make the two `cr1` routers full members of the fabric: underlay routers, VTEPs with client ports, and the place where
IP services live. One LAN could then have client ports on both a `cr1` and an Arista switch. Private and transit
LANs come first, the peering LAN later.

| | Arista switches | Nokia `cr1` |
|---|---|---|
| Underlay router (carries other nodes' traffic) | Yes | Yes, once it has a second link |
| VTEP with client ports | Yes | Yes |
| IP routing for customers | No | Yes, in the PAID and FREE VPRNs |

## The loop to avoid

The `cr1` core is MPLS inside VLAN 1407, which the switches carry in VXLAN. Each `cr1` also has an unused routed link
to its switch on VLAN 10. If VLAN 10 joins OSPF while VLAN 1407 is still an OSPF link, the path
scl02 → `cr1` → `cr1` → sjc01 costs 20 against 24 around the ring. Fabric traffic would take it, and VXLAN would be
carried inside VXLAN.

**Rule: VLAN 1407 is gone from both `cr1`s and both switch ports before VLAN 10 joins OSPF.** After that, a `cr1` can
safely carry transit traffic. SR OS allows an interface in only one OSPF instance, so the two cores cannot run side
by side on the `system` interface.

## Design

- The base router joins AS12276 with the same three reflector sessions as a switch. AS40271 stays in the VPRNs,
  which already set it explicitly. The lab must confirm that AS paths sent to customers do not change.
- Staying in AS40271 with eBGP to the reflectors would not work well: each `cr1` would see its own AS in the other's
  routes and could reject them.
- The reflectors list each `cr1` as a neighbor, as they do every switch.
- OSPF costs use the same 3.2 Tbps reference bandwidth as the switches.

A VLAN on a `cr1` is a VPLS. Client ports, the VXLAN side and the IP interface all attach to it, in any combination:

```
/configure service vpls "vlan1427" {
    admin-state enable
    service-id 1427
    customer "SFMIX"
    routed-vpls { }                      # only if a VPRN routes this VLAN
    vxlan { instance 1 { vni 1427 } }
    bgp 1 {
        route-distinguisher "<system-ip>:1427"
        route-target { export "target:12276:1427" import "target:12276:1427" }
    }
    bgp-evpn { vxlan 1 { admin-state enable vxlan-instance 1 } }
    sap 1/1/c10/1:1427 { }               # a client port on this cr1
}
/configure service vprn "PAID" interface "<name>" {
    delete sap lag-core-1:1427
    vpls "vlan1427" { }                  # the IP gateway for this VLAN
}
```

Nokia documents this same combination (client SAP, EVPN-VXLAN and a VPRN interface in one VPLS).

### VPRN transport between the `cr1`s

Between the `cr1`s, the PAID and FREE VPRNs keep their vpn-ipv4/vpn-ipv6 iBGP session and route targets.
Only the tunnel changes, to GRE:

```
/configure service vprn "PAID" bgp-ipvpn mpls auto-bind-tunnel {
    resolution filter
    resolution-filter { gre true }
}
```

That retires RSVP, the LSPs, OSPF-TE, OSPFv3 and VLAN 1407. GRE hashes poorly across parallel links. If that
ever matters, SR OS also supports MPLS over UDP.

### What a `cr1` client port is missing

| | Arista port | `cr1` port |
|---|---|---|
| MAC limit per port | Port security | FDB size limit, plus MAC protection |
| Storm control, BPDU guard, discovery-protocol filters | In the template | Has to be designed with SAP QoS and filters |
| sFlow packet samples | Yes | **No.** SR OS sFlow exports counters only (checked in the 22.10 manual; we run 25.10) |
| MAC and port data in NetBox discovery and the looking glass | Yes | Has to be added |

So private and transit VLANs can use `cr1` ports first. **A peering LAN participant goes on a `cr1` port only once
all four rows are closed.** Without samples, the participant traffic statistics see a `cr1` port's traffic only
where it crosses a switch, and never between two ports on the same `cr1`.

### Making the `cr1`s real underlay routers

Each has one link to one switch today, so nothing can transit it. Each needs a second link to a different switch:

| | Today | Second link |
|---|---|---|
| `cr1.sjc01` | 100G to `switch03.sjc01` | `switch04.sjc01`, at the same site |
| `cr1.scl02` | 2x100G to `switch01.scl02` | There is no second switch at scl02. The simplest option is to move the 100G sfo02 circuit from `switch01.scl02` to `cr1.scl02`. |

That also means losing one switch no longer takes a `cr1` and all its customers offline. The price is that `cr1`
maintenance can now touch peering traffic, so set OSPF overload on a `cr1` before working on it.

## Steps, as separate windows

None of these should share a window. Each has its own rollback and a soak before the next.

| | Step | Impact |
|---|---|---|
| A | PAID and FREE VPRNs to GRE, still over VLAN 1407 | Brief, if any. Tests GRE alone. |
| B | Core swap: delete VLAN 1407 on both `cr1`s and both switch ports, then add VLAN 10 to OSPF | AS40271 outage. `cr1.scl02` loses upstream transit during it. |
| C | Base router AS from 40271 to 12276 | Reloads about 1.4M routes between the `cr1`s |
| D | Loopbacks and VLAN 10 links into the fabric's 10.128.0.0/16 and 2620:11a:b001::/48 (doc 018) | Resets `cr1` sessions |
| E | Reflector sessions, then one unused VLAN with client ports on a `cr1` and a switch | None |
| F | Customer VLANs, one at a time, upstream transit last in its own window | That customer's BGP sessions reset |
| G | Client ports for private and transit LANs | None |
| H | Second links, one at a time, at high OSPF cost first | None expected |
| I | Peering LAN ports, once the gaps above are closed | Per participant |

- A and B need the old `ar1` Junipers retired, since they still use VLAN 1407.
- B comes before D so the VLAN 1407 subnet is deleted rather than renumbered. D comes before E because SR OS uses the
  system address as the VTEP.
- Rolling back B: take VLAN 10 out of OSPF *first*, then restore VLAN 1407. The reverse order creates the loop.
- E onwards needs the doc 018 cutover done. The peering LAN's migration is not a dependency until step I.

## Open question

Can the 100G sfo02 circuit move to `cr1.scl02`? It is the backup for the 400G on that span.

## References

- Nokia SR OS: [EVPN-VXLAN L2](https://documentation.nokia.com/acg/23-7-2/books/md-cli-part-ii/m1068-evpn-for-vxlan-l2-md-cli.html),
  [EVPN-VXLAN L3](https://documentation.nokia.com/acg/23-7-2/books/md-cli-part-ii/m1069-evpn-vxlan-l3-md-cli.html),
  [auto-bind GRE](https://documentation.nokia.com/acg/23-7-2/books/md-cli-part-ii/m1205-gre-non-sys-ip-md-cli.html),
  [sFlow is counters only](https://documentation.nokia.com/sr/22-10/books/system-management/sflow.html),
  [one OSPF instance per interface](https://documentation.nokia.com/sr/25-3/7x50-shared/unicast-routing-protocols/ospf.html)
