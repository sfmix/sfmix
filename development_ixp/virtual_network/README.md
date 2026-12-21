# Virtual SFMIX fabric

A copy of the live switch fabric in containerlab, built from the real switch configs. It exists to rehearse fabric
changes, first of all the EVPN migration in design doc 018.

**Same as production:** every connected switch, every backbone link, interface names, underlay addresses, OSPF,
VLANs, VNIs, flood lists, LAGs, port types.

**Not the same:**

- One host per distinct kind of client port on each switch, not one per participant. `./build.py --per-shape 0`
  gives every port in use a host.
- cEOS forwards in software. It says nothing about ASIC behavior, TCAM, or throughput, and it has no storm control.
- Subinterfaces that are untagged in production are tagged here, because cEOS drops untagged frames arriving on them.
- `DROP_L2_DISCOVERY_PROTOCOLS` is left off. It drops every broadcast that is not ARP, so it would drop the probes.
- Port security limits are raised to the number of VLANs on the port, since each host talks in all of them.
- The `cr1` and `ar1` routers are plain hosts on their VLANs.
- Management, logging, sFlow, NTP, SNMP and user accounts are left out, and the lab network has no route out, so the
  lab cannot reach production.

## Set up

1. Install Docker and [containerlab](https://containerlab.dev/install/).
2. Download `cEOS64-lab-4.32.5.1M.tar.xz` from arista.com (Software Downloads > cEOS-lab; needs a login), then:
   `docker import cEOS64-lab-4.32.5.1M.tar.xz ceos:4.32.5.1M`
3. Capture the live configs, using read-only `show` commands: `./capture.sh switch01.sfo02.sfmix.org ...`

`live/` and `build/` hold participant names. They are ignored by git and must stay that way.

## Use

```bash
make up                                                      # build, start, wait until traffic is clean (about 2 minutes)
make check                                                   # is every frame delivered exactly once?
./migrate.py show -s switch01.sjc02                          # the exact config for a switch
./check.py --duration 32 --during "./migrate.py commit"      # keep checking while something changes
./backbone.py --during "./migrate.py commit"                 # what does the backbone carry during a change?
make down
```

The cutover of doc 018 is one commit on every switch:

```bash
./migrate.py plan             # the new addresses
./migrate.py stage            # load it as a config session, change nothing
./check.py --duration 32 --during "./migrate.py commit"    # every switch at once
./migrate.py confirm          # within 5 minutes, or every switch goes back by itself
./migrate.py undo             # after confirming: back to the old config
./migrate.py stage bfd        # then commit and confirm it the same way
./migrate.py stage cull       # before the cutover: block BGP on the peering LAN ports. `uncull` afterwards.
```

`check.py` sends broadcast, unknown unicast and known unicast from every host in every VLAN and counts each copy at
every other host. It fails on a loop, a duplicate or a frame in the wrong VLAN, and reports loss with its longest gap.

Keep `--interval` at 0.25 or more. Faster probes overload cEOS, which then drops frames with nothing wrong.

`backbone.py` counts backbone packets per client frame. `check.py` cannot see a switch copying traffic to every other
switch when the far ends discard it, and `backbone.py` can.

`make up-stand-in` runs the same topology on FRR and Linux bridges. Use it to work on the lab itself without an
Arista image. It proves nothing about EOS.
