# Nokia SR-OS JSON Schema Samples

Output of the MD-CLI `info json /state` commands the SR-OS driver
(`src/backend/nokia_sros.rs`) runs. `router-interface.json` and
`router-bgp-neighbor.json` are captures from a cr1 router (infrastructure
interfaces only); the `port-*` samples are synthetic but follow the real
shapes. The driver's tests parse these files, so a sample that drifts from
what the parser expects fails the build.

### Single port
```
info json /state port "1/1/c1/1" | no-more
```
- **File**: `port-single.json` (trimmed; the real output is ~1,000 lines)
- **Shape**: one list entry comes back as its leaves at the top level, each
  key prefixed `nokia-state:`; no `port-id` key.
- **Key fields**: `oper-state`, `port-state`, `type`, `hardware-mac-address`,
  `statistics/*` (64-bit counters are JSON strings), `ethernet/oper-speed`
  (Mb/s).

### LLDP neighbors
```
info json /state port * ethernet lldp | no-more
```
- **File**: `port-ethernet-lldp.json`
- **Shape**: `nokia-state:port[]` → `ethernet/lldp/dest-mac[]` (one per
  `mac-type`) → `remote-system[]`.
- **Key fields**: `system-name` (may be empty; fall back to `chassis-id`),
  `remote-port-id`, `age` (seconds as a string). There is no TTL leaf.

## Commands Used

### Router Interfaces
```
info json /state router interface * | no-more
```
- **File**: `router-interface.json`
- **Top-level key**: `nokia-state:interface` (array)
- **Key fields per interface**:
  - `interface-name` — Interface name (e.g., "system", "lag-core-1-10")
  - `if-index` — Interface index
  - `oper-state` — Operational state ("up", "down")
  - `protocol` — Protocols running on interface (e.g., "ospfv2 mpls rsvp ospfv3")
  - `oper-ip-mtu` — Operational IP MTU
  - `creation-origin` — How interface was created ("manual")
  - `last-oper-change` — Timestamp of last state change
  - `statistics/ip/*` — IP packet/octet counters
  - `ipv4/oper-state` — IPv4 operational state
  - `ipv4/primary/oper-address` — Primary IPv4 address
  - `ipv6/address[]` — IPv6 addresses with state

### BGP Neighbors
```
info json /state router bgp neighbor * | no-more
```
- **File**: `router-bgp-neighbor.json`
- **Top-level key**: `nokia-state:neighbor` (array)
- **Key fields per neighbor**:
  - `ip-address` — Neighbor IP address
  - `statistics/session-state` — Session state ("Established", "Idle", etc.)
  - `statistics/peer-port` — Remote TCP port
  - `statistics/local-port` — Local TCP port (usually 179)
  - `statistics/negotiated-family[]` — Address families (e.g., "VPN-IPv4", "VPN-IPv6")
  - `statistics/peer-identifier` — BGP router ID
  - `statistics/established-transitions` — Number of state transitions
  - `statistics/last-established-time` — Timestamp of last establishment
  - `statistics/hold-time-interval` — Negotiated hold time
  - `statistics/keep-alive-interval` — Negotiated keepalive
  - `statistics/received-paths` — Number of received prefixes
  - `statistics/family-prefix/*` — Per-AFI prefix counts (received, active, sent, etc.)

## Notes

1. **Pagination**: Use `| no-more` pipe to disable pagination in PTY sessions.
2. **Wildcards**: Use `*` to query all items in a list (e.g., `interface *`, `neighbor *`).
3. **JSON Pointer Limitation**: Keys contain colons (e.g., `nokia-state:interface`), so use `val.get("nokia-state:interface")` instead of JSON pointer syntax.
4. **Description**: Interface descriptions, admin-state and MTU are config-only, not available in state.
5. **Trailing prompt**: in a PTY the JSON is followed by the `[/]` context line and the prompt; the driver parses only the first JSON document starting at column 0.
