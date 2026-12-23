# Nokia SR-OS JSON Schema Samples

Output of the MD-CLI `info json /state` commands the SR-OS driver
(`src/backend/nokia_sros.rs`) runs. `router-interface.json` and
`router-bgp-neighbor.json` are captures from a cr1 router (infrastructure
interfaces only); the `port-*` samples are synthetic but follow the real
shapes. The driver's tests parse these files (all but
`router-bgp-neighbor.json`, which the driver does not query), so a sample
that drifts from what the parser expects fails the build.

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
- **Fields**: see the sample and the parser comment in `parse_interfaces_status` (`src/backend/nokia_sros.rs`).

## Notes

1. **Pagination**: Use `| no-more` pipe to disable pagination in PTY sessions.
2. **Wildcards**: Use `*` to query all items in a list (e.g., `interface *`, `neighbor *`).
3. **JSON Pointer Limitation**: Keys contain colons (e.g., `nokia-state:interface`), so use `val.get("nokia-state:interface")` instead of JSON pointer syntax.
4. **Description**: Interface descriptions, admin-state and MTU are config-only, not available in state.
5. **Trailing prompt**: in a PTY the JSON is followed by the `[/]` context line and the prompt; the driver parses only the first JSON document starting at column 0.
