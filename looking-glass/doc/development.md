## Source Layout

| Path | What |
|---|---|
| `lg-types/` | Wire types shared by every crate: `Command`, `Identity`, `CommandOutput`, RPC and metrics messages |
| `src/` (`looking-glass` lib) | lg-server's core: `service` (the execute pipeline), `startup` (config → `LookingGlass`, refresh loops), `backend/` (device SSH + drivers), `visibility` (per-caller port filtering), `policy`, `ratelimit`, `netbox`, `discovered`, `anomaly`, `metrics/`; plus `grammar` and `format`, which the frontends reuse |
| `lg-server/` | RPC server binary (`rpc_server.rs`) |
| `lg-client/` | RPC client used by the frontends |
| `lg-cli/` | telnet (`telnet.rs`) and SSH (`ssh.rs`) frontends, line editor (`session.rs`), pager, command dispatch |
| `lg-http/` | REST (`rest.rs`) and MCP (`mcp.rs`) frontend, Bearer-token auth (`auth.rs`) |
| `lg-neighborhood-watch/` | ARP/ND/BUM sensor on the route server, polled by lg-server |

## Command Grammar

The CLI command tree is defined declaratively in `config/grammar.yml`. A single tree-walking engine in `src/grammar.rs` uses this file to:

- **Parse** user input into structured `Command` values (with abbreviation support)
- **Generate completions** for Tab and `?` help in the interactive Telnet CLI

`build.rs` validates the grammar at compile time — invalid verbs, resources, or address families cause a build failure with a clear error message.

### Grammar YAML Structure

```yaml
commands:
  show:                              # keyword
    help: Display device information  # shown in ? help
    children:
      interface:
        help: Interface status summary, or one port's detail
        command: { verb: show, resource: interfaces_status }  # leaf → Command
        children:
          status:
            help: Interface status summary (default)
            command: { verb: show, resource: interfaces_status }
          _asn:                      # positional argument slot
            name: "<asn>"            # display name for help
            accepts: asn             # 64496, AS64496
            help: Filter by participant ASN
            command: { verb: show, resource: interfaces_status, filter_asn: "$arg" }
          _port:
            name: "<port>"
            accepts: interface       # Ethernet5/1, 1/1/c1/1
            help: One port's link state and counters
            command: { verb: show, resource: interface_detail, target: "$arg" }
```

Key concepts:
- **`children`**: nested keywords forming the command tree
- **`command`**: a leaf that produces a `Command` struct with `verb`, `resource`, optional `target` and `address_family`
- **`_arg`, `_asn`, `_port`, ...**: argument slots (any child key starting with `_`) that capture a positional token; `target: "$arg"` substitutes it. `accepts: asn | interface` types a slot; with several slots, each needs `accepts` and a token goes to the most specific kind that takes it (so `64496` is an ASN). A token no slot accepts is an error, never silently dropped
- **`builtin`**: for commands handled by the frontend directly (e.g. `help`, `quit`)
- **`optional: true`**: documentation hint that a keyword is optional in the path (e.g. `unicast` in `show bgp ipv6 unicast summary`)

Nodes can have both a `command` (making them a valid endpoint) and `children` (allowing further refinement). For example, `show interface` resolves to `interfaces_status` but also accepts `show interface status`, `show interface 64496` or `show interface Ethernet1`.

## Adding a New Command

### Walkthrough: adding `show route-summary`

#### 1. Add the `Resource` variant

In `lg-types/src/command.rs` (shared by lg-server and the frontends), add the new variant to the `Resource` enum:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    // ... existing variants ...
    RouteSummary,       // ← new
}
```

The `serde(rename_all = "snake_case")` attribute means this variant maps to the string `"route_summary"` in YAML automatically.

#### 2. Mirror the variant in `build.rs`

`build.rs` has its own copy of the enum (build scripts can't import crate types). Add the same variant:

```rust
enum Resource {
    // ... existing variants ...
    RouteSummary,       // ← new
}
```

If you forget this step, `cargo build` fails immediately with a clear error listing all valid resource names.

#### 3. Add the grammar entry in `config/grammar.yml`

Add the new keyword under the `show` command tree:

```yaml
commands:
  show:
    children:
      # ... existing children ...
      route-summary:
        help: IP routing table summary
        command: { verb: show, resource: route_summary }
```

This single YAML stanza gives you:
- **Parsing**: `show route-summary` (and abbreviations like `sh ro`) resolves to the command
- **Tab completion**: pressing Tab after `show r` completes to `route-summary`
- **`?` help**: shows `route-summary    IP routing table summary` in context

For commands that take an argument, use `_arg`:

```yaml
      route-summary:
        help: IP routing table summary
        command: { verb: show, resource: route_summary }
        children:
          _arg:
            name: "<vrf>"
            help: Show routes for a specific VRF
            command: { verb: show, resource: route_summary, target: "$arg" }
```

#### 4. Add platform driver translations

Each backend driver must translate the new resource into platform-native CLI.

**`src/backend/arista_eos.rs`** — add a match arm in `execute()` that runs the CLI and parses it into a `CommandOutput`, e.g. for the command text:

```rust
(Verb::Show, Resource::RouteSummary) => match &command.target {
    Some(vrf) => format!("show ip route vrf {vrf} summary"),
    None => "show ip route summary".to_string(),
},
```

**`src/backend/nokia_sros.rs`** — same pattern:

```rust
(Verb::Show, Resource::RouteSummary) => "show router route-table summary".to_string(),
```

If a driver doesn't support the resource, return an error:

```rust
(Verb::Show, Resource::RouteSummary) => {
    anyhow::bail!("route-summary not supported on SR-OS")
}
```

#### 5. (Optional) Update policy rules

If the new command should be restricted, update your policy file. The default policy allows all `show` commands for authenticated users, so most new `show` resources work without policy changes.

If the new resource is port-scoped (requires ownership checks), add it to `Resource::is_port_scoped()` in `lg-types/src/command.rs`.

#### Summary of files to touch

| File | Change |
|------|--------|
| `lg-types/src/command.rs` | Add `Resource` variant (one line) |
| `build.rs` | Mirror the variant (one line) |
| `config/grammar.yml` | Add keyword + help + command template |
| `src/backend/arista_eos.rs` | Add an `execute()` match arm |
| `src/backend/nokia_sros.rs` | Add an `execute()` match arm |
| `lg-types/src/command.rs` (optional) | Update `is_port_scoped()` if port-scoped |
| `lg-http/src/rest.rs`, `lg-http/src/mcp.rs` (optional) | Expose it as a REST route / MCP tool |
| Policy file (optional) | Add rules if access should be restricted |

No changes are needed to the parser, completion engine or the telnet/SSH frontend: the grammar engine handles all of that, and lg-cli renders any `CommandOutput`.

## Testing

### Unit Tests

```bash
cargo test --workspace
```

### Integration Testing with Containerlab

A containerlab topology is provided for testing against real Arista EOS devices:

```bash
cd test/clab
sudo containerlab deploy -t lg-test.clab.yml
```
