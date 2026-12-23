## Command Grammar

The CLI command tree is `config/grammar.yml`; its header comment documents the node and command fields. `src/grammar.rs` parses input and generates Tab/`?` completions from it, and `build.rs` validates it at compile time.

Nodes can have both a `command` (making them a valid endpoint) and `children` (allowing further refinement). For example, `show interface` resolves to `interfaces_status` but also accepts `show interface status`, `show interface 64496` or `show interface Ethernet1`.

## Adding a New Command

### Walkthrough: adding `show route-summary`

#### 1. Add the `Resource` variant

In `lg-types/src/command.rs` (shared by lg-server and the frontends), add the new variant to the `Resource` enum:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

**`src/backend/arista_eos.rs`** — add a match arm in `execute()` that runs the CLI and parses it into a `CommandOutput`; the existing arms are the pattern.

**`src/backend/nokia_sros.rs`** — same pattern.

A driver that doesn't support the resource needs no change: its catch-all arm returns an "unsupported command" error.

#### 5. (Optional) Update policy rules

If the new command should be restricted, update your policy file. The default policy allows all `show` commands for authenticated users, so most new `show` resources work without policy changes.

If the new resource is port-scoped (requires ownership checks), add it to `Resource::is_port_scoped()` in `lg-types/src/command.rs`.

To expose it over REST or MCP, add a route in `lg-http/src/rest.rs` or a tool in `lg-http/src/mcp.rs`.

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
