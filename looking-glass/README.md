# Looking Glass

A multi-purpose IXP looking glass with Telnet, SSH, REST and MCP (Model Context Protocol) interfaces, designed for Internet Exchange Point operators. Three static binaries: `lg-server` (device access, NetBox state, routing data from Alice, policy; RPC only), and the frontends `lg-cli` (telnet + SSH) and `lg-http` (REST + MCP), which talk to it over authenticated RPC.

## Features

- **Telnet frontend** (port 23) — unauthenticated public access with IOS-style Tab completion and `?` help
- **SSH frontend** (port 2222) — anonymous via keyboard-interactive, or authenticated via OIDC device flow + SSH certificates, per-ASN port visibility
- **HTTP frontend** (port 8080) — REST API (`/api/v1/*`) + MCP (`/mcp`) on a single port
- **Multi-platform backend** — Arista EOS and Nokia SR-OS via SSH
- **Routing** — routes and BGP sessions of every route server and collector, read from Alice-LG
- **Policy engine** — declarative YAML rules, first-match evaluation
- **Rate limiting** — global and per-device concurrency and sliding windows, per-user sliding window
- **Identity-aware** — per-ASN port access, admin overrides, IP-prefix grouping for anonymous users
- **Declarative grammar** — CLI command tree defined in YAML, validated at compile time

## Quick Start

```bash
# Build (static musl binaries)
cargo build --workspace --release --target x86_64-unknown-linux-musl

# Configure: one file per binary
cp config/lg-server.example.yml /etc/looking-glass/lg-server.yml   # set your devices
cp config/lg-cli.example.yml    /etc/looking-glass/lg-cli.yml
cp config/lg-http.example.yml   /etc/looking-glass/lg-http.yml

# Run (all three share the RPC secret)
export LG_RPC_SECRET=$(openssl rand -hex 32)
BIN=target/x86_64-unknown-linux-musl/release
$BIN/lg-server --config /etc/looking-glass/lg-server.yml &
$BIN/lg-cli    --config /etc/looking-glass/lg-cli.yml &
$BIN/lg-http   --config /etc/looking-glass/lg-http.yml &
```

Default ports: RPC `127.0.0.1:9090`, telnet `:23`, SSH `:2222`, HTTP `:8080`. Production deploys these with Ansible (`ansible/roles/looking_glass`).

## Architecture

```
  lg-cli                          lg-http
┌──────────────────────┐        ┌─────────────────────┐
│ ┌────────┐┌────────┐ │        │     HTTP :8080      │
│ │ Telnet ││  SSH   │ │        │ /api/v1/*     /mcp  │
│ │  :23   ││ :2222  │ │        └──────────┬──────────┘
│ └───┬────┘└───┬────┘ │                   │
│     └────┬────┘      │                   │
│   ┌──────▼──────┐    │                   │
│   │     CLI     │    │                   │
│   │   Grammar   │    │                   │
│   │   Engine    │    │                   │
│   └──────┬──────┘    │                   │
└──────────┼───────────┘                   │
           └───────────┬───────────────────┘
                       │
              ╔════════▼════════╗
              ║  Authenticated  ║
              ║       RPC       ║
              ╚════════╤════════╝
                       │  lg-server
┌───────────┐   ┌──────┼───────────────────────────────────────┐ ┌───────────┐
│           │   │ ┌────▼─────┐                                 │ │   State   │
│  Netbox   ├───▶ │Execution │                                 │ │   Cache   │
│           │   │ │  Core    │                                 │◀┤           │
└───────────┘   │ └────┬─────┘                                 │ └───────────┘
                │      │                                       │
                │ ┌────▼─────┐ ┌────────────────┐              │
                │ │ Policy   ├▶│ Rate Limiter   │              │
                │ │ Engine   │ │ (Requestor)    │              │
                │ └────┬─────┘ └────────────────┘              │
                │      ├────────────────────────────────┐      │
                │ ┌────▼─────┐ ┌────────────────┐ ┌─────▼────┐ │
                │ │ Device   ├▶│ Rate Limiter   │ │  Alice   │ │
                │ │  Pool    │ │ (Device)       │ │  Client  │ │
                │ └────┬─────┘ └────────────────┘ └──────────┘ │
                │      │                                ▲      │
                └──────┼────────────────────────────────┼──────┘
                       │                                │
                   ╱───▼───╲                      ┌─────┴────┐
                   │Devices│                      │ Alice-LG │
                   ╲───────╱                      └──────────┘
                                                        ▲
                                                 ╱──────┴───────╲
                                                 │Route servers,│
                                                 │  collectors  │
                                                 ╲──────────────╱
```

## Commands

All frontends accept the same command set. Commands support IOS-style abbreviations (e.g. `sh int st`); a word that extends a keyword also matches it, so `show interfaces status` works too. An argument after `show interface` or `show optics` is an ASN filter when it parses as one (`64496`, `AS64496`) and a port name otherwise.

The full command set is `help` (or `?`) in the CLI; the grammar is [`config/grammar.yml`](config/grammar.yml).

### Pager (telnet / SSH)

Output that fits on one screen prints inline. Longer output opens a full-screen pager (`less`-style keys: SPACE/b page, j/k line, `/` search, `n`/`N`, `S` wrap/chop, `h` help, `q` quit) that reflows when the window is resized. On quit, the lines you paged through are left in your scrollback. The window size comes from the SSH PTY (and window-change requests) or telnet NAWS; clients that report none (SSH exec, `nc`) are never paged. Implementation: `lg-cli/src/pager.rs`.

## Routing

Routes and BGP sessions come from Alice-LG (`alice:` in `lg-server.yml`, `src/alice.rs`). lg-server asks only for what Alice answers from its in-memory store and keeps no copy, so no looking glass query reaches a route server (design doc 004). `route_servers` names the Alice sources searched by default and compared for parity; `show route <prefix> @<source>` searches another one, such as the collector. Every answer ends with each source's last refresh.

`show route <address>` finds the covering prefixes with the `match=covering` mode of the prefix lookup, which our Alice fork adds. `show health <asn>` adds port, optics, error-counter and MAC checks for the network's own users and admins.

Routing is public in the CLI. Over HTTP it needs a login: REST under `/api/v1/routes/lookup`, `/api/v1/bgp/sessions/…`, `/api/v1/bgp/routes/{asn}` and `/api/v1/health/{asn}`, and the MCP tools `route_lookup`, `bgp_sessions`, `participant_routes` and `participant_health`.

## Access Tiers

Public (anonymous), participant (OIDC `as<ASN>` group: own ports) and administrator (`IX Administrators`: all ports). Routes and sessions are public for every ASN. The public command set is the default policy, `default_public()` in `src/policy.rs`.

## Public NetBox exports

lg-server builds these from its NetBox cache (refreshed every `refresh_interval_secs`, 300 s in production; sites are their own GraphQL lookup inside the same refresh). They are anonymous, `Cache-Control: public, max-age=300`, and return an error (503 from lg-server, 502 at lg-http) until the first NetBox fetch has succeeded, never an empty document.

| Endpoint | What | Consumers |
|---|---|---|
| `/api/v1/participants.json` | IX-F Member Export (`doc/ixp-member-list.schema.json`): IXP-tagged tenants, one connection per peering port their IPs link to (`participant_lag`) | PeeringDB, sflow-rt member/MAC import, portal, MCP `show_participants` |
| `/api/v1/participants-table` | Per-port participant rows (speed, facility, IPs + integer sort keys) | sfmix.org/participants/ (website CI) |
| `/api/v1/sites` | NetBox Sites with a `site_id`: code, site_id, status, facility, street, city, metro, operators, PeeringDB facility, lat/lon | sfmix.org/locations/ (doc 016) |

The legacy `https://lg.sfmix.org/participants.json` and `/participants_table.json` URLs are nginx aliases of the first two. To diff a change against production before deploying: `NETBOX_URL=… NETBOX_TOKEN=… cargo run --example netbox_exports -- <out-dir>`.

## MCP Interface

The MCP (Model Context Protocol) endpoint at `/mcp` allows LLM agents and tools (e.g. Windsurf, Claude Desktop) to query the looking glass programmatically.

### Configuration

In your MCP client, add the server URL:

```json
{
  "mcpServers": {
    "sfmix": {
      "serverUrl": "https://lg.sfmix.org/mcp"
    }
  }
}
```

### Authentication

The MCP endpoint requires authentication. Compliant MCP clients (Windsurf, etc.) handle this automatically:

1. Client connects → server returns `401 Unauthorized` with a `WWW-Authenticate` header
2. Client fetches `/.well-known/oauth-protected-resource` to discover the authorization server
3. Client fetches `/.well-known/oauth-authorization-server` and registers via `POST /oauth/register`
4. Client opens a browser window for the OAuth consent flow (Authentik)
5. After approval, subsequent requests carry `Authorization: Bearer <token>`

No manual token configuration is needed in the MCP config — the client handles the OAuth flow automatically on first connection.

### Anonymous access

The MCP endpoint does not support anonymous access. All requests require a valid token from the OIDC provider. Authentication follows the same tiers as the HTTP REST API (Participant or Administrator).

### Metrics tools

Three tools read history and statistics from the fabric Prometheus. lg-server runs them through `POST /rpc/v1/metrics`, which resolves and authorizes each request (`src/metrics/`). They are enabled by a `metrics:` block in `lg-server.yml`.

The tools and their parameters (`port_metrics`, `link_metrics`, `peer_traffic`; `range`, `points`, `families`) are described in their `#[tool]` descriptions in `lg-http/src/mcp.rs`.

Tenant isolation matches the portal's participant metrics (`participant_metrics`, `_metric_port`, `_port_members`, `_if_counters_queries` in `portal/dashboard/views.py`). Both read the same NetBox `enriched_ports`:

- **Who:** authenticated callers who are either in `IX Administrators` or hold the `as<ASN>` group.
- **What a participant can reach:** only ports built forward from the `enriched_ports` of their own ASN, plus those ports' `member_interfaces`. An interface name is never resolved backwards to an owner.
- **Subinterfaces:**
  - Traffic comes from the subinterface's own counters.
  - Errors and optics come only from NetBox's `member_interfaces`. NetBox leaves that empty for encapsulated subinterfaces that ride another network's port.
  - A parent port is never derived from a subinterface's name.
- **Shared transceivers:**
  - A breakout's sibling lanes are never attributed to another port. Breakouts are recognised from NetBox and from SNMP over the window.
  - Module temperature is shown only for a port that owns the whole transceiver.
- **Refusals:** every refusal reads `"<device> <interface> is not one of your ports"`, so it never reveals whether an interface exists or who owns it.
- **Admins:** IX Administrators may also query infrastructure ports.
- **Link far ends:** the far end must pass the same check. Non-admins are not shown LLDP neighbour names.
- **Peer traffic:** the same series the portal uses, `sflow_ixp_peering_bps{src_asn|dst_asn="<own ASN>"}`.

Known limitation, shared with the portal: ownership is NetBox's *current* assignment. A port reassigned within the last 30 days exposes the previous tenant's history on it to the new owner.

The `metrics:` block's fields and defaults are `MetricsConfig` in `src/config.rs`.

## Documentation

- **[Operations Guide](doc/operations.md)** — configuration pointers, authentication, policy engine, deployment
- **[Development Guide](doc/development.md)** — adding commands, testing

## License

BSD-2-Clause
