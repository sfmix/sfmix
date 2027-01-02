# 004 — Multi-Purpose Looking Glass Service

Status: implemented. Routing data and health checks are in production (see [Rollout](#rollout)). `looking-glass/README.md` documents what is built.

## Overview

An open-source looking glass for IXPs, generally applicable and deployed for SFMIX. It is the one place to ask about the exchange's operational state: routes and BGP sessions, ports, optics, MAC and neighbor tables, LAN events and metrics.

1. **SSH/Telnet CLI** — interactive text interface for network debugging
2. **REST and MCP (Model Context Protocol)** — access for programs and LLM agents
3. **Device backend** — rate-limited, policy-controlled interaction with network devices
4. **Routing backend** — routes and sessions from every route server and the collector, read from Alice
5. **Identity-aware access control** — unauthenticated public queries and authenticated per-ASN views via built-in OIDC device authorization flow (Authentik)

### Goals

- **All-inclusive**: port, LAN and routing questions are answered in the same place, and can be combined in one answer
- **Open source and general-purpose**: usable by any IXP, not hard-coded to SFMIX
- **Compact and portable**: statically-linked Rust binaries, minimal resource footprint, suitable for deployment on embedded/router platforms
- **Centralized**: primary deployment model is a single central instance reaching all devices over the management network
- **Platform-flexible**: device interaction via textual CLI (SSH/NETCONF), not vendor-specific APIs; route-server platforms are Alice's job
- **Defense in depth**: policy engine controls what commands reach devices, per-user and per-role
- **Minimal load**: rate limits protect network gear from query floods, and routing queries never reach a route server
- **Two access tiers**: public (unauthenticated) and participant (authenticated by ASN)

### Non-Goals

- Integrate route-server platforms directly, or replace Alice's web UI for browsing a RIB
- AS path search, which Alice does not support
- Full-table downloads (the daily snapshots, [doc 017](017-route-server-snapshots.md)) and route history
- Full network automation / config push (read-only queries only)
- Replace Grafana/Prometheus for time-series monitoring

## User Stories

"Route servers" means `rs-linux` and `rs-openbsd` in the SFMIX context. The collector is asked for by name.

**Anyone (no login)**

| # | Story | Done when |
|---|---|---|
| R1 | As a network operator, I want to look up an address or prefix, to see who announces it at SFMIX. | `show route 192.0.2.77` finds the covering prefixes, most specific first, with peer, AS path, next hop, RPKI state and source. "No route" is stated, with the sources that were searched. |
| R2 | As any user, I want to know how old an answer is, so I don't debug against stale data. | Every routing answer shows each source's last refresh, and says so when a source is missing or failed to refresh. |
| R3 | As any user, I want BGP communities shown in words, so I don't have to decode numbers. | `show route <prefix> detail` prints each known SFMIX community by its meaning, with the number as an aside ("Do not announce to AS64497 (0:64497)"). Unknown communities print as numbers. Dumps and machine output stay numeric. |
| R4 | As any user, I want other operators' communities explained too, so I can read routes that carry them. | The community names take entries for other ASNs' published communities, and route output uses them the same way. |

**Participant**

| # | Story | Done when |
|---|---|---|
| R5 | As a participant, I want to know why my prefix is not accepted, to fix it without a ticket. | `show bgp routes <asn> filtered` lists each rejected prefix with the reason in words ("RPKI Invalid route"), per route server. |
| R6 | As a participant, I want to check that both route servers treat me the same, so losing one doesn't cut me off. | `show bgp sessions <asn>` flags a session that is up on one and down on the other, and received counts that disagree. |
| R7 | As a participant, I want one health check for my connection, to tell a port problem from a BGP problem. | `show health <asn>` combines port state, errors, light levels, learned MACs, LAN events, sessions and filtered routes, and lists problems first. |

**SFMIX operator**

| # | Story | Done when |
|---|---|---|
| R8 | As an operator, I want to see every session that is down or differs between route servers, to check a maintenance. | `show bgp sessions down` and `show bgp sessions mismatch` cover all participants. |
| R9 | As an operator, I want lookups to add no load on the route servers, so a busy looking glass can't hurt them. | No looking glass command makes Alice query a route server. |

**LLM agent (MCP, always logged in)**

| # | Story | Done when |
|---|---|---|
| R10 | As a participant's agent, I want routing and port data behind one login, to diagnose a problem in one conversation. | Tools `route_lookup`, `bgp_sessions`, `participant_routes` and `participant_health` return compact text with totals, and never a full table. |

## Existing Infrastructure

| Component            | Current State                                                           |
|----------------------|-------------------------------------------------------------------------|
| `lg.sfmix.org`       | The looking glass, plus bgplg + bgplgd on the OpenBSD route collector   |
| `alice.sfmix.org`    | Alice LG: reads both route servers and the collectors, web route browser |
| Peering switches     | Arista EOS (DCS-7280SR series), eAPI enabled                            |
| Transit/core routers | Nokia SR-OS                                                             |
| Management routers   | VyOS (OOB mgmt routers + management edge gateways like `edge-gw.sfo02`) |
| SSO                  | Authentik at `login.sfmix.org`, PeeringDB federation, `as{ASN}` groups  |

Alice already integrates every route-server platform we run (BIRD, OpenBGPD), so it is the looking glass's only source of routing data. Peering switches and core routers are queried directly.

## Components

```
telnet / ssh ──► lg-cli ──┐                      ┌── SSH ────► switches, routers
                          ├─ RPC ──► lg-server ──┤
REST / MCP ────► lg-http ─┘     policy, limits,  └── HTTPS ──► Alice ──► birdwatcher, bgplgd
                                rendering                      store
```

Architecture, command set and access tiers as built: `looking-glass/README.md`.

### 1. Frontend Interfaces

#### 1a. Telnet Server (Public, Unauthenticated)

Classic IXP looking glass experience. Binds on port 23 (or configurable). Presents a simple text menu or accepts direct commands. No authentication — all queries are restricted to the public command set.

Command set: `looking-glass/config/grammar.yml`.

Routes and BGP sessions are visible to everyone, for every ASN.

Core/infrastructure ports (uplinks, fabric links, router-facing ports) are always visible to all users. Participant-facing ports are restricted to the owning ASN unless the user is an admin.

#### 1b. SSH Server (Authenticated)

Binds on port 2222 (or configurable). The looking glass is its own SSH Certificate Authority and OIDC client, using the **OIDC device authorization flow** (RFC 8628): see §7 below.

IX Administrators (`IX Administrators` group) get unrestricted read-only access to all show commands.

#### 1c. REST and MCP Interfaces

`lg-http` exposes the looking glass to programs: REST under `/api/v1/`, and an MCP server that lets LLM agents (e.g. pi, Codex, claude, etc.) query IXP state.

MCP always needs a login, and so do the REST routing endpoints. Alice is closed to crawlers, and an open routing API here would be the way around that. Anyone who wants routes in bulk should be using the snapshots (doc 017).

Transport, authentication and tools: `looking-glass/README.md` (MCP Interface).

### 2. Command Router

Central dispatcher that:
1. Receives a parsed command + caller identity (anonymous, or authenticated with ASN list + groups)
2. Consults the **policy engine** to determine if the command is allowed for this caller
3. If allowed, submits the command to the **rate limiter** of the backend that answers it
4. Returns the result (or a rejection/rate-limit message)

Commands are represented as structured objects, not raw CLI strings. This prevents injection and allows policy evaluation before any device interaction.

```
Command {
    verb: "show",
    resource: "interface",
    target: "Ethernet3/1",
    device: "switch01.sfo02.sfmix.org",  // optional, can be inferred
    address_family: "ipv4",              // optional
    caller: Identity { anonymous: false, asns: [64500], groups: ["as64500"], email: "user@example.com" },
}
```

### 3. Policy Engine

A declarative policy system that maps `(command, identity) → allow | deny`.

Policy rules are defined in a configuration file (YAML or TOML). The engine is evaluated top-to-bottom, first match wins.

Rules: `looking-glass/config/policies.example.yml`.

| Data | Who | Why |
|---|---|---|
| Sessions, routes and filtered routes, any ASN | Everyone | Public in Alice, which removes hidden neighbors |
| Participant ports, optics, and their part of `show health` | The ASN's own users, and admins | Others get only the public parts of `show health` |

An ASN filter on a port command asks for that network's ports, so it requires ownership. An ASN filter on a routing command does not. The exemption covers routing resources only, and tests cover both directions.

### 4. Rate Limiter

Protects each backend from excessive queries. Devices and routing have separate limiters, so route lookups can't use up the budget for device commands. At most 4 Alice queries run at once.

Limits: `rate_limits` in `looking-glass/config/lg-server.example.yml`.

### 5. Device Backend

Manages connections to network devices and translates structured commands into platform-specific CLI.

#### Design Principles

- **Textual interface**: all device interaction is via SSH CLI (not vendor APIs), making it easy to add new platforms
- **Connection pooling**: maintain a small pool of persistent SSH sessions per device to avoid connection overhead
- **Read-only**: the backend never sends configuration commands; this is enforced both in the policy engine and at the device backend level (e.g. privilege level restrictions, read-only user accounts on devices)
- **Timeout**: all device commands have a hard timeout (e.g. 30s) to prevent hung sessions

#### Platform Drivers

Each platform driver translates structured `Command` objects into the platform's native CLI syntax and parses the text output into structured data (where feasible).

**Arista EOS driver:**
- Connect via SSH (or optionally eAPI JSON-RPC for structured output)
- Commands like `show interfaces status`, `show ip bgp summary`, `show mac address-table`, etc.
- Use a read-only user account (e.g. `looking-glass` with `privilege 1` or a role restricting to `show` commands)

**Nokia SR-OS driver:**
- Connect via SSH
- Classic CLI or MD-CLI depending on device configuration
- Commands like `show port`, `show router bgp summary`, `show service sap-using`, etc.
- Read-only user profile

**Generic driver (future):**
- Pluggable driver interface for other platforms (Juniper, Cisco, etc.)
- Contributed by the community or other IXPs

Command translation: `looking-glass/src/backend/arista_eos.rs`, `looking-glass/src/backend/nokia_sros.rs`.

### 6. Routing Backend (Alice)

lg-server has one Alice client (`src/alice.rs`, configured by `alice: { url, route_servers }`) and no clients for individual route-server platforms. `route_servers` are searched by default and compared for parity; another source, such as the collector, is searched by name (`show route <prefix> @looking_glass`).

#### Queries

- **Only what Alice answers from its store or config**: `/lookup/prefix`, `/lookup/neighbors`, `/routeservers/<id>/neighbors`, `/routeservers` and `/config`. The per-neighbor `/routes/*` endpoints, including "not exported", query a route server live and are never used (R9); the client refuses any other path, and a test with a stand-in Alice checks every request the commands make. While Alice's store is loading after a restart, its neighbors endpoint also falls back to a live query, so lg-server first reads the neighbor store's status (`/lookup/neighbors` without a filter matches no neighbor and returns just that) and skips a source that is not loaded.
- **Covering prefixes**: Alice's lookup compares strings, so an address inside an announced /24 finds nothing. Trying every length from lg-server would be up to 33 scans of the store (129 for IPv6). Alice gets a "covering" mode on `/lookup/prefix` instead, one scan, on our fork and offered upstream.
- **Routes of an ASN**: `/lookup/prefix?q=AS<n>&asns=<n>&sources=<rs>`. `asns` is needed because `q` also matches neighbor descriptions. Alice returns pages of 250; the answer shows the total and one page. Alice still builds the whole answer to count each community for its filter list: a `sources` filter disables its result-size cutoff, and a full table is ~160k routes with ~38 communities each. Our fork makes that count allocation-free (`jof/lookup-filter-allocs`), which took AS6939 on `rs-linux` from 13–19 s to about 3 s, inside lg-server's 10 s timeout.
- **Platform differences end in the client**: "up" is `up` on BIRD and `established` on OpenBGPD. OpenBGPD reports 0 accepted routes through Alice, so its accepted count is received minus filtered.
- **Parity** between route servers (R6, R8) compares session state and received counts, with the tolerances the portal uses (`_compute_rs_parity`).
- **Names** for communities and reject reasons come from Alice's `/config`, so they are maintained in one place. So do the communities that carry each RPKI state. A route often carries a reject code both as a standard and as a large community; each reason is shown once.

#### Caching

Routing data is cached once, in Alice. lg-server keeps none of it.

Alice holds every route and neighbor of every source in memory, refreshed every 5 minutes. That store is its search index and the source of the snapshots, so it can't be turned off without losing both. Alice also caches per-neighbor responses for 5 minutes, which keeps people browsing its UI off the route servers.

A second cache in lg-server would save little. Measured 2027-01-01 from outside SFMIX, with about 613,000 routes in the store:

| Query | Time | Size |
|---|---|---|
| Sessions of one ASN | 0.02 s | 6 KB |
| Exact prefix | 0.23 s | 3 KB |
| One ASN's routes on one route server | 0.13 s | 35–65 KB |
| One ASN's routes on all sources (9,154, first 250 returned) | 0.34 s | 276 KB |
| Communities and reject reasons | 0.04 s | 6 KB |

Routes can be 5 minutes old, and up to about 10 on `rs-linux`, where birdwatcher caches `birdc` output for 5 minutes as well. Every answer therefore shows its refresh time (R2). If Alice is down, routing commands fail with a clear error and everything else keeps working.

### 7. Authentication

#### Built-in SSH CA + OIDC Device Authorization Flow

The looking glass is its own SSH Certificate Authority and OIDC client. No external tools (opkssh, etc.) are required on the client side — users need only a standard SSH client.

**First-time authentication flow:**
1. User connects: `ssh -A lg.sfmix.org` (agent forwarding recommended)
2. Anonymous session starts with public-tier access
3. User types `login`
4. LG initiates OIDC device authorization flow (RFC 8628) with Authentik
5. LG displays verification URL (`https://login.sfmix.org/application/o/device/`) and user code
6. User opens URL in browser, enters code, authenticates via PeeringDB or GitHub
7. LG polls Authentik token endpoint until approval or timeout
8. LG verifies the ID token JWT signature against Authentik's JWKS
9. LG extracts claims: `email`, `groups` (including `as{ASN}` from PeeringDB federation)
10. LG generates an ephemeral Ed25519 keypair and signs an SSH user certificate:
    - Embeds `email` and `groups` (comma-separated) as certificate extensions
    - Principal: `looking-glass`
    - Lifetime: 12 hours
    - Signed by LG's CA key
11. If SSH agent is forwarded: injects the key+certificate into the user's agent with a 12-hour lifetime constraint
12. Session identity is upgraded to authenticated

**Subsequent connections (within 12 hours):**
1. User connects: `ssh -A lg.sfmix.org`
2. SSH client offers the certificate from the agent
3. LG verifies certificate signature against its own CA key and checks validity period
4. LG extracts identity from certificate extensions
5. Session starts immediately with authenticated access — no browser interaction needed

**Telnet login:**
The `login` command is also available on telnet. It performs the same OIDC device flow but cannot inject certificates (no SSH agent). Authentication is session-only.

Authentik provider: `terraform/authentik/providers.tf`.

**CA key management:**
- CA private key stored at `/etc/looking-glass/ca_ed25519_key`
- Generated once, deployed via Ansible Vault
- Public key fingerprint logged at startup for verification

MCP bearer-token auth: `looking-glass/README.md` (MCP Interface).

## Technology Choices

| Decision        | Choice                         | Rationale                                                                                                                                      |
|-----------------|--------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------|
| **Language**    | Rust                           | Performance, safety, good async ecosystem (tokio), strong SSH libraries, single static binary. Consistent with btest-rs precedent in the repo. |
| **Linking**     | Static (musl)                  | `x86_64-unknown-linux-musl` target for fully static binary with zero runtime dependencies. Runs on any Linux (VyOS, Debian, Alpine, etc.).     |
| **SSH library** | `russh`                        | Mature async SSH server and client implementation for Rust                                                                                     |
| **Telnet**      | `tokio::net::TcpListener`      | Simple line-oriented protocol, no library needed                                                                                               |
| **MCP**         | `rmcp` or hand-rolled SSE      | MCP SDK for Rust, or simple JSON-RPC over SSE                                                                                                  |
| **Config**      | `serde` + YAML                 | Standard Rust config parsing                                                                                                                   |
| **Deployment**  | Single static binary + systemd | `scp` binary to mgmt router, drop config, enable service. Ansible role for automation.                                                         |

### Binary Size Budget

Target: **< 10 MB** stripped static binary. Rust with musl + LTO + `opt-level = "s"` + `strip = true` should achieve this comfortably. This is important since the binary will live on management routers which may have limited disk.

Workspace layout: `looking-glass/Cargo.toml`.

## Deployment (SFMIX-specific)

### Central Instance (`lg.sfmix.org`)

The primary user-facing instance. Configured with all devices across all sites,
reached over the site-spanning management network.

Hosts, ports and roles: `ansible/inventory/servers.yml`, `ansible/inventory/group_vars/looking_glass_rust.yml`.

It runs on its own VM, `lg-web.sfmix.org` ([design doc 009](009-looking-glass-public-service-split.md)),
whose nginx (role `looking_glass_web`) serves lg-http at the root of `lg.sfmix.org`.
It needs management-network reachability to all device management IPs, and HTTPS to
`alice.sfmix.org`. Alice's nginx exempts lg-web's addresses from Anubis and the
per-IP rate limit (`ixp_admin_source_subnets`).

### Coexistence with bgplg

The OpenBSD route collector has no public address. nginx on lg-web proxies its bgplg and
bgplgd at `/cgi-bin/bgplg` and `/api/…` over the management network. They serve the summary
page on `lg.sfmix.org` and existing users of those URLs. Looking glass commands read the
collector's routes through Alice, like those of the route servers.

### Device Accounts

Create read-only `looking-glass` user accounts on all devices:

**Arista EOS:**
```
username looking-glass privilege 1 role network-operator secret ...
```

**Nokia SR-OS:**
```
configure system security user-params local-user user "looking-glass" access console ssh
configure system security user-params local-user user "looking-glass" console member ["default"]
```

Device credentials are managed via Ansible Vault and deployed to
`/etc/looking-glass/device_key` on the LG host(s).

Build: `looking-glass/README.md` (Quick Start).

## Security Considerations

- **No configuration writes**: the device backend categorically rejects any command that is not a `show` / read-only command, independent of policy
- **Read-only device accounts**: defense in depth — even if the LG software has a bug, the device account cannot modify configuration
- **Rate limiting at multiple levels**: prevents both accidental and malicious query floods
- **Route servers out of reach**: routing queries stop at Alice's store, so no looking glass user can put load on a route server
- **Command injection prevention**: commands are structured objects, not raw strings passed to a shell
- **OIDC token validation**: tokens are validated against `login.sfmix.org` JWKS, not just decoded
- **Telnet has no write access by design**: the unauthenticated tier has the most restrictive policy
- **SSH host key pinning**: the LG presents a stable host key; users can verify it
- **Secrets management**: device credentials and OIDC client secrets loaded from environment variables or Ansible Vault, never in the config file

## Rollout

The device backend, all frontends and authentication are in production. Routing and health checks ship in phases, each useful on its own:

1. **Lookups (R1–R3, R9).** The covering lookup in Alice, then the client, limiter, policy and `show route`. Check: results match the Alice UI on each source for an IPv4 and an IPv6 prefix, and birdwatcher and bgplgd see no extra requests.
2. **Participant self-service (R5, R6, R8).** `show bgp routes`, reject reasons, `show bgp sessions` with parity, and its `down` and `mismatch` views. Check: parity agrees with the portal for every participant.
3. **MCP and REST (R10).** `route_lookup`, `bgp_sessions`, `participant_routes` and their REST endpoints.
4. **Health (R7).** `show health` and `participant_health`.
5. **One consumer path.** The portal reads sessions and parity from the looking glass, and drops `alice_client.py` and its own parity code. Its public pages call without a user, so it needs a service identity and its own rate limit first.
6. **Other operators' communities (R4).** Names for other ASNs' published communities, added as they are curated. Needs no code beyond R3.

Phases 1–4 are in production (2027-01-01), with Alice running our fork's `jof/sfmix`, which carries the covering mode and the community-count fix, each on its own branch for an upstream PR. Checked live over the CLI: covering lookups for an IPv4 and an IPv6 address on both route servers, `show bgp sessions` with its `down` and `mismatch` views, filtered routes with reject reasons, `show bgp routes 6939` (a full table) on both route servers, and the anonymous view of `show health`. The REST endpoints refuse callers without a login. Still to check: parity against the portal for every participant, REST and MCP with a login, and birdwatcher and bgplgd request rates.

Tests use synthetic participants in Alice's response format.

## Open Questions

- [ ] Should REST route lookups work without a login? The design says no, to keep crawlers out. Saying yes would let anyone script lookups, within the rate limits.
- [ ] Should quarantine VLAN sessions be shown? They are public in Alice, and useful during turn-up. The design shows them in `show bgp sessions <asn>` and leaves them out of parity.
- [ ] Should birdwatcher's 5-minute TTL be lower, so `rs-linux` data is never older than one Alice refresh? It adds work on rs-linux, so measure memory first.
- [ ] Should we support a web UI as well, or are SSH, REST and MCP sufficient?
- [ ] Should the LG binary also serve as a health-check endpoint for monitoring?
