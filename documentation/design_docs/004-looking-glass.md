# 004 — Multi-Purpose Looking Glass Service

Status: implemented. Config format, project layout and MCP transport have changed since; `looking-glass/README.md` is current.

## Overview

A new open-source looking glass service for IXPs, designed to be generally applicable but deployed for SFMIX. Augments the existing OpenBSD bgplg/bgplgd BGP looking glass at `lg.sfmix.org` with additional query interfaces beyond BGP route lookups:

1. **SSH/Telnet CLI** — interactive text interface for network debugging
2. **MCP (Model Context Protocol) interface** — LLM agent access to IXP state
3. **Device backend** — rate-limited, policy-controlled interaction with network devices
4. **Identity-aware access control** — unauthenticated public queries and authenticated per-ASN views via built-in OIDC device authorization flow (Authentik)

### Goals

- **Open source and general-purpose**: usable by any IXP, not hard-coded to SFMIX
- **Compact and portable**: single statically-linked Rust binary, minimal resource footprint, suitable for deployment on embedded/router platforms
- **Centralized**: primary deployment model is a single central instance reaching all devices over the management network
- **Platform-flexible**: device interaction via textual CLI (SSH/NETCONF), not vendor-specific APIs
- **Defense in depth**: policy engine controls what commands reach devices, per-user and per-role
- **Minimal device load**: global rate limiter prevents query floods from overwhelming network gear
- **Two access tiers**: public (unauthenticated) and participant (authenticated by ASN)

### Non-Goals

- Replace Alice LG / route server looking glass (those cover BGP RIB browsing)
- Full network automation / config push (read-only queries only)
- Replace Grafana/Prometheus for time-series monitoring

## Existing Infrastructure

| Component            | Current State                                                           |
|----------------------|-------------------------------------------------------------------------|
| `lg.sfmix.org`       | OpenBSD bgplg + bgplgd (BGP route viewer, ping, traceroute)             |
| `alice.sfmix.org`    | Alice LG route browser (birdwatcher backend on route servers)           |
| Peering switches     | Arista EOS (DCS-7280SR series), eAPI enabled                            |
| Transit/core routers | Nokia SR-OS                                                             |
| Management routers   | VyOS (OOB mgmt routers + management edge gateways like `edge-gw.sfo02`) |
| SSO                  | Authentik at `login.sfmix.org`, PeeringDB federation, `as{ASN}` groups  |

The existing bgplg provides BGP route lookups, ping, and traceroute — and will continue to do so. The new looking glass complements both bgplg and Alice LG by providing operational queries against the peering switches and core routers that neither covers today — interface stats, MAC tables, ARP/ND tables, LLDP, VXLAN state, etc.

## Components

Architecture, command set and access tiers as built: `looking-glass/README.md`.

### 1. Frontend Interfaces

#### 1a. Telnet Server (Public, Unauthenticated)

Classic IXP looking glass experience. Binds on port 23 (or configurable). Presents a simple text menu or accepts direct commands. No authentication — all queries are restricted to the public command set.

Command set: `looking-glass/config/grammar.yml`.

Core/infrastructure ports (uplinks, fabric links, router-facing ports) are always visible to all users. Participant-facing ports are restricted to the owning ASN unless the user is an admin.

#### 1b. SSH Server (Authenticated)

Binds on port 2222 (or configurable). The looking glass is its own SSH Certificate Authority and OIDC client, using the **OIDC device authorization flow** (RFC 8628): see §6 below.

IX Administrators (`IX Administrators` group) get unrestricted read-only access to all show commands.

#### 1c. MCP Interface (LLM Agent Access)

Exposes the looking glass as an MCP server, enabling LLM agents (e.g. Claude, Cursor, custom tools) to query IXP state programmatically.

Transport, authentication and tools: `looking-glass/README.md` (MCP Interface).

### 2. Command Router

Central dispatcher that:
1. Receives a parsed command + caller identity (anonymous, or authenticated with ASN list + groups)
2. Consults the **policy engine** to determine if the command is allowed for this caller
3. If allowed, submits the command to the **rate limiter** queue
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

### 4. Rate Limiter

Protects network devices from excessive queries.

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

### 6. Authentication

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

**Deployment target** — originally `alice.sfmix.org`, where lg-ng ran next to
Alice-LG from 2026-03 until the split in [design doc 009](009-looking-glass-public-service-split.md).
It now lives on its own VM, `lg-web.sfmix.org`, whose nginx (role
`looking_glass_web`) serves lg-http at the root of `lg.sfmix.org` and proxies the
legacy bgplg/bgplgd paths to the OpenBSD route collector over the management
network. The main requirement is unchanged: management-network reachability to
all device management IPs.

### Coexistence with bgplg

The existing OpenBSD bgplg at `lg.sfmix.org` continues to serve BGP route
lookups, ping, and traceroute. The new looking glass runs alongside it,
providing the additional device-query interfaces (interface stats, MAC/ARP/ND
tables, LLDP, etc.) that bgplg does not cover.

Since design doc 009 the OpenBSD collector has no public address: its bgplg
and bgplgd answer on the management network (`mgmt.lg.sfmix.org`, plain HTTP)
and are reached by the outside world only through the `lg.sfmix.org` nginx
front door, at the same `/cgi-bin/bgplg` and `/api/…` paths as before. lg-ng has
no OpenBGPD driver yet, so that proxy is what keeps the collector's routes
visible; a native bgplgd backend in lg-server is the intended replacement.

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
- **Command injection prevention**: commands are structured objects, not raw strings passed to a shell
- **OIDC token validation**: tokens are validated against `login.sfmix.org` JWKS, not just decoded
- **Telnet has no write access by design**: the unauthenticated tier has the most restrictive policy
- **SSH host key pinning**: the LG presents a stable host key; users can verify it
- **Secrets management**: device credentials and OIDC client secrets loaded from environment variables or Ansible Vault, never in the config file

## Open Questions

- [x] ~~**Central instance deployment target**~~ — `alice.sfmix.org` (Linux), since moved to `lg-web.sfmix.org` (design doc 009)
- [ ] Should we support a web UI as well, or is SSH + MCP sufficient? (A simple web UI could be added later as another frontend)
- [ ] Should the ping/traceroute commands execute from the LG host or from the network devices?
- [x] ~~What is the preferred opkssh deployment model?~~ — Built-in: LG is its own SSH CA and OIDC client, no external tools needed
- [ ] Should we expose sflow/netflow data through the LG, or keep that exclusively in Grafana?
- [ ] Should participant port mapping be real-time from NetBox, or a periodically-generated snapshot?
- [ ] Should the LG binary also serve as a health-check endpoint for monitoring?
