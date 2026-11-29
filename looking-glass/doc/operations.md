# Operations Guide

Setup, configuration, deployment, and authentication for the looking glass.

## Configuration Reference

Each binary has its own YAML file:

| Binary | File | Example |
|---|---|---|
| `lg-server` | `/etc/looking-glass/lg-server.yml` | [`config/lg-server.example.yml`](../config/lg-server.example.yml) |
| `lg-cli` (telnet + SSH) | `/etc/looking-glass/lg-cli.yml` | [`config/lg-cli.example.yml`](../config/lg-cli.example.yml) |
| `lg-http` (REST + MCP) | `/etc/looking-glass/lg-http.yml` | [`config/lg-http.example.yml`](../config/lg-http.example.yml) |

The frontends hold no device or NetBox state; they reach lg-server at `rpc_url` with the shared secret from `rpc_secret_env` (default `LG_RPC_SECRET`). The rest of this section is `lg-server.yml`.

### `service` (required)

```yaml
service:
  name: "SFMIX Looking Glass"     # Display name shown in banners
```

### `rpc` (required)

```yaml
rpc:
  bind: "127.0.0.1:9090"          # default: 127.0.0.1:9090
  secret_env: "LG_RPC_SECRET"     # default: LG_RPC_SECRET; lg-server refuses to start if unset or empty
```

### `auth` (optional)

lg-server reads only `admin_group` from this block; lg-cli (login, SSH certificates) and lg-http (Bearer tokens) use the rest.

```yaml
auth:
  oidc:
    issuer: "https://login.sfmix.org/application/o/looking-glass/"
    client_id: "looking-glass"
    scopes: ["openid", "profile", "email", "groups"]
    group_prefix: "as"               # default: "as" — prefix for ASN group names
    admin_group: "IX Administrators"  # default: "IX Administrators"
```

The `group_prefix` determines how ASN ownership is extracted from OIDC group claims. With `group_prefix: "as"`, a group named `as64500` grants the user ownership of AS64500.

### `devices` (required)

```yaml
devices:
  - name: "switch01.sfo02.sfmix.org"
    platform: arista_eos          # arista_eos | nokia_sros
    host: "switch01.sfo02.sfmix.org"
    port: 22                      # default: 22
    username: "looking-glass"
    auth_method: ssh_key          # default: ssh_key (ssh_key | password)
    ssh_key: "/etc/looking-glass/device_key"  # path to private key
    host_key_fingerprint: "SHA256:..."  # optional — pin device host key
```

**`host_key_fingerprint`**: If set, the looking glass verifies the device's SSH host key fingerprint matches this value on every connection. Format is `SHA256:base64...` as output by `ssh-keygen -lf /path/to/key`. If omitted, all host keys are accepted (TOFU model).

Get a device's fingerprint:
```bash
ssh-keygen -lf <(ssh-keyscan -t ed25519 switch01.sfo02.sfmix.org 2>/dev/null)
```

### `rate_limits` (optional)

```yaml
rate_limits:
  global:
    max_concurrent: 10       # max commands in flight across all devices (default: 10)
    commands_per_minute: 60  # (reserved for future use)
  per_device:
    max_concurrent: 2        # max concurrent SSH sessions per device (default: 2)
    commands_per_minute: 20  # (reserved for future use)
  per_user:
    commands_per_minute: 10  # sliding window per user/IP-prefix (default: 10)
```

#### Rate Limit Keys

Rate limiting is identity-aware. The key used for per-user CPM depends on the user's authentication state:

| State | Key | Example |
|-------|-----|---------|
| Authenticated (SSH cert, MCP headers) | Email address | `alice@example.com` |
| Anonymous IPv4 | /24 prefix | `net:192.0.2.0/24` |
| Anonymous IPv6 | /56 prefix | `net:2001:db8:abcd:ab00::/56` |

This prevents users from rotating IPs within the same allocation to bypass limits.

### `participants` (optional)

Maps ASNs to their physical ports and BGP sessions for per-ASN access control.

```yaml
participants:
  source: file
  file: "/etc/looking-glass/participants.yml"
```

#### Participants File Format

```yaml
# /etc/looking-glass/participants.yml
participants:
  - asn: 64500
    name: "Example Networks"
    ports:
      - device: "switch01.sfo02"
        interface: "Ethernet3/1"
    sessions:
      - device: "switch01.sfo02"
        neighbor: "192.0.2.1"
        neighbor_v6: "2001:db8::1"

  - asn: 64501
    name: "Another Peer"
    ports:
      - device: "switch01.sfo02"
        interface: "Ethernet3/2"
      - device: "switch02.fmt01"
        interface: "Ethernet3/5"
    sessions:
      - device: "switch01.sfo02"
        neighbor: "192.0.2.2"
```

### `policies` (optional)

```yaml
policies:
  file: "/etc/looking-glass/policies.yml"
```

If omitted, a sensible default policy is used. See [Policy Engine](#policy-engine) below.

## Authentication

### SSH (lg-cli)

Anonymous users connect without credentials (keyboard-interactive is accepted with no prompts). The `login` command runs the OIDC device flow; on success lg-cli signs a short-lived certificate with its `ca_key` and adds it to the user's forwarded SSH agent. Later connections present that certificate:

- **key id** — the user's email
- **principals** — their OIDC groups (e.g. `as64500`, `IX Administrators`)

Groups prefixed with `group_prefix` (default `as`) are ASN ownership claims; `admin_group` (default `IX Administrators`) grants full access. Plain public keys never authenticate.

```bash
ssh-keygen -t ed25519 -f /etc/looking-glass/ssh_host_ed25519_key -N ""   # host key
ssh-keygen -t ed25519 -f /etc/looking-glass/ca_ed25519_key -N ""         # certificate CA
```

### REST and MCP (lg-http)

Requests carry an OIDC access token as `Authorization: Bearer <jwt>`, verified against the issuer's JWKS. REST without a token is anonymous; MCP requires one and answers 401 with OAuth discovery metadata (see the README's MCP section). Anonymous callers are rate limited by `X-Forwarded-For` / `X-Real-IP` prefix.

## Policy Engine

The policy engine uses first-match evaluation on a list of rules. Each rule has optional match criteria and an allow list of command patterns.

### Default Policy

When no policy file is configured, the built-in default policy provides:

1. **Authenticated users**: all `show`, `ping`, `traceroute` commands (port ownership enforced separately)
2. **Public users**: broad show access, ping, traceroute (participant port queries blocked by ownership check)
3. **Default deny**: anything not matched is denied

### Custom Policy File

```yaml
# /etc/looking-glass/policies.yml
policies:
  - name: "admin-full-access"
    match:
      groups: ["IX Administrators"]
    allow:
      - "show *"
      - "ping *"
      - "traceroute *"

  - name: "authenticated"
    match:
      authenticated: true
    allow:
      - "show *"
      - "ping *"
      - "traceroute *"

  - name: "public-read-only"
    match:
      authenticated: false
    allow:
      - "show interfaces status"
      - "show interface *"
      - "show optics"
      - "show optics *"
      - "show ip bgp summary"
      - "show bgp *"
      - "show lldp neighbors"
      - "show arp"
      - "show ipv6 neighbors"
      - "show participants"
      - "ping *"
      - "traceroute *"

  - name: "default-deny"
    deny: true
```

Rules support trailing `*` wildcards. Match criteria:

- **`groups`**: user must be a member of at least one listed group
- **`authenticated`**: `true` or `false` — match on authentication state
- No `match` block: matches everything (use for default-deny)

## Deployment

### Central Instance

The central instance runs on a Linux server with management network access to all devices across all sites. Suitable for `lg.sfmix.org`.

```yaml
# All devices, all sites
devices:
  - name: "switch01.sfo02.sfmix.org"
    # ...
  - name: "switch02.fmt01.sfmix.org"
    # ...
  - name: "cr1.sjc01.transit.sfmix.org"
    # ...
```

### systemd Services

One unit per binary, all reading the RPC secret from an environment file (production: `ansible/roles/looking_glass`):

```ini
# /etc/systemd/system/lg-server.service (lg-cli / lg-http are the same shape)
[Unit]
Description=Looking glass RPC backend
After=network-online.target

[Service]
EnvironmentFile=/etc/looking-glass/looking-glass.env
ExecStart=/usr/local/bin/lg-server --config /etc/looking-glass/lg-server.yml
Restart=on-failure
RestartSec=5
User=looking-glass
Group=looking-glass

[Install]
WantedBy=multi-user.target
```

lg-cli needs `AmbientCapabilities=CAP_NET_BIND_SERVICE` to bind port 23 without running as root. lg-cli and lg-http wait up to two minutes for lg-server's RPC listener at startup.

### Build

```bash
# Release build (static musl binaries; target hosts have old glibc)
cargo build --workspace --release --target x86_64-unknown-linux-musl
ls -lh target/x86_64-unknown-linux-musl/release/{lg-server,lg-cli,lg-http}
```

The release profile optimizes for size (`opt-level = "s"`, LTO, strip, single codegen unit).

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `RUST_LOG` | Logging level filter (default: `info`). Set to `debug` for verbose output. |
| `LG_RPC_SECRET` | Shared RPC secret (name configurable via `rpc.secret_env` / `rpc_secret_env`). |
| `LG_NETBOX_TOKEN` | NetBox API token for lg-server (name set by `participants.token_env`). |

```bash
RUST_LOG=debug lg-server --config lg-server.yml
```
