# Operations Guide

Setup, configuration, deployment, and authentication for the looking glass.

## Configuration Reference

Each binary has its own YAML file:

| Binary | File | Example |
|---|---|---|
| `lg-server` | `/etc/looking-glass/lg-server.yml` | [`config/lg-server.example.yml`](../config/lg-server.example.yml) |
| `lg-cli` (telnet + SSH) | `/etc/looking-glass/lg-cli.yml` | [`config/lg-cli.example.yml`](../config/lg-cli.example.yml) |
| `lg-http` (REST + MCP) | `/etc/looking-glass/lg-http.yml` | [`config/lg-http.example.yml`](../config/lg-http.example.yml) |

The frontends hold no device or NetBox state; they reach lg-server at `rpc_url` with the shared secret from `rpc_secret_env` (default `LG_RPC_SECRET`).

The commented examples are the configuration reference. Every field and default of `lg-server.yml` is in `src/config.rs` (including `metrics:` and `devices[].command_timeout_secs`, which the example omits); the participants file format is [`config/participants.example.yml`](../config/participants.example.yml).

Per-user rate-limit keys (email when authenticated, the /24 or /56 prefix when anonymous) are in `src/ratelimit.rs`. This prevents users from rotating IPs within the same allocation to bypass limits.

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

The built-in default policy (used when no `policies.file` is configured) is `default_public()` in `src/policy.rs`; a custom policy file looks like [`config/policies.example.yml`](../config/policies.example.yml). Patterns match the command strings built by `command_to_match_string` in `src/policy.rs`.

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

One unit per binary, all reading the RPC secret from an environment file. The units are in `ansible/roles/looking_glass/tasks/main.yml`.

lg-server needs `LimitMEMLOCK=infinity`: device SSH locks memory, and without an unlimited memlock rlimit lg-server fails to establish device connections. lg-cli needs `AmbientCapabilities=CAP_NET_BIND_SERVICE` to bind port 23 without running as root. lg-cli and lg-http wait up to two minutes for lg-server's RPC listener at startup.
