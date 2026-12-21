# 003 - login.sfmix.org: Authentik SSO Platform

## Overview

Deploy [Authentik](https://goauthentik.io/) as the centralized SSO/identity platform for SFMIX at `login.sfmix.org`. Two distinct authentication audiences:

1. **SFMIX Administrators** — staff who manage SFMIX infrastructure (NetBox, Grafana, etc.)
2. **IX Participants** — network operators who authenticate via PeeringDB federated login, identified by their ASN

## Infrastructure

| Item              | Value                       |
|-------------------|-----------------------------|
| **Hostname**      | `login.sfmix.org`           |
| **VM ID**         | 105                         |
| **Hypervisor**    | `pve01.scl04.sfmix.org`     |
| **OS**            | Debian Trixie (13)          |
| **Ansible group** | `login`                     |
| **Ansible role**  | `authentik`                 |
| **Playbook**      | `deploy_login.playbook.yml` |

### Networking

- **IPv4:** `192.33.255.71` (VLAN 110 — Public Site-spanning Access LAN)
- **IPv6:** `2620:11a:b000:110::71`
- **Gateway:** `192.33.255.65` / `2620:11a:b000:110::1`
- **DNS:** `login.sfmix.org` A/AAAA records
- **Subnet:** `192.33.255.64/27` / `2620:11a:b000:110::/64`

## Architecture

```
                    ┌─────────────────────────────────┐
                    │        login.sfmix.org          │
                    │                                 │
  HTTPS :443 ──────▶  nginx (TLS termination)        │
                    │    │                            │
                    │    ▼                            │
                    │  Authentik Server (:9000)       │
                    │  Authentik Worker               │
                    │  PostgreSQL 16                  │
                    │  Redis                          │
                    │                                 │
                    │  (all via docker-compose)       │
                    └─────────────────────────────────┘
```

### Components (docker-compose)

- **authentik server** — Web UI + API (port 9000/9443)
- **authentik worker** — Background tasks, outpost management
- **postgresql 16-alpine** — Authentik database
- **pgbouncer** (edoburu/pgbouncer) — transaction-mode pool between authentik and Postgres (see Load Protection)
- **redis alpine** — Cache/message broker
- **nginx** — TLS termination, reverse proxy to authentik (host-level, not containerized)

## Authentication Flows

### Flow 1: SFMIX Administrator Login

**Purpose:** SFMIX staff authenticate to manage infrastructure services
(Grafana, NetBox, etc.). Access requires membership in the `IX Administrators`
group.

#### Group Model

| Group               | Purpose                                          | How assigned                                      |
|---------------------|--------------------------------------------------|---------------------------------------------------|
| `IX Administrators` | IX operators — access to Grafana and admin tools | Automatically via GitHub or PeeringDB (see below) |
| `authentik Admins`  | Authentik platform superusers                    | Manually assigned (subset of IX Admins)           |

Not all IX Administrators are authentik Admins. `authentik Admins` is manually
assigned to users who need to manage the Authentik platform itself.

#### Two Paths to IX Administrator

There are two ways a user can become an IX Administrator:

**Path 1: GitHub team membership**

Users who are members of the `sfmix/ix-administrators` team on GitHub are
automatically added to the `IX Administrators` group on first login.

| Parameter         | Value                                                   |
|-------------------|---------------------------------------------------------|
| Client ID         | `Ov23liaNukEQ6zEzsem9`                                  |
| Callback URL      | `https://login.sfmix.org/source/oauth/callback/github/` |
| Additional Scopes | `read:org` (for team membership check)                  |
| Provider type     | `github` (built-in)                                     |

The user property mapping (`GitHub Admin User Mapping`) fetches `/user/teams`
from the GitHub API using the OAuth token. If the user is a member of
`sfmix/ix-administrators`, the mapping returns `IX Administrators` in the
`groups` list.

**Path 2: PeeringDB AS12276 admin**

Users who are administrators of AS12276 (SFMIX) on PeeringDB are automatically
added to the `IX Administrators` group on first login. This allows SFMIX
operators who may not have GitHub accounts to gain admin access.

The PeeringDB user property mapping (`PeeringDB User Mapping`) checks the
`networks` claim. If any network has `asn == 12276`, the mapping adds
`IX Administrators` to the user's groups (in addition to the per-ASN groups
like `as12276`).

#### User Identity Canonicalization

Both sources use `email_link` matching mode, so someone who signs in through
both GitHub and PeeringDB with the same email address is one Authentik user,
with the groups from both. Once a source is linked, it is matched by its own
ID, and PeeringDB keeps ownership of the email of an account linked to both.

#### Usernames

A participant's username is their email. IX Administrators and IX Volunteers
choose a short username instead, which every application receives as
`preferred_username`:

1. The source mapping keeps a username that was already chosen. If the person
   has a role and none yet, it leaves the username out.
2. The source flow sees the missing username and asks for one. It must be 2 to
   31 characters (`a-z`, `0-9`, `-`, `_`, starting with a letter) and not taken
   or reserved. The database enforces uniqueness as well.
3. The choice is saved as the Authentik username. Only an administrator can
   change it, and it stays if the person loses the role.

The flows, prompt and rules are in `terraform/authentik/usernames.tf`.

#### Session Duration

All login stages set to **8 hours**. This limits how long a session persists
before requiring re-authentication.

#### Group Sync on Every Login

Both sources use our own flows, `sfmix-source-authentication` and
`sfmix-source-enrollment` (`terraform/authentik/usernames.tf`), instead of
Authentik's `default-source-*` flows. Each one is: username prompt (only if
needed), user write, login. Because the authentication flow writes too, on
every returning login (not just first enrollment):

1. The source's user property mapping is re-evaluated against the fresh
   OAuth token / OIDC claims.
2. The user's group memberships are updated to match the mapping output.
3. If a user is removed from the GitHub `ix-administrators` team, they
   lose `IX Administrators` on next login.
4. If a user loses PeeringDB admin access to AS12276, same applies.

The `never_create` mode ensures the authentication flow only updates existing
users and cannot accidentally create new ones.

Combined with the 8-hour session duration, group membership is re-evaluated
at least every 8 hours.

#### Downstream Applications (OIDC Providers)

##### Grafana (`grafana.sfmix.org`) — DONE

Authentik OIDC provider with `default-provider-authorization-implicit-consent`
flow (no user prompt). Grafana uses Generic OAuth with env vars.

| Parameter    | Value                                              |
|--------------|----------------------------------------------------|
| Client ID    | `grafana`                                          |
| Redirect URI | `https://grafana.sfmix.org/login/generic_oauth`    |
| Scopes       | `openid profile email groups`                      |
| Auth URL     | `https://login.sfmix.org/application/o/authorize/` |
| Token URL    | `https://login.sfmix.org/application/o/token/`     |
| Userinfo URL | `https://login.sfmix.org/application/o/userinfo/`  |

**Role mapping** (via `GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH`):
- `IX Administrators` + `authentik Admins` → `GrafanaAdmin`
- `IX Administrators` only → `Admin`
- No matching group → empty string (denied by `role_attribute_strict`)

**Defense in depth (two layers of access control):**

1. **Authentik layer:** An `ExpressionPolicy` (`Grafana: Require Admin Group`)
   bound to the Grafana application checks:
   ```python
   return ak_is_group_member(request.user, name="IX Administrators")
   ```
   Non-members are denied at the Authentik authorization step, before any
   redirect to Grafana occurs.

2. **Grafana layer:** `GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true`
   independently denies login if the `groups` OIDC claim doesn't include
   `IX Administrators`. This ensures Grafana enforces its own access control
   even if the Authentik policy is misconfigured or removed.

The `groups` OIDC scope is served by a custom `ScopeMapping`
(`SFMIX: OpenID 'groups'`) that returns all Authentik group memberships in
the token claims.

##### IXP Participant Portal (`portal.sfmix.org`) — DONE

Authentik OIDC provider with `default-provider-authorization-implicit-consent` flow.

| Parameter    | Value                                     |
|--------------|-------------------------------------------|
| Client ID    | `portal`                                  |
| Redirect URI | `https://portal.sfmix.org/oidc/callback/` |
| Scopes       | `openid profile email groups`             |

##### Future downstream apps
- NetBox (`netbox.sfmix.org`) — has OIDC/SAML support
- LibreNMS (`librenms.sfmix.org`)
- Any future admin tools

**Authorization summary:**
- `IX Administrators` → access to downstream admin apps (Grafana, etc.)
- `authentik Admins` → additionally can manage Authentik configuration

### Flow 2: IX Participant Login (PeeringDB Federation)

**Purpose:** IX participants authenticate using their PeeringDB identity, associated with their ASN(s). This enables self-service access to participant-facing tools.

**Method:** PeeringDB OIDC via Authentik's built-in `openidconnect` source type.

PeeringDB supports full OIDC with discovery at
`https://auth.peeringdb.com/.well-known/openid-configuration`.
Using the native `openidconnect` provider type with OIDC well-known URL means
no custom Python code — only DB-stored property mappings for ASN logic.

> **Note:** `authorization_code_auth_method` must be `post_body` (not `basic_auth`)
> because PeeringDB's token endpoint requires `client_secret_post`.

**PeeringDB OAuth2 Configuration:**

| Parameter            | Value                                                         |
|----------------------|---------------------------------------------------------------|
| Authorization URL    | `https://auth.peeringdb.com/oauth2/authorize/`                |
| Access Token URL     | `https://auth.peeringdb.com/oauth2/token/`                    |
| Profile/Userinfo URL | `https://auth.peeringdb.com/oauth2/userinfo/`                 |
| OIDC Well-Known URL  | `https://auth.peeringdb.com/.well-known/openid-configuration` |
| JWKS URL             | `https://auth.peeringdb.com/oauth2/.well-known/jwks.json`     |
| Scopes               | `openid profile email networks` (openid added by OIDC type)   |
| Additional Scopes    | `networks`                                                    |
| Client type          | Confidential                                                  |
| Grant type           | Authorization code                                            |
| Auth method          | `post_body` (`client_secret_post`)                            |
| Redirect URI         | `https://login.sfmix.org/source/oauth/callback/peeringdb/`    |

**PeeringDB profile response** (with `networks` scope):
```json
{
  "id": 3,
  "name": "Example User",
  "given_name": "Example",
  "family_name": "User",
  "email": "user@example.com",
  "verified_user": true,
  "verified_email": true,
  "networks": [
    {
      "perms": 15,
      "asn": 64500,
      "name": "Example Network",
      "id": 12345
    }
  ]
}
```

**User identity model:**

One Authentik user per PeeringDB identity (not per ASN). Username is the
user's email address (role holders choose one, see "Usernames" above). All administered ASNs become group memberships.

**Authentik configuration details:**

- Source `user_path_template`: `users` (creates internal users, not external)
- `SFMIX Source Enrollment Write` stage: `user_type=internal`

**Property mappings (two custom `OAuthSourcePropertyMapping` objects):**

1. **PeeringDB User Mapping** — Username is email, attributes store full
   PeeringDB profile including all administered networks. Simplified here; the
   live version is in `terraform/authentik/property_mappings.tf`.

   ```python
   pdb_name = info.get("name", "")
   pdb_email = info.get("email", "")
   pdb_sub = info.get("sub", str(info.get("id", "")))
   networks = info.get("networks", [])

   return {
       "username": pdb_email,
       "name": pdb_name,
       "email": pdb_email,
       "attributes": {
           "peeringdb_id": pdb_sub,
           "peeringdb_name": pdb_name,
           "peeringdb_networks": [
               {"asn": n["asn"], "name": n["name"]}
               for n in networks if "asn" in n
           ],
       },
   }
   ```

2. **PeeringDB ASN Group Mapping** — Creates an Authentik group for each ASN
   the PeeringDB user administers (e.g. `as12276`, `as63055`).

   ```python
   networks = info.get("networks", [])
   result = []
   for n in networks:
       asn = n.get("asn")
       if asn:
           result.append("as" + str(asn))
   return result
   ```

**Group sync on login:** Authentik's `GroupUpdateStage` performs a full sync
on each login: it removes all PeeringDB-sourced groups from the user, then
re-adds only the groups returned by the current property mapping. If a user
loses admin access to a network on PeeringDB, they are automatically removed
from the corresponding ASN group on next login. Groups from other sources
(e.g. `authentik Admins`) are unaffected.

**Future:** Cross-reference ASN groups with SFMIX participant list from NetBox
to restrict enrollment to actual IX participants.

**Downstream applications for participants:**
- IXP Participant Portal (`portal.sfmix.org`) — DONE
- Per-ASN traffic statistics via a dedicated lightweight app (server-side
  PromQL queries against Prometheus, rendered charts only — no direct
  Grafana/Prometheus access for participants, to prevent query manipulation)
- Looking glass (authenticated views)

**Authorization:**
- Participants see only resources related to their own ASN(s)
- Grafana remains admin-only (authentik Admins group)

## Deployment Steps

### Phase 1: VM Bootstrap & Network — DONE

1. [x] VM 105 running on `pve01.scl04.sfmix.org`
2. [x] Public IPs: `192.33.255.71` / `2620:11a:b000:110::71`
3. [x] DNS: `login.sfmix.org` A + AAAA records
4. [x] SSH access verified
5. [x] Base `sfmix_server` role applied (users, firewall, Docker, sysctl)

### Phase 2: Authentik Deployment — DONE

1. [x] Secrets vault-encrypted in `group_vars/login.yml`
2. [x] Nginx TLS termination with Let's Encrypt (certbot, auto-renew)
3. [x] Deployed via `ansible-playbook deploy_login.playbook.yml`
4. [x] Admin user bootstrapped via `ak create_recovery_key`
5. [x] Brand domain set to `login.sfmix.org` via API

### Phase 3: PeeringDB Participant Federation — DONE

1. [x] OAuth2 app registered at PeeringDB under SFMIX org (id 340)
   - Client ID: `1yl8JKUEMKL6JQ8sYRwiVUzi4CsjoBUUCzXei84K`
   - Client type: Confidential, Authorization code grant
   - Redirect URI: `https://login.sfmix.org/source/oauth/callback/peeringdb/`
2. [x] PeeringDB configured as OAuth Source in Authentik
   - Provider type: `openidconnect` (native OIDC with discovery URL)
   - Auth method: `post_body` (`client_secret_post`)
   - Additional scopes: `networks` (OIDC type adds `openid profile email`)
   - OIDC well-known: `https://auth.peeringdb.com/.well-known/openid-configuration`
   - Source promoted to login page identification stage
   - `group_matching_mode`: `name_link` (changed from `identifier` — the old value caused `IntegrityError` when PeeringDB and GitHub both tried to create the `IX Administrators` group)
3. [x] Custom property mappings created for ASN user/group mapping
4. [x] End-to-end PeeringDB login flow tested and working
5. [x] OIDC provider created for IXP Participant Portal (`portal.sfmix.org`)

### Phase 4: Admin SSO — DONE

1. [x] GitHub OAuth App created under sfmix org
   - Client ID: `Ov23liaNukEQ6zEzsem9`
   - Callback URL: `https://login.sfmix.org/source/oauth/callback/github/`
2. [x] GitHub configured as OAuth Source in Authentik
   - Provider type: `github` (built-in)
   - Additional scopes: `read:org`
   - `group_matching_mode`: `name_link` (links to existing `authentik Admins`)
3. [x] GitHub team `sfmix/ix-administrators` maps to `IX Administrators` group
4. [x] PeeringDB AS12276 admin maps to `IX Administrators` group
5. [x] Session duration set to 8 hours (forces re-evaluation of group membership)
6. [x] Group sync on every login via `UserWriteStage` in auth flow
7. [x] Both login flows tested end-to-end
8. [x] Grafana OIDC provider created, access restricted to IX Administrators
9. [ ] Create OIDC/SAML providers for remaining admin apps (NetBox, LibreNMS, etc.)

### Phase 5: Infrastructure as Code (Terraform) — DONE

1. [x] Terraform project at `terraform/authentik/` with `goauthentik/authentik` provider
2. [x] All managed resources defined in HCL (groups, sources, providers, applications, policies, property mappings)
3. [x] Declarative `import` blocks in `imports.tf` — no persistent state file needed
4. [x] Stateless workflow: each operator runs `terraform init && terraform apply` from scratch
5. [x] Secrets passed via `TF_VAR_*` environment variables (never committed)
6. [x] ASN groups deliberately excluded from Terraform — auto-created by PeeringDB enrollment
7. [x] README with step-by-step setup guide for new operators

## Security Considerations

- All secrets (DB password, secret key, SMTP credentials, OAuth client secrets) stored in Ansible Vault
- Terraform secrets passed via `TF_VAR_*` environment variables — never committed to git
- Terraform state is ephemeral (gitignored); import blocks handle resource mapping
- TLS required — no plain HTTP (redirect 80→443)
- Authentik admin interface restricted to `ixp_admin_source_subnets` via nginx or Authentik policy
- PeeringDB source: only `verified_user: true` accounts should be allowed to enroll
- Rate limiting on login endpoints
- TOTP/WebAuthn MFA encouraged for admin accounts
- Error reporting to authentik's hosted Sentry is off (`AUTHENTIK_ERROR_REPORTING__ENABLED=false`, 2026-11-30). When it was on, visitors' browsers also sent reports to it.
- No Docker outpost integration: the worker has no `docker.sock`, and the auto-discovered "Local Docker connection" (whose monitor task had failed every 15 minutes since it lost the socket) was deleted 2026-11-30. Discovery recreates it only if the socket comes back.

### Load Protection: nginx Limits and PgBouncer

authentik 2026.x opens one Postgres connection per in-flight request, and
neither `AUTHENTIK_WEB__WORKERS` nor `__THREADS` bounds that. It also keeps
working a request after the client hangs up. So the number of requests in
flight, not the request rate, is what uses up Postgres connections. A bot
that opens many requests and abandons them makes Postgres refuse everyone
with `FATAL: sorry, too many clients already`, and logins fail with 500s.
That happened on 2026-09-21 (a login-chain walker), 2026-11-10, 2026-11-24
and 2026-11-30. The last one was a vulnerability scanner sending about
1,000 requests in a minute by bare IP, and abandoning 707 of them.

There are two layers of protection, both in `ansible/roles/authentik`:

1. **nginx per-client limits** (`templates/authentik-limits.conf.j2`,
   values in `defaults/main.yml`). These cap concurrent requests per IP and
   per /24 (or /48), and the request rate on the login endpoints and on
   everything else. Our own subnets are exempt. `/static/` and `/media/` are
   keyed out of every zone. That carve-out is what keeps the per-IP cap of 40
   safe: a cold-cache load of the login page makes 93 requests, 89 of them
   static, with 84 in flight at once. Real logged-in sessions peaked at 11–12
   concurrent non-static requests over a 7-day sample, while bots reached
   16–176.
2. **PgBouncer**, in transaction mode. ORM traffic goes through it, so a
   request holds a server connection only for the length of a transaction.
   Requests beyond the pool (20 + 5 reserve) wait in PgBouncer instead of
   failing. authentik's own `USE_POOL` is hard-disabled upstream in 2026.x
   (goauthentik/authentik#14320), so it is not an option. With
   `USE_PGBOUNCER` and `postgresql.direct.host`, authentik sends everything
   that needs one stable backend straight to Postgres: the task broker's
   LISTEN and advisory locks, the channel layer's LISTEN, and the LDAP and
   outgoing-sync locks. `CONN_MAX_AGE=0`, because Django under ASGI must not
   keep persistent connections.

**Validation (2026-11-30).**

- **Static carve-out:** cold page loads driven over Chrome DevTools in a
  throwaway, cache-disabled profile, from a non-exempt IPv6 source, had 84
  requests in flight and got no 429s. 100 parallel HTTP/2 requests for a
  static asset all returned 200, while 100 parallel requests to
  `/-/health/live/` got 40 × 200 and 60 × 429, right at the cap.
- **PgBouncer:** tested on a throwaway local 2026.8.6 stack with 300
  concurrent DB-backed requests (logged-in API calls plus fresh flow starts).
  Straight to Postgres: 69 × 500, 76 `too many clients`, and backends pinned
  at the 200 ceiling. Through PgBouncer: 300 × 200, with Postgres peaking at
  28 backends. A full login through the flow executor and 142 worker tasks
  also completed cleanly through the pool.

**Rollout (2026-11-30).** nginx limits deployed first (reload only). PgBouncer
deployed at 09:31Z, after a `pg_dump` to `/root/pre-pgbouncer/` on login.
Recreating the server and worker took login down for about 46 s, and
Postgres itself was not restarted. Afterwards, ORM traffic went through the
pool with 4 backends. The broker's LISTEN and advisory-lock connections and
the channel layer's LISTEN went direct, as designed. Worker tasks completed,
and cold loads of the login page and of the portal's OIDC authorize path
rendered normally.

**Rollback.** Revert the pgbouncer commit and re-run
`deploy_login.playbook.yml`. That recreates the server and worker pointing
straight at Postgres again. No data migrates.

### Session Revocation and Incident Response

Authentik OSS does not support OIDC backchannel logout. Revoking access in
Authentik does **not** immediately terminate active sessions in downstream
apps (Grafana, etc.). The gap is bounded by the downstream app's session
lifetime.

**To revoke a compromised or malicious administrator:**

1. **Deactivate user and kill Authentik sessions** (immediate):
   ```bash
   sudo docker compose -f /opt/authentik/docker-compose.yml exec server ak shell -c "
   from authentik.core.models import User, AuthenticatedSession
   user = User.objects.get(username='user@example.com')
   user.is_active = False
   user.save()
   deleted = AuthenticatedSession.objects.filter(user=user).delete()
   for g in user.ak_groups.all():
       g.users.remove(user)
   print(f'{user.username}: deactivated, sessions killed, removed from all groups')
   "
   ```
   This prevents new OIDC tokens from being issued and kills the SSO session.

2. **Revoke upstream access** (prevents re-enrollment):
   - Remove from GitHub `sfmix/ix-administrators` team
   - Revoke PeeringDB admin access to AS12276 if applicable

3. **Kill downstream sessions** (closes the backchannel gap):
   - **Grafana:** Delete user from Grafana SQLite DB or use admin API
   - **Other apps:** Restart containers or clear session stores as needed

4. **Nuclear option** (invalidates ALL sessions for an app):
   - Rotate the OIDC client secret for the affected application
   - Redeploy via Ansible to update the downstream app's config
   - All users of that app must re-authenticate

**Known limitation:** Between steps 1 and 3, the user may still have an
active downstream session. The 8-hour session duration bounds this window.
To reduce it further in the future, consider shorter Grafana session
lifetimes or implementing token refresh with short-lived access tokens.

## Network Issue: VXLAN MTU / MSS Clamping

During deployment, Docker image pulls from `ghcr.io` failed with TLS handshake
timeouts. Root cause: asymmetric routing through a VXLAN tunnel (MTU 1400) on
`br110` between `edge-gw.sfo02` and `edge-gw.fmt01`.

- Outbound traffic from VM exits via Nokia transit at sfo02 (`eth4.1402`)
- Return traffic arrives at fmt01, crosses `vxlan110` (MTU 1400) to reach sfo02
- Packets >1400 bytes silently dropped at L2 bridge (no ICMP frag-needed)

**Fix:** TCP MSS clamping on `br110` at both edge-gws (persisted in VyOS config):
```
set interfaces bridge br110 ip adjust-mss 1360
set interfaces bridge br110 ipv6 adjust-mss 1340
```

## Open Questions

- [ ] Should admin login also support PeeringDB (some admins may have PeeringDB accounts)?
- [ ] Which SMTP relay to use? (`smtp.gmail.com` is in the current config — is there a dedicated relay?)
- [ ] Should we integrate with Teleport as well, or keep them separate?
- [ ] Should enrollment be restricted to ASNs that are actual SFMIX participants?
