# SFMIX Participant Portal

Django-based participant dashboard for SFMIX IX users. Authenticates via Authentik SSO (OIDC) at `login.sfmix.org`, using PeeringDB-sourced ASN group memberships to control which networks a user can view.

See it in action at [portal.sfmix.org](https://portal.sfmix.org/)

## Architecture

- **Host:** `portal.sfmix.org` (Ansible group `ixp_portal`)
- **Runtime:** Django + Gunicorn in Docker, port 8000, behind Nginx with Let's Encrypt TLS
- **Auth:** `mozilla-django-oidc` → Authentik OIDC at `login.sfmix.org`
- **Data:** NetBox API with proactive in-process cache (background thread per Gunicorn worker, 4-hour refresh cycle with exponential backoff on failure)
- **Monitoring:** Prometheus metrics at `/metrics/` (restricted to trusted networks), admin health dashboard at `/admin/netbox-status/`
- **ASN gating:** Authentik groups like `as64500` (sourced from PeeringDB federation) are extracted from the OIDC `groups` claim and stored in the Django session. Each user sees only their own networks.
- **Operator pages:** `/admin/circuits/` (design doc 020) is open to IX Administrators and IX Volunteers; its access policy lives in `circuits/policy.py`. Other `/admin/` pages are IX Administrators only. Every operator page is listed once in `dashboard/adminnav.py`, which drives the Admin menu, the `/admin/` index, and the breadcrumbs and section tabs above each page (e.g. Circuits › Shared risk, Failure model, Route files); add new pages there. A test fails if an `/admin/` page is missing from it.
- **Install dir:** `/opt/ixp_portal/`

## Authentik Setup

Create an OIDC provider + application in Authentik for the portal:

| Parameter          | Value                                             |
|--------------------|---------------------------------------------------|
| Client ID          | `portal`                                          |
| Client type        | Confidential                                      |
| Redirect URI       | `https://portal.sfmix.org/oidc/callback/`         |
| Scopes             | `openid profile email groups`                     |
| Authorization flow | `default-provider-authorization-implicit-consent` |

The `groups` scope must use the existing `SFMIX: OpenID 'groups'` ScopeMapping (same one Grafana uses).

Set the resulting client secret as `OIDC_RP_CLIENT_SECRET` in the portal's environment.

## Local Development

For working on the pages, run with **fixtures + a dev login** — no real OIDC,
no backend services, fully populated pages, offline:

```bash
cd portal
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate

LG_USE_FIXTURES=true python manage.py runserver
# open http://localhost:8000/login/ → "Dev login (bypass SSO)" → pick a persona
```

> Note: auth is OIDC-only and admin/ASN gating reads session keys (not Django's
> `is_superuser`), so `createsuperuser` does **not** let you log in or see admin
> pages locally. Use the dev login instead.

### How it works (and how to extend it)

- **Dev login** (`dashboard/devauth.py`): a `DEBUG`-only `/dev/login/` route that
  logs in a throwaway user and seeds the same session keys the real OIDC backend
  writes (`oidc_asns`, `oidc_is_ix_admin`, …). Personas: **admin** (IX admin, no
  networks), **admin_member** (IX admin *and* network admin for AS64496 & AS64497),
  **member** (AS64496, no admin), **public** (no networks) — to exercise every
  gating path. Custom: `?admin=1&asns=64496,64497`.
- **Auto-login** (mirror prod from the first request): set `DEV_AUTOLOGIN` to a
  persona key (or a spec like `admin,64496,64497`) and the dev server comes up
  already logged in, no click-through:
  ```bash
  DEV_AUTOLOGIN=admin_member LG_USE_FIXTURES=true python manage.py runserver
  ```
  Leave it unset to test the real login/logout flow.
- **Fixtures** (`dashboard/devmock/`): when `LG_USE_FIXTURES=true`, the Looking
  Glass / Alice client `_get` is patched to read JSON fixtures, one file per API
  endpoint. The data is **synthetic placeholder content only — never real
  participants** (doc-range ASNs/IPs, fake org names). To add a field, a new
  endpoint/method, a param variant, or a whole new data source, follow the four
  recipes in [`dashboard/devmock/fixtures/README.md`](dashboard/devmock/fixtures/README.md).
- **Both are hard-gated on `DEBUG`** (`LG_USE_FIXTURES`/`DEV_LOGIN_ENABLED` AND
  with `DEBUG` in `settings.py`), so they can never activate in production even
  if the env var is set.

To run against **live data** instead, omit `LG_USE_FIXTURES` and set real OIDC +
`IXP_LOOKING_GLASS_URL` (see below). The dev login still works for the session
seed; live endpoints need a real OIDC `id_token`.

### Quickstart with real OIDC + superuser (legacy)

```bash
python manage.py migrate
python manage.py runserver
```

### CSS / Tailwind

Tailwind CSS is compiled at build time (no CDN). The committed `static/css/tailwind.css` is
what whitenoise serves. After adding new Tailwind utility classes to any template, regenerate it:

```bash
cd portal
bash scripts/build-css.sh
```

The script downloads the Tailwind CLI v4.3.0 binary to `/tmp` on first run (cached for subsequent
runs) and emits a minified CSS file. Commit the updated `static/css/tailwind.css`. The Docker
image build (`docker-compose up --build`) also regenerates it automatically.

### Internationalization (i18n)

The portal uses Django's native i18n (LTR string translation). Supported languages are
configured in `LANGUAGES` (`ixp_portal/settings.py`): English (default), Spanish (`es`), German
(`de`), plus two novelty locales — Pirate (`en-pirate`) and Gen Z (`en-genz`). The active
language is resolved per request by `LocaleMiddleware`: the `django_language` cookie (set by the
in-nav language picker) → session → `Accept-Language` header → English.

Workflow after adding/changing user-facing strings:

```bash
cd portal
# Mark strings: {% translate %}/{% blocktranslate %} in templates, gettext()/ngettext() in Python.
python manage.py makemessages -l es -l de   # update locale/<lang>/LC_MESSAGES/django.po
# ...edit the .po files to add translations...
python manage.py compilemessages            # build the .mo files (needs the `gettext` package)
```

Only the `.po` catalogs are committed; the compiled `.mo` files are gitignored and rebuilt by
`compilemessages` (the Docker image build does this automatically). Run `compilemessages` once
locally so `runserver` renders the non-English locales.

**Adding a custom / novelty locale** (how `en-pirate` and `en-genz` were added). Django only
ships locale metadata for real languages, so a made-up code needs three things:

1. **Register metadata in `LANG_INFO`** (in `ixp_portal/settings.py`, before `LANGUAGES`) so the
   picker's `get_language_info()` doesn't `KeyError`: an entry with `bidi`, `code`, `name`,
   `name_local`.
2. **Add the code to `LANGUAGES`.** English-based variants use `en-<variant>` codes; Django maps
   the code to a locale directory via `to_locale()` (e.g. `en-pirate` → `locale/en_Pirate/`).
3. **Create + translate + compile the catalog:** `python manage.py makemessages -l en_Pirate`
   (use the *locale-dir* name with the `-l` flag), translate the `.po`, then `compilemessages`.

⚠️ **Gotcha:** for an unknown locale, `makemessages` writes a placeholder
`Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;` header that crashes gettext at runtime.
Replace it with a valid rule — English-like locales use `nplurals=2; plural=(n != 1);`.

For full OIDC testing against `login.sfmix.org`, set these env vars:
```bash
export OIDC_RP_CLIENT_ID=portal
export OIDC_RP_CLIENT_SECRET=<from-authentik>
export OIDC_PROVIDER_URL=https://login.sfmix.org/application/o/portal
export IXP_NETBOX_URL=https://netbox.sfmix.org
export IXP_NETBOX_TOKEN=<read-only-netbox-token>
```

## Production Deployment

### Quick Deploy

```bash
cd ansible
pipenv run ansible-playbook deploy_portal.playbook.yml --vault-password-file ~/.sfmix_ansible_vault
```

Or as part of the full push:
```bash
pipenv run ansible-playbook push_servers.playbook.yml --tags ixp_portal --vault-password-file ~/.sfmix_ansible_vault
```

### What the Ansible Role Does

The `ixp_portal` role (`ansible/roles/ixp_portal/`) performs these steps:

1. Installs Docker and docker-compose
2. Rsyncs `portal/` source to `/opt/ixp_portal/` (excludes `.venv`, `__pycache__`, `db.sqlite3`, `staticfiles`, `.env`)
3. Templates `.env` from vault-encrypted secrets (`ansible/roles/ixp_portal/templates/dotenv.j2`)
4. Builds and starts the Docker container (`docker-compose up -d --build`)
5. Runs Django migrations
6. Prunes portal images older than a day and caps the Docker build cache at 3 GB
7. Ensures Let's Encrypt cert for `portal.sfmix.org` via certbot
8. Deploys and enables Nginx reverse proxy vhost

### Secrets

Stored vault-encrypted in `ansible/inventory/host_vars/portal.sfmix.org.yml`:

| Variable                        | Description                  |
|---------------------------------|------------------------------|
| `ixp_portal_django_secret_key`  | Django secret key            |
| `ixp_portal_oidc_client_secret` | Authentik OIDC client secret |
| `ixp_portal_netbox_token`       | NetBox API read-only token   |

### Verification

After deploying, check the container logs for a successful NetBox cache refresh:

```bash
ssh portal.sfmix.org "sudo docker-compose -f /opt/ixp_portal/docker-compose.yml logs --tail 20 2>&1 | grep -iE 'netbox|error'"
```

Expected output: `NetBox cache refreshed in N.Ns: NN tenants, NN IPs, NN ports` from each Gunicorn worker.

IX Administrators can also check health in the browser at `https://portal.sfmix.org/admin/netbox-status/` after logging in.

Smoke test:
```bash
ssh portal.sfmix.org "curl -s -o /dev/null -w '%{http_code}' -H 'Host: portal.sfmix.org' http://localhost:8000/login/"
# Expected: 200
```

### Troubleshooting

**SSH rate limiting / connection resets during deploy:**
`portal.sfmix.org` has `PerSourceMaxStartups 10` in sshd. Ansible rsync opens extra SSH connections which can trip this. Admin IPs should be in `PerSourcePenaltyExemptList` (managed by `ansible/roles/sfmix_server/tasks/sshd.yml`).

**NetBox cache empty (0 tenants, 0 IPs):**
Check that `IXP_NETBOX_TOKEN` in `/opt/ixp_portal/.env` is a valid NetBox API token. Look for HTTP 403 errors in the container logs. The background cache thread starts when the first HTTP request hits each Gunicorn worker (via `dashboard.middleware.NetBoxCacheMiddleware`). On failure, the refresh loop retries with exponential backoff (30s → 60s → ... → 1h cap). IX Administrators can view the current error and clear/force-refresh from `/admin/netbox-status/`.

**500 errors on network detail pages:**
Check container logs for tracebacks. Common cause: NetBox objects with `null` nested fields (e.g. `custom_fields.participant` is null on some peering ports).

**Health check DisallowedHost warnings:**
The docker-compose health check hits `localhost:8000` which isn't in `ALLOWED_HOSTS`. These log warnings are harmless.

## Key Files

| File                                                      | Purpose                                                                    |
|-----------------------------------------------------------|----------------------------------------------------------------------------|
| `ansible/deploy_portal.playbook.yml`                      | Deployment playbook                                                        |
| `ansible/roles/ixp_portal/tasks/main.yml`                 | Ansible tasks (rsync, docker, nginx, certbot)                              |
| `ansible/roles/ixp_portal/defaults/main.yml`              | Default variables (domain, ports, OIDC, NetBox URL)                        |
| `ansible/roles/ixp_portal/templates/dotenv.j2`            | Environment variable template                                              |
| `ansible/roles/ixp_portal/templates/nginx-portal.conf.j2` | Nginx vhost template                                                       |
| `ansible/inventory/host_vars/portal.sfmix.org.yml`        | Host secrets (vault-encrypted)                                             |
| `portal/dashboard/services.py`                            | NetBox data fetching, proactive cache, health tracking, Prometheus metrics |
| `portal/dashboard/middleware.py`                          | Starts background refresh thread per Gunicorn worker                       |
| `portal/ixp_portal/settings.py`                           | Django settings (OIDC, logging, middleware)                                |
| `portal/circuits/policy.py`                               | Who may see circuits and carrier routes (doc 020); every circuits view uses it |
| `portal/circuits/snapshot.py`                             | Circuits page snapshot: NetBox circuits, traced links, 30-day utilization  |
| `portal/circuits/routes.py`                               | Carrier route store (NDA): upload checks, private files, mining, accept    |
| `portal/circuits/kmz.py`, `mining.py`                     | KMZ parsing and route mining, shared with the laptop atlas scripts         |
| `portal/circuits/failure.py`                              | Backbone failure model (doc 021): demand routed with pyNTM, every 5 min    |
| `portal/static/VENDOR.md`                                 | Vendored third-party JS/CSS (pinned; no CDN hotlinks)                      |
| `portal/Dockerfile`                                       | Container image (Python 3.12 + Gunicorn); rebuilds Tailwind CSS at build time |
| `portal/docker-compose.yml`                               | Docker Compose config                                                         |
| `portal/static/css/tailwind.input.css`                    | Tailwind entry point (`@import "tailwindcss"`)                                |
| `portal/static/css/tailwind.css`                          | Compiled, minified Tailwind output — commit after running `build-css.sh`      |
| `portal/scripts/build-css.sh`                             | Regenerates `tailwind.css` from templates; run after adding new utility classes |

## Work Tracker

The `work` app (`/admin/work/`, design doc 022) holds work items, the parts they need, the equipment list for a trip, and site tours (`work/tours.py`).
IX Administrators and IX Volunteers only (`work/policy.py`). Attachments are on the `db` volume. `AUTHENTIK_DIRECTORY_TOKEN`
turns on the hourly operator directory sync; without it, people appear once they open the work pages.
`SLACK_BOT_TOKEN` gives each tour a private Slack channel and saves it daily (`work/slack.py`); without it nothing is sent.
`WORK_LLM_KEY` turns on summaries of the saved conversation (`work/summary.py`).
Part types, spares and places are in NetBox (`work/stock.py`), written with `NETBOX_STOCK_TOKEN`. With
`LG_USE_FIXTURES=true` an in-memory stand-in is used (`work/devmock/netbox.py`).

## Environment Variables

| Variable                      | Default                                        | Description                                         |
|-------------------------------|------------------------------------------------|-----------------------------------------------------|
| `DJANGO_SECRET_KEY`           | `insecure-dev-key-change-me`                   | Django secret key                                   |
| `DJANGO_DEBUG`                | `true`                                         | Debug mode                                          |
| `DJANGO_ALLOWED_HOSTS`        | `*`                                            | Comma-separated allowed hosts                       |
| `OIDC_RP_CLIENT_ID`           | `portal`                                       | Authentik OIDC client ID                            |
| `OIDC_RP_CLIENT_SECRET`       | (empty)                                        | Authentik OIDC client secret                        |
| `OIDC_PROVIDER_URL`           | `https://login.sfmix.org/application/o/portal` | OIDC provider base URL                              |
| `IXP_NETBOX_URL`              | `https://netbox.sfmix.org`                     | NetBox API base URL                                 |
| `IXP_NETBOX_TOKEN`            | (empty)                                        | NetBox API read-only token                          |
| `PROMETHEUS_TRUSTED_NETWORKS` | `127.0.0.0/8,::1/128`                          | Comma-separated CIDRs allowed to scrape `/metrics/` |
| `CIRCUITS_SNAPSHOT_PATH`      | `db/circuits/snapshot.json`                    | Circuits page snapshot, on the private `db` volume  |
| `CIRCUITS_ROUTES_DIR`         | `db/circuits/routes`                           | Carrier route files (NDA), on the private `db` volume |
| `CIRCUITS_FAILURES_PATH`      | `db/circuits/failures.json`                    | Failure model results (doc 021)                     |

## NetBox Cache

The portal maintains an in-process cache of participant data from NetBox, refreshed by a background thread in each Gunicorn worker.

- **Refresh interval:** 4 hours after a successful fetch
- **On failure:** exponential backoff starting at 30s, doubling each attempt, capped at 1 hour. Once backoff reaches the cap it waits until the next normal 4-hour cycle. Stale data continues to be served.
- **Startup:** the cache starts empty; the first refresh fires immediately when the background thread starts (triggered by the first HTTP request via `NetBoxCacheMiddleware`)
- **Per-worker isolation:** each Gunicorn worker has its own independent cache and refresh thread (no shared Redis/memcached)

### Health & Observability

- **Admin dashboard:** IX Administrators reach `/admin/netbox-status/` from the Admin menu (Systems › NetBox). Shows health badge (Healthy / Degraded / No data), cache age, item counts, refresh duration, success/failure counts, and last error message. Includes a "Clear Cache & Refresh Now" button.
- **Prometheus metrics** at `/metrics/`, restricted to `PROMETHEUS_TRUSTED_NETWORKS`:

| Metric                            | Type      | Description                                                 |
|-----------------------------------|-----------|-------------------------------------------------------------|
| `netbox_refresh_duration_seconds` | Histogram | Time spent fetching data from NetBox                        |
| `netbox_refresh_success_total`    | Counter   | Successful cache refreshes                                  |
| `netbox_refresh_failure_total`    | Counter   | Failed cache refreshes                                      |
| `netbox_cache_age_seconds`        | Gauge     | Seconds since last successful refresh                       |
| `netbox_cache_items{type}`        | Gauge     | Cached items by type (tenants, ip_addresses, peering_ports) |
