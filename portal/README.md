# SFMIX Participant Portal

Django-based participant dashboard for SFMIX IX users. Authenticates via Authentik SSO (OIDC) at `login.sfmix.org`, using PeeringDB-sourced ASN group memberships to control which networks a user can view.

See it in action at [portal.sfmix.org](https://portal.sfmix.org/)

## Architecture

- **Host:** `portal.sfmix.org` (Ansible group `ixp_portal`)
- **Runtime:** Django + Gunicorn in Docker, port 8000, behind Nginx with Let's Encrypt TLS
- **Auth:** `mozilla-django-oidc` → Authentik OIDC at `login.sfmix.org`
- **Data:** NetBox API with a proactive cache shared by all Gunicorn workers (Django `FileBasedCache`; one worker refreshes at a time under a file lock, 4-hour refresh cycle with exponential backoff on failure)
- **Monitoring:** Prometheus metrics at `/metrics/` (restricted to trusted networks), admin health dashboard at `/admin/netbox-status/`
- **ASN gating:** Authentik groups like `as64500` (sourced from PeeringDB federation) are extracted from the OIDC `groups` claim and stored in the Django session. Each user sees only their own networks.
- **Operator pages:** `/admin/circuits/` (design doc 020) is open to IX Administrators and IX Volunteers; its access policy lives in `circuits/policy.py`. Other `/admin/` pages are IX Administrators only. Every operator page is listed once in `dashboard/adminnav.py`, which drives the Admin menu, the `/admin/` index, and the breadcrumbs and section tabs above each page (e.g. Circuits › Shared risk, Failure model, Route files); add new pages there. A test fails if an `/admin/` page is missing from it.
- **Member votes:** `/votes/` for members and `/admin/votes/` for IX Administrators (design doc 023, `voting/`). Access policy is in `voting/policy.py`. A cast ballot is final, and its choices must never be logged or shown to administrators.
- **SFMIX Wrapped:** `/wrapped/` lists the years, with `/wrapped/<year>/` for everyone and `/wrapped/<year>/AS<n>/` for a network's own people (design doc 024, `wrapped/`). Pages read one frozen private file per year from `WRAPPED_DIR`; an unfinished year shows to IX Administrators only.
- **Install dir:** `/opt/ixp_portal/`

## Authentik Setup

The OIDC provider and application are managed in Terraform (`terraform/authentik/providers.tf`). Set the client secret as `OIDC_RP_CLIENT_SECRET` in the portal's environment.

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
`IXP_LOOKING_GLASS_URL` (see `ixp_portal/settings.py`). The dev login still works for the session
seed; live endpoints need a real OIDC `id_token`.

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
export NETBOX_API_ENDPOINT=https://netbox.sfmix.org
export NETBOX_API_TOKEN=<read-only-netbox-token>
```

## Production Deployment

### Quick Deploy

```bash
cd ansible
pipenv run ansible-playbook -i inventory/servers.yml deploy_portal.playbook.yml --vault-password-file ~/.sfmix_ansible_vault
```

`-i inventory/servers.yml` skips loading every network device from NetBox, which takes most of a minute and which this playbook does not use.

Or as part of the full push:
```bash
pipenv run ansible-playbook push_servers.playbook.yml --tags ixp_portal --vault-password-file ~/.sfmix_ansible_vault
```

The `ixp_portal` role (`ansible/roles/ixp_portal/tasks/main.yml`) is the deploy procedure; secrets are vault-encrypted in `ansible/inventory/host_vars/portal.sfmix.org.yml` and templated into `.env` by `templates/dotenv.j2`.

### Verification

After deploying, check the container logs for a successful NetBox cache refresh:

```bash
ssh portal.sfmix.org "sudo docker-compose -f /opt/ixp_portal/docker-compose.yml logs --tail 20 2>&1 | grep -iE 'netbox|error'"
```

Expected output: `NetBox cache refreshed in N.Ns: NN tenants, NN IPs, NN ports` from the worker that took the refresh lock.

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
Check that `NETBOX_API_TOKEN` in `/opt/ixp_portal/.env` is a valid NetBox API token. Look for HTTP 403 errors in the container logs. The background cache thread starts when each Gunicorn worker loads the app (via `dashboard.middleware.NetBoxCacheMiddleware`). On failure, the refresh loop retries with exponential backoff (30s → 60s → ... → 1h cap). IX Administrators can view the current error and clear/force-refresh from `/admin/netbox-status/`.

**500 errors on network detail pages:**
Check container logs for tracebacks. Common cause: NetBox objects with `null` nested fields (e.g. `custom_fields.participant` is null on some peering ports).

**Health check DisallowedHost warnings:**
The docker-compose health check hits `localhost:8000` which isn't in `ALLOWED_HOSTS`. These log warnings are harmless.

## Work Tracker

The `work` app (`/admin/work/`, design doc 022) holds work items, the parts they need, the equipment list for a trip, and site tours (`work/tours.py`).
IX Administrators and IX Volunteers only (`work/policy.py`). Attachments are on the `db` volume. `AUTHENTIK_DIRECTORY_TOKEN`
turns on the hourly operator directory sync; without it, people appear once they open the work pages.
`SLACK_BOT_TOKEN` gives each tour a private Slack channel and saves it daily (`work/slack.py`); without it nothing is sent.
`WORK_LLM_KEY` turns on summaries of the saved conversation (`work/summary.py`).
Part types, spares and places are in NetBox (`work/stock.py`), written with `NETBOX_STOCK_TOKEN`. With
`LG_USE_FIXTURES=true` an in-memory stand-in is used (`work/devmock/netbox.py`).

## NetBox Cache

How the cache works (shared Django cache, cross-worker file lock, eager first fetch, backoff): the module docstring and `_refresh_loop` in `dashboard/services.py`. Environment variables and defaults: `ixp_portal/settings.py`.

### Health & Observability

- **Admin dashboard:** IX Administrators reach `/admin/netbox-status/` from the Admin menu (Systems › NetBox). Shows health badge (Healthy / Degraded / No data), cache age, item counts, refresh duration, success/failure counts, and last error message. Includes a "Clear Cache & Refresh Now" button.
- **Prometheus metrics** at `/metrics/`, restricted to `PROMETHEUS_TRUSTED_NETWORKS`; the metric definitions are in `dashboard/services.py`.
