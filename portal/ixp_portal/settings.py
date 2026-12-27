import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# ── Cache backend (swap to RedisCache / MemcachedCache via env) ──
_cache_dir = os.environ.get("CACHE_DIR", str(BASE_DIR / "cache" / "django_cache"))
os.makedirs(_cache_dir, exist_ok=True)

CACHES = {
    "default": {
        "BACKEND": os.environ.get(
            "CACHE_BACKEND",
            "django.core.cache.backends.filebased.FileBasedCache",
        ),
        "LOCATION": _cache_dir,
    }
}

# NetBox cache refresh interval and cross-worker lock file
NETBOX_CACHE_TIMEOUT = int(os.environ.get("NETBOX_CACHE_TIMEOUT", str(4 * 3600)))
NETBOX_CACHE_LOCK_FILE = os.environ.get(
    "NETBOX_CACHE_LOCK_FILE",
    str(BASE_DIR / "cache" / ".netbox_refresh.lock"),
)

# NetBox API access for the cache layer (dashboard/services.py)
IXP_NETBOX_URL = os.environ.get("NETBOX_API_ENDPOINT", "https://netbox.sfmix.org")
IXP_NETBOX_TOKEN = os.environ.get("NETBOX_API_TOKEN", "")
# Adds module types and changes spares, nothing else (work/stock.py, design doc 022).
NETBOX_STOCK_TOKEN = os.environ.get("NETBOX_STOCK_TOKEN", "")

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "insecure-dev-key-change-me")
DEBUG = os.environ.get("DJANGO_DEBUG", "true").lower() in ("true", "1", "yes")
ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "*").split(",")

# ── Local-dev affordances — HARD-GATED on DEBUG ──
# Both flags AND with DEBUG, so setting the env var in production (where
# DJANGO_DEBUG=false) can never enable them. See dashboard/devmock and
# dashboard/devauth. Off by default even in DEBUG, so live mode still works.
LG_USE_FIXTURES = DEBUG and os.environ.get("LG_USE_FIXTURES", "false").lower() in ("true", "1", "yes")
DEV_LOGIN_ENABLED = DEBUG and os.environ.get("DEV_LOGIN", "true").lower() in ("true", "1", "yes")

# ── peering-gear.sfmix.org (gear app) ──
# Hosts served with gear.urls instead of the portal's URLconf (see
# gear/middleware.py). In dev, `gear.localhost:8000` resolves to loopback in
# browsers, so it's included by default when DEBUG.
GEAR_HOSTS = [h for h in os.environ.get(
    "GEAR_HOSTS", "peering-gear.sfmix.org" + (",gear.localhost" if DEBUG else "")
).split(",") if h]
GEAR_DEVICE_ROLES = os.environ.get("GEAR_DEVICE_ROLES", "peering_switch,edge-router,vm-hypervisor").split(",")
# DEBUG-only: read gear/devmock/fleet.json (serial-scrubbed) instead of NetBox.
GEAR_USE_FIXTURES = DEBUG and os.environ.get("GEAR_USE_FIXTURES", "false").lower() in ("true", "1", "yes")
# Per-worker thread keeping the NetBox snapshot warm (gear/data.py). On by
# default in production; off in DEBUG/tests unless asked for.
GEAR_BACKGROUND_REFRESH = os.environ.get(
    "GEAR_BACKGROUND_REFRESH", "false" if DEBUG else "true"
).lower() in ("true", "1", "yes") and not GEAR_USE_FIXTURES
# Slack incoming webhook (#pledges) told about each new hardware pledge; empty = off.
GEAR_PLEDGE_SLACK_WEBHOOK = os.environ.get("GEAR_PLEDGE_SLACK_WEBHOOK", "").strip()

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
    "mozilla_django_oidc",
    "django_q",
    "dashboard.apps.DashboardConfig",
    "mapbuild.apps.MapbuildConfig",
    "gear.apps.GearConfig",
    "circuits.apps.CircuitsConfig",
    "work.apps.WorkConfig",
    "voting.apps.VotingConfig",
    "wrapped.apps.WrappedConfig",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    # LocaleMiddleware must sit after SessionMiddleware (it can read the
    # language from the session) and before CommonMiddleware. It resolves the
    # active language per request from the django_language cookie → session →
    # Accept-Language header → LANGUAGE_CODE.
    "django.middleware.locale.LocaleMiddleware",
    # Host-routes peering-gear.sfmix.org to gear.urls; before CommonMiddleware
    # so APPEND_SLASH resolves against the right URLconf.
    "gear.middleware.GearHostMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "mozilla_django_oidc.middleware.SessionRefresh",
    # Starts the NetBox cache background refresh in each worker (also
    # registers the NetBox/peering-port Prometheus metrics via import).
    "dashboard.middleware.NetBoxCacheMiddleware",
]

# DEBUG-only: auto-login a dev persona on every request so `runserver` comes up
# already authenticated (mirrors the prod SSO experience). Set e.g.
# DEV_AUTOLOGIN=admin_member. The middleware self-disables unless DEBUG +
# DEV_LOGIN_ENABLED, but we only even add it when the env var is present.
if DEV_LOGIN_ENABLED and os.environ.get("DEV_AUTOLOGIN", "").strip():
    MIDDLEWARE.append("dashboard.devauth.DevAutologinMiddleware")

ROOT_URLCONF = "ixp_portal.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.template.context_processors.i18n",
                "dashboard.adminnav.context",
                "voting.nav.context",
            ],
        },
    },
]

WSGI_APPLICATION = "ixp_portal.wsgi.application"

# Trust X-Forwarded-Proto from nginx reverse proxy
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# ── Cookie / transport hardening ──
# nginx terminates TLS, redirects :80 -> :443 and sets HSTS + X-Frame-Options +
# nosniff (see ansible roles/ixp_portal/templates/nginx-portal.conf.j2), so the
# redirect and those headers are NOT duplicated here. What nginx cannot do is
# mark Django's own cookies: without these flags the session and CSRF cookies
# are still emitted without `Secure`, so a client that reaches http:// once
# before HSTS is pinned leaks them in cleartext.
#
# Tied to `not DEBUG` so `runserver` over plain http still works locally — a
# Secure cookie is simply never sent back by the browser over http, which would
# break the dev login loop.
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_HTTPONLY = True
# The CSRF cookie must stay readable by JS only if a script reads it; nothing
# here does (Django templates embed the token in the form), so lock it down.
CSRF_COOKIE_HTTPONLY = True
# Lax (not Strict) so the OIDC provider's redirect back from login.sfmix.org
# still carries the session cookie; Strict would drop it on that cross-site
# top-level navigation and loop the user back through SSO forever.
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"

# Django checks the Origin header against this list for unsafe methods. Behind
# the proxy the request scheme is https (SECURE_PROXY_SSL_HEADER above), so the
# origins must be spelled with the scheme.
CSRF_TRUSTED_ORIGINS = [
    f"https://{h}" for h in ALLOWED_HOSTS if h not in ("*", "localhost", "127.0.0.1")
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db" / "db.sqlite3",
    }
}

# --- Internationalization ---
# LTR string translation only (for now). Active language is resolved by
# LocaleMiddleware: django_language cookie (set by the in-nav picker via the
# set_language view) → session → Accept-Language header → LANGUAGE_CODE.
USE_I18N = True
LANGUAGE_CODE = "en"

# Custom/novelty locales. Django only ships LANG_INFO metadata (display name,
# text direction, plural rule) for real languages, so a made-up code would make
# get_language_info() — used by the picker — raise KeyError. Register the metadata
# here. These are English-based variants, so they use en-<variant> codes (locale
# dirs en_Pirate / en_Genz) and the standard 2-form English plural rule.
from django.conf.locale import LANG_INFO  # noqa: E402

for _code, _name in (("en-pirate", "Pirate"), ("en-genz", "Gen Z")):
    LANG_INFO[_code] = {
        "bidi": False,
        "code": _code,
        "name": _name,
        "name_local": _name,
    }

# Names are intentionally plain (not gettext-wrapped) native names: the picker
# always displays each language's own local name (get_language_info name_local),
# never a name translated into the active language — so "Español" stays "Español"
# even when the UI is in German. Keeping these untranslatable prevents that rule
# from being accidentally broken and keeps the names out of the .po catalogs.
LANGUAGES = [
    ("en", "English"),
    ("es", "Español"),
    ("de", "Deutsch"),
    ("en-pirate", "Pirate"),
    ("en-genz", "Gen Z"),
]
LOCALE_PATHS = [BASE_DIR / "locale"]

# --- Static files ---
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [
    BASE_DIR / "static",
    # The map builder's committed public inputs (basemap water and roads, coarse
    # atlas). The route map draws on the basemap, so no tile provider sees what
    # an operator reviews. Nothing NDA'd is ever in this directory.
    ("mapdata", BASE_DIR / "mapbuild" / "data"),
]
STORAGES = {
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
    },
}

# --- Auth ---
AUTHENTICATION_BACKENDS = [
    "dashboard.backends.SFMIXOIDCBackend",
]

# The dev-login bypass authenticates a plain Django user, which needs a backend
# present in AUTHENTICATION_BACKENDS so get_user() can rehydrate the session on
# subsequent requests. Only added when the dev login is enabled (DEBUG-gated).
if DEV_LOGIN_ENABLED:
    AUTHENTICATION_BACKENDS.append("django.contrib.auth.backends.ModelBackend")

# Web sessions last 9 hours (a working day) rather than Django's 2-week
# default, and the clock resets on each request so an active user is not
# logged out mid-session.
SESSION_COOKIE_AGE = 9 * 60 * 60  # 9 hours, in seconds
SESSION_SAVE_EVERY_REQUEST = True

# Send unauthenticated users to /login/, which immediately kicks off the SSO
# flow (Authentik OIDC in prod, the dev-login persona picker in DEBUG) — there
# is no interstitial landing page with a button.
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/"

# --- OIDC (Authentik at login.sfmix.org) ---
OIDC_RP_CLIENT_ID = os.environ.get("OIDC_RP_CLIENT_ID", "portal")
OIDC_RP_CLIENT_SECRET = os.environ.get("OIDC_RP_CLIENT_SECRET", "")
OIDC_RP_SIGN_ALGO = "RS256"
OIDC_RP_SCOPES = "openid profile email groups"

_OIDC_ISSUER = os.environ.get("OIDC_PROVIDER_URL", "https://login.sfmix.org/application/o/portal")
_OIDC_BASE = _OIDC_ISSUER.rsplit("/", 1)[0]  # https://login.sfmix.org/application/o
OIDC_OP_AUTHORIZATION_ENDPOINT = f"{_OIDC_BASE}/authorize/"
OIDC_OP_TOKEN_ENDPOINT = f"{_OIDC_BASE}/token/"
OIDC_OP_USER_ENDPOINT = f"{_OIDC_BASE}/userinfo/"
OIDC_OP_JWKS_ENDPOINT = f"{_OIDC_ISSUER}/jwks/"
# RP-initiated logout: ending the portal (Django) session alone leaves the
# Authentik SSO session alive, so the next /login/ bounce silently re-authms
# the user. Hitting this endpoint with the id_token also ends the IdP session.
OIDC_OP_END_SESSION_ENDPOINT = f"{_OIDC_ISSUER}/end-session/"

# Re-check OIDC claims every 15 minutes
OIDC_RENEW_ID_TOKEN_EXPIRY_SECONDS = 900

# --- Looking Glass REST API ---
IXP_LOOKING_GLASS_URL = os.environ.get("IXP_LOOKING_GLASS_URL", "https://lg.sfmix.org")

# --- Alice Looking Glass (route-server session data) ---
ALICE_LG_URL = os.environ.get("ALICE_LG_URL", "https://alice.sfmix.org")

# --- Prometheus (time-series backend for participant traffic charts) ---
# The portal builds read-only PromQL server-side and proxies the result as
# JSON; Prometheus is never exposed to the browser. See dashboard/prom_client.py.
PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "http://metrics.sfo02.sfmix.org:9090")

# --- Network map ---
# Private opaque-id -> member-ports map, rsynced from the metrics builder into a
# read-only bind mount. Feeds the public /statistics/map/traffic endpoint. The
# public structure (map.json) is served separately by nginx as a static file.
SFMIX_MAP_LINKS_PATH = os.environ.get("SFMIX_MAP_LINKS_PATH", "/data/map/map-links.json")
SFMIX_MAP_TRAFFIC_TTL = int(os.environ.get("SFMIX_MAP_TRAFFIC_TTL", "45"))

# --- Prometheus metrics ---
# Networks allowed to scrape /metrics/.  Accepts CIDR notation.
_trusted_nets = os.environ.get("PROMETHEUS_TRUSTED_NETWORKS", "127.0.0.0/8,::1/128")
PROMETHEUS_TRUSTED_NETWORKS = [n.strip() for n in _trusted_nets.split(",") if n.strip()]

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Ensure lock file parent directory exists
os.makedirs(os.path.dirname(NETBOX_CACHE_LOCK_FILE), exist_ok=True)

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {
        "console": {"class": "logging.StreamHandler"},
    },
    "root": {"handlers": ["console"], "level": "WARNING"},
    "loggers": {
        "django.request": {"handlers": ["console"], "level": "ERROR", "propagate": False},
        "django.security.DisallowedHost": {"handlers": [], "level": "CRITICAL", "propagate": False},
        "mozilla_django_oidc": {"handlers": ["console"], "level": "WARNING", "propagate": False},
        "dashboard": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "mapbuild": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "gear": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "circuits": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "work": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "voting": {"handlers": ["console"], "level": "INFO", "propagate": False},
    },
}

# --- Network map build (mapbuild app) ---
# map.json is PUBLIC (served, CORS); map-links.json is PRIVATE (keys the per-link
# traffic overlay, never served). Both live on the writable `db` volume so the
# qcluster worker that builds them and the web workers that serve them share one
# location. The builder sources everything from NetBox + the committed geometry
# baked into mapbuild/data/ (see network-map/ARCHITECTURE.md).
MAP_OUTPUT = os.environ.get("MAP_OUTPUT", str(BASE_DIR / "db" / "map" / "map.json"))
MAP_LINKS_OUTPUT = os.environ.get("MAP_LINKS_OUTPUT", str(BASE_DIR / "db" / "map" / "map-links.json"))
# Daily rebuild time (UTC, HH:MM); the schedule is created idempotently on startup.
MAP_BUILD_CRON_UTC = os.environ.get("MAP_BUILD_CRON_UTC", "09:17")

# --- Circuits page (circuits app, design doc 020) ---
# Read-only NetBox + utilization snapshot, rebuilt by a scheduled job. On the
# private `db` volume, shared by the web and qcluster containers.
CIRCUITS_SNAPSHOT_PATH = os.environ.get(
    "CIRCUITS_SNAPSHOT_PATH", str(BASE_DIR / "db" / "circuits" / "snapshot.json"))
# Backbone failure model results (design doc 021), rewritten every 5 minutes.
CIRCUITS_FAILURES_PATH = os.environ.get(
    "CIRCUITS_FAILURES_PATH", str(BASE_DIR / "db" / "circuits" / "failures.json"))
# Carrier route files (NDA; doc 020): the private db volume, never served by nginx.
CIRCUITS_ROUTES_DIR = os.environ.get(
    "CIRCUITS_ROUTES_DIR", str(BASE_DIR / "db" / "circuits" / "routes"))
# Street-level basemap for the route map: a Protomaps OSM extract made on a laptop
# (network-map/basemap/fetch_tiles.py). In production the host nginx serves it at
# /admin/circuits/basemap/tiles/<build>/ behind the route-viewer check, with no
# access log. Empty: the route map falls back to the committed water and freeways.
CIRCUITS_BASEMAP_BUILD = os.environ.get("CIRCUITS_BASEMAP_BUILD", "")
# DEBUG only: a local extract directory (holding <build>/) for Django to serve.
CIRCUITS_BASEMAP_DEV_DIR = os.environ.get("CIRCUITS_BASEMAP_DEV_DIR", "")

# --- SFMIX Wrapped (wrapped app, design doc 024) ---
# One frozen <year>.json a year, holding every network's private numbers: on the
# private db volume, never served by nginx and never committed.
WRAPPED_DIR = os.environ.get("WRAPPED_DIR", str(BASE_DIR / "db" / "wrapped"))

# --- Work tracking (work app, design doc 022) ---
# Attachments: operators only, on the private db volume, never served by nginx.
WORK_FILES_DIR = os.environ.get("WORK_FILES_DIR", str(BASE_DIR / "db" / "work" / "files"))
# Directory of operators, read hourly from authentik with a read-only service
# account (terraform/authentik/directory.tf). Empty token: no sync; people appear
# once they open the work pages.
AUTHENTIK_URL = os.environ.get("AUTHENTIK_URL", "https://login.sfmix.org")
AUTHENTIK_DIRECTORY_TOKEN = os.environ.get("AUTHENTIK_DIRECTORY_TOKEN", "").strip()
# Busy times on the tour poll (static/js/poll-calendar.js). Public, not a secret. Empty: not offered.
GOOGLE_OAUTH_CLIENT_ID = os.environ.get("GOOGLE_OAUTH_CLIENT_ID", "").strip()
# Summaries of tour conversations (work/summary.py): any service with OpenAI-style chat
# completions. On OpenRouter, only hosts that keep no data are used. Empty key: off.
WORK_LLM_URL = os.environ.get("WORK_LLM_URL", "https://openrouter.ai/api/v1/chat/completions").strip()
WORK_LLM_MODEL = os.environ.get("WORK_LLM_MODEL", "anthropic/claude-sonnet-5.6").strip()
WORK_LLM_KEY = os.environ.get("WORK_LLM_KEY", "").strip()
# Tours in Slack (work/slack.py). Empty token: nothing is ever sent.
SLACK_BOT_TOKEN = os.environ.get("SLACK_BOT_TOKEN", "").strip()
WORK_SLACK_CHANNEL = os.environ.get("WORK_SLACK_CHANNEL", "").strip()
WORK_SLACK_TOUR_PREFIX = os.environ.get("WORK_SLACK_TOUR_PREFIX", "test-tour-").strip()

# --- Django-Q2 background jobs ---
# DB-backed ORM broker (no Redis): tasks + schedules ride the existing SQLite DB
# on the `db` volume, shared with the qcluster worker service. The map build is
# the marquee job (daily + on-demand); results feed the admin status viewer.
Q_CLUSTER = {
    "name": "sfmix-portal",
    "orm": "default",          # use the default DB as the broker
    "workers": 1,              # one build at a time is plenty
    "timeout": 600,            # a full NetBox build runs ~3 min; leave headroom
    "retry": 720,              # must exceed timeout
    "max_attempts": 1,         # don't hammer NetBox retrying; the next run recovers
    "catch_up": False,         # skip missed schedules after downtime (don't backfill)
    "save_limit": 200,         # retain recent successes for the status viewer
    "label": "Background jobs",
}
