"""The site list, from the looking glass's public /api/v1/sites.

Cached for an hour. The last good list is kept much longer and used if the
looking glass is down, so the work pages never depend on it.
"""
import json
import logging
import os

import httpx
from django.conf import settings
from django.core.cache import cache

from dashboard.http_pool import get_with_retry, pooled_client

log = logging.getLogger("work")

FRESH, LAST_GOOD = "work-sites-fresh", "work-sites-last-good"
FIXTURE = os.path.join(os.path.dirname(__file__), "devmock", "sites.json")


def _fetch():
    client = pooled_client("lg-sites", httpx.Timeout(5.0))
    r = get_with_retry(client, settings.IXP_LOOKING_GLASS_URL.rstrip("/") + "/api/v1/sites")
    r.raise_for_status()
    return r.json()["sites"]


def all_sites():
    """[{code, name, city, metro, street, status, ...}], in site number order."""
    if settings.LG_USE_FIXTURES:
        with open(FIXTURE) as f:
            return json.load(f)["sites"]
    found = cache.get(FRESH)
    if found is None:
        try:
            found = _fetch()
            cache.set(LAST_GOOD, found, 90 * 86400)
            cache.set(FRESH, found, 3600)
        except (httpx.HTTPError, KeyError, ValueError) as e:
            log.warning("site list unavailable, using the last good one: %s", e)
            found = cache.get(LAST_GOOD) or []
            cache.set(FRESH, found, 60)
    return found


def codes():
    return [s["code"] for s in all_sites()]
