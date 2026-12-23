"""Part types, spares and locations, which live in NetBox (design doc 022, "Stock").

Reads are cached for a minute and the last good copy is kept for months, so the
work pages open without NetBox. Writes go straight to NetBox, with an account
that can add module types and change assets and nothing else. Each write names
the person, so NetBox's change log is the only log of spares.

A type is named by a key: "module:12" or "device:34".
"""
import logging
from concurrent.futures import ThreadPoolExecutor

import httpx
from django.conf import settings
from django.core.cache import cache

log = logging.getLogger("work")

CACHE, FRESH = "work-stock-last-good", "work-stock-fresh"
ASSETS = "plugins/inventory/assets/"
TOOL = "Tool"
KINDS = [("Supply", "Supply"), ("Cord", "Cord"), (TOOL, "Tool")]  # module type profiles for new names
PEOPLE_SITE = "unassigned"
TYPE_FIELDS = "id,manufacturer,model,description,profile"  # the full records take NetBox 3 seconds
EMPTY = {"types": {}, "spares": [], "locations": {}, "down": True}


class StockError(Exception):
    """A write that did not happen; the message is for the person."""


def base_url():
    base = settings.IXP_NETBOX_URL.rstrip("/")
    return base[:-4] if base.endswith("/api") else base


def _client():
    transport = None
    if settings.LG_USE_FIXTURES:
        from .devmock.netbox import transport
    return httpx.Client(base_url=base_url() + "/api/", timeout=15, transport=transport,
                        headers={"Authorization": "Token " + settings.NETBOX_STOCK_TOKEN})


def _all(client, path, **params):
    out = []
    while True:
        r = client.get(path, params=params | {"limit": 1000, "offset": len(out)})
        r.raise_for_status()
        page = r.json()
        out += page["results"]
        if not page["results"] or len(out) >= page["count"]:
            return out


# ── Reading ─────────────────────────────────────────────────────────────────

def _label(t):
    maker, model = t["manufacturer"]["name"], t["model"]
    name = model if maker == "Generic" or model.lower().startswith(maker.lower()) else "%s %s" % (maker, model)
    what = t.get("description") or ""
    return "%s (%s)" % (name, what) if what and len(what) <= 40 and what.lower() not in name.lower() else name


def _type(kind, t):
    return {"key": "%s:%d" % (kind, t["id"]), "id": t["id"], "device": kind == "device", "label": _label(t),
            "model": t["model"], "profile": (t.get("profile") or {}).get("name", ""),
            "tool": (t.get("profile") or {}).get("name") == TOOL,
            "url": "%s/dcim/%s-types/%d/" % (base_url(), kind, t["id"])}


def _location(x):
    person, what = x["site"]["slug"] == PEOPLE_SITE, x.get("description")
    return {"id": x["id"], "group": "People" if person else x["site"]["name"],
            "label": x["name"] if person else "%s %s%s" % (
                x["site"]["name"], x["name"], " (%s)" % what if what else ""), "site": x["site"]["slug"]}


def _asset(a):
    return {"id": a["id"], "type": "module:%d" % a["module_type"]["id"], "location": a["storage_location"]["id"],
            "quantity": (a.get("custom_fields") or {}).get("quantity") or 0, "serial": a.get("serial") or "",
            "note": a.get("description") or "", "device": False, "url": "%s/%s%d/" % (base_url(), ASSETS, a["id"])}


def _device(d):
    return {"id": d["id"], "type": "device:%d" % d["device_type"]["id"], "location": (d.get("location") or {}).get("id"),
            "quantity": 1, "serial": d.get("serial") or "", "note": d["name"] or "", "device": True,
            "url": "%s/dcim/devices/%d/" % (base_url(), d["id"])}


def _fetch():
    with _client() as c, ThreadPoolExecutor(5) as pool:
        got = [pool.submit(_all, c, path, **params) for path, params in (
            ("dcim/module-types/", {"fields": TYPE_FIELDS}), ("dcim/device-types/", {"device_count__gt": 0}), ("dcim/locations/", {}),
            (ASSETS, {"status": "stored"}), ("dcim/devices/", {"status": "inventory"}))]
        modules, devices, locations, assets, shelved = [g.result() for g in got]
    # NetBox's imported library has hundreds of module types nobody here has
    # used; the ones we use have a profile.
    types = [_type("module", t) for t in modules if t.get("profile")] + [_type("device", t) for t in devices]
    return {"types": {t["key"]: t for t in types}, "locations": {x["id"]: _location(x) for x in locations},
            "spares": [_asset(a) for a in assets if a.get("module_type") and a.get("storage_location")]
            + [_device(d) for d in shelved]}


def load(fresh=False):
    """{types, spares, locations, down}. Never raises: ``down`` says the data is the
    last good copy, or empty."""
    if not (settings.NETBOX_STOCK_TOKEN or settings.LG_USE_FIXTURES):
        return EMPTY
    state = None if fresh else cache.get(FRESH)
    if state is None:
        try:
            cache.set(CACHE, _fetch(), 90 * 86400)
            state = "ok"
        except (httpx.HTTPError, KeyError, ValueError, TypeError) as e:
            log.warning("NetBox spares unavailable, using the last good copy: %s", e)
            state = "down"
        cache.set(FRESH, state, 60)
    return (cache.get(CACHE) or EMPTY) | {"down": state == "down"}


def find(name, stock):
    """The type a typed name means: its full label, or its model if only one has it."""
    name, types = name.casefold(), stock["types"].values()
    for field in ("label", "model"):
        hits = [t for t in types if t[field].casefold() == name]
        if len(hits) == 1:
            return hits[0]
    return None


def locations(stock):
    """[(group, [(id, label)])] for a select, people last."""
    groups = {}
    for x in stock["locations"].values():
        groups.setdefault(x["group"], []).append((x["id"], x["label"]))
    return sorted(((g, sorted(v, key=lambda o: o[1].lower())) for g, v in groups.items()),
                  key=lambda g: (g[0] == "People", g[0]))


def where(key, stock):
    """[(location label, quantity)] of a type's spares."""
    out = {}
    for s in stock["spares"]:
        if s["type"] == key and s["quantity"]:
            label = stock["locations"].get(s["location"], {}).get("label", "Unknown place")
            out[label] = out.get(label, 0) + s["quantity"]
    return sorted(out.items())


# ── Writing ─────────────────────────────────────────────────────────────────

def _say(who, what):
    return {"changelog_message": ("%s, in the portal: %s" % (who, what))[:200]}


def _send(method, path, body):
    try:
        with _client() as c:
            r = c.request(method, path, json=body)
            r.raise_for_status()
            return r.json() if r.content else None
    except httpx.HTTPStatusError as e:
        log.error("NetBox refused %s %s: %s %s", method, path, e.response.status_code, e.response.text[:500])
        if e.response.status_code == 404:
            raise StockError("That spare is no longer in NetBox.") from None
        raise StockError("NetBox refused the change. Nothing was saved.") from None
    except httpx.HTTPError as e:
        log.error("NetBox %s %s failed: %s", method, path, e)
        raise StockError("NetBox did not answer, so the change may not be saved. Check, then try again.") from None
    finally:
        cache.delete(FRESH)


def create_type(name, profile, who):
    """A new Generic module type, for a name nobody has used before."""
    if len(name) > 100:
        raise StockError("Keep a new part's name under 100 characters.")
    with _client() as c:
        try:
            maker = _all(c, "dcim/manufacturers/", name="Generic")[0]["id"]
            prof = _all(c, "dcim/module-type-profiles/", name=profile)[0]["id"]
        except (httpx.HTTPError, IndexError) as e:
            log.error("cannot add a part type: %r", e)
            raise StockError("NetBox did not answer, so the part was not added. Try again.") from None
    return _type("module", _send("POST", "dcim/module-types/", {
        "manufacturer": maker, "model": name, "profile": prof} | _say(who, "new part")))


def _now(pk, was):
    """The spare as NetBox has it now, if it still has the quantity the person saw."""
    a = _asset(_send("GET", "%s%d/" % (ASSETS, pk), None))
    if a["quantity"] != was:
        raise StockError("Someone changed this in the meantime: there are now %d. Nothing was saved." % a["quantity"])
    return a


def _quantity(pk, n, who, what):
    return {"id": pk, "custom_fields": {"quantity": n}} | _say(who, what)


def _bulk_row(key, location):
    """The one record that counts a type at a place, if there is one. Serialized spares are separate."""
    have = load(fresh=True)
    if have["down"]:
        raise StockError("NetBox did not answer. Nothing was saved.")
    return next((s for s in have["spares"]
                 if s["type"] == key and s["location"] == location and not s["device"] and not s["serial"]), None)


def _create(key, location, n, who, what, serial="", note=""):
    return _send("POST", ASSETS, {
        "module_type": int(key.split(":")[1]), "status": "stored", "storage_location": location,
        "serial": serial or None, "description": note[:200], "custom_fields": {"quantity": n}} | _say(who, what))


def count(pk, was, n, who):
    _now(pk, was)
    _send("PATCH", ASSETS, [_quantity(pk, n, who, "counted %d, was %d" % (n, was))])


def add(key, location, n, who, serial="", note=""):
    if not key.startswith("module:"):
        raise StockError("Add whole devices in NetBox, with the status Inventory.")
    row = None if serial else _bulk_row(key, location)
    if row:
        _send("PATCH", ASSETS, [_quantity(row["id"], row["quantity"] + n, who, "added %d" % n)])
    else:
        _create(key, location, 1 if serial else n, who, "added", serial, note)


def move(pk, was, n, location, who):
    a = _now(pk, was)
    if not 1 <= n <= was:
        raise StockError("Move between 1 and %d." % was)
    if a["location"] == location:
        raise StockError("It is already there.")
    row = None if a["serial"] else _bulk_row(a["type"], location)
    if n == was and not row:
        _send("PATCH", ASSETS, [{"id": pk, "storage_location": location} | _say(who, "moved")])
        return
    # Both quantities go in one request, which NetBox applies whole or not at all.
    to = row or _asset(_create(a["type"], location, 0, who, "moving here"))
    _send("PATCH", ASSETS, [_quantity(pk, was - n, who, "moved %d away" % n),
                            _quantity(to["id"], to["quantity"] + n, who, "moved %d here" % n)])


def remove(pk, was, who):
    """Installed, given away or lost: the record goes, NetBox's change log keeps it."""
    _now(pk, was)
    _send("DELETE", "%s%d/" % (ASSETS, pk), _say(who, "removed"))
