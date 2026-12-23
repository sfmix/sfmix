# devmock fixtures

These JSON files are the **synthetic** data the portal renders from when
`LG_USE_FIXTURES=true` (see `../loader.py`). Each file mirrors the shape of one
real API endpoint response, but its **content is fake** — see the rules below.

## ⚠️ No real participant data — ever

Fixtures must contain only placeholder, documentation-reserved values. When
editing or adding fixtures, follow these conventions so it stays obvious that
nothing here is real:

| Field kind | Use only |
|------------|----------|
| ASNs       | RFC 5398 doc range: `64496`–`64511`, `65536`–`65551` |
| IPv4       | RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` |
| IPv6       | RFC 3849: `2001:db8::/32` |
| MACs       | locally-administered `0200.5e..` style |
| Org names  | obvious placeholders (`Example Networks LLC`, `Placeholder Transit Inc.`) |
| Hostnames  | `*.example.net` / `*.example.org` |

There is intentionally **no capture-from-production script** — it would risk
copying real participant data into the repo.

## File-naming convention

The API-path → filename mapping is in the `../loader.py` docstring (`fixture_candidates`). A missing fixture logs `[devmock] no fixture for <path> …` with the filename to create.

## Synthetic dataset

The fixture files are `lg/` and `alice/`; the endpoints they serve are the `_get` calls in `dashboard/lg_client.py` / `alice_client.py`.

The synthetic dataset is internally consistent: 3 participants (AS64496 with a
2-member LAG that has one member **down** → degraded; AS64497, AS64498), one
optic in the **warn** band (switch01 Ethernet1, RX −13.5 on a 10GBASE-LR), and
RS sessions with a couple of filtered routes — so the network-detail alerts
panel has something to show. `AS64496` is the dev-login "member" persona.

## Extending over time

1. **Expose a field the view didn't read before** — add it (with a placeholder
   value) to the relevant fixture, then read it in the view/template. No loader change.
2. **Call a new method on an existing client** — add the method to
   `dashboard/lg_client.py` / `alice_client.py` as `return self._get("/api/v1/<thing>")`.
   Hit the page, copy the `[devmock] no fixture for …` filename from the log, and
   create `lg/<thing>.json`.
3. **Add a query-param or path-id variant** — drop a more specific file
   (e.g. `optics__asn-64497.json`); it automatically wins over the base file.
4. **Add a whole new data source** — write a `NewClient` with the same single
   `_get(path, ...)` seam, append `("dashboard.new_client", "NewClient", "newsource")`
   to `_CLIENTS` in `../loader.py`, and create a `newsource/` fixtures dir.
