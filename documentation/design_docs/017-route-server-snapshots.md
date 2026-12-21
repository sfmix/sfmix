# 017 — RIB snapshots in Alice: from looking glass to data portal

Status: Proposed 2026-12-17. Upstream proposal: https://github.com/alice-lg/alice-lg/issues/234.
Live at SFMIX since 2026-12-20 (https://alice.sfmix.org/data), built from our fork. Not yet
sent upstream as PRs.

## Problem

Since about May 2026 a university research group has crawled alice.sfmix.org once a day for
its IXP route-diversity work (https://doi.org/10.1145/3744969.3748457). That is about 4,500 API
requests per day, paging through every neighbor of every source. Each request turns into a
backend query on a route server or the collector. When Anubis went in (c16f4fa), the group's
address was allow-listed as a stopgap (5658427).

Crawling hurts both sides:

- **Our cost.** Every page is a live backend query, on top of Alice's own store refresh, which
  already reads every route every few minutes.
- **Their data quality.** A crawl takes hours, and the RIB changes between the first page and
  the last. No crawl is a consistent snapshot.

The group's answers to our questions:

| Question | Answer |
|---|---|
| Fields | All BGP attributes. They rebuild per-member RIBs from the RS action communities. |
| Accepted vs filtered | Accepted routes matter most, but filtered routes are useful too. |
| Frequency | One clean snapshot per day is enough. |
| Format | MRT. |
| Live feed | An ADD-PATH eBGP session to their ASN would be welcome, but they have no presence on our LAN. |

This is not just about one group. Alice is the public RIB interface at many IXPs, and those
IXPs run BIRD, OpenBGPD and GoBGP in single- and multi-table setups. Anyone who wants an IXP's
RIB in bulk today has to crawl it. **So the feature lives in Alice, and Alice is the only
producer.** It works the same for every route-server platform Alice supports. It needs nothing
on the route servers and adds no load to them, and any operator turns it on with one config
section. Every Alice installation can then become a small data portal, next to RouteViews and
RIPE RIS.

### Size (SFMIX, 2026-12-17, from the Alice API)

| Source | Backend | Neighbors | Paths | Filtered |
|---|---|---|---|---|
| `rs-linux` | birdwatcher single_table (BIRD 2.17.5) | 214 | 170,617 | 5,343 |
| `rs-openbsd` | openbgpd-bgplgd | 214 | 170,723 | 5,351 |
| `looking_glass` (collector) | openbgpd-bgplgd | 214 | 269,946 | — |

These are the neighbor counters.

Rough estimate: 100 bytes per path before compression, so a few MB per source per day for the MRT
files and about the same again for Parquet. Keeping everything forever is on the order of 10 GB a
year. Measure this on the first real snapshots.

## Goals and non-goals

Goals:

- Craft a new alice feature such that any existing alice operator can enable, as
  a way to leverage all the existing route-server integrations, a periodic route
  server snapshot/dump.
- One snapshot per source per day, as close to point-in-time as the backend allows. Every path,
  not only the best one, accepted and filtered, with every attribute Alice knows.
- Snapshots are static files. A download never touches a route server.
- Nothing platform-specific: no route-server config, agents or cron jobs. Whatever Alice can
  read, it can snapshot.
- One directory layout and manifest format, the same at every Alice, that any indexer can
  read.
- A themed "Data" page in Alice that lists the snapshots, their license, and how to use them.
  At SFMIX it uses the SFMIX theme.

Non-goals (for now):

- Real-time feeds (see "Live feed" below).
- A query API over historical snapshots. People download the files and use DuckDB, bgpkit or
  BGPStream.
- Per-peer export RIBs ("not exported" in Alice). Researchers can rebuild these from the action
  communities.

## Design

### Where the snapshot comes from

Every Alice source already has a bulk-fetch method, `AllRoutes(ctx)`. It returns
`Imported` and `Filtered` routes, and the routes store calls it once per source on each refresh
(`RoutesStore.updateSource`). How each backend fetches:

| Backend | Fetch | Consistency |
|---|---|---|
| birdwatcher single_table | two requests per table: accepted, then filtered | seconds to minutes |
| birdwatcher multi_table | main table, then filtered routes per peer | spread over the fetch |
| openbgpd-state-server | one request | near point-in-time |
| openbgpd-bgplgd | one request | near point-in-time |
| gobgp | one call per peer | spread over the fetch |

The snapshot hooks in right there. On the first refresh of a source that starts after the
scheduled time, `updateSource` hands the `AllRoutes` result and the neighbors map to the
snapshot writer, before `ToLookupRoutes` (which clears each route's `Details`).
This adds no backend request, and the output does not depend on whether the store backend is memory or Postgres. The manifest records the fetch
start and end times, so a reader knows how wide each snapshot's window was. Even the per-peer
backends finish in minutes, compared with hours for a crawl.

### What goes in it

For each source and snapshot, Alice writes three files.

- **`rib.<ts>.mrt.gz`**, MRT TABLE_DUMP_V2 (RFC 6396), accepted routes, encoded with gobgp's
  `pkg/packet/mrt` (Alice already depends on gobgp v3).
  - `PEER_INDEX_TABLE` is built from the neighbors: address, ASN, and router-id where the
    backend gives one, otherwise `0.0.0.0`. The collector BGP ID is configurable per source.
  - One RIB entry per neighbor per prefix. `originated_time` = snapshot time − route age.
  - Attributes: ORIGIN, AS_PATH (4-octet), NEXT_HOP / MP_REACH next hop, MED, LOCAL_PREF,
    COMMUNITIES, EXTENDED_COMMUNITIES, LARGE_COMMUNITIES, and OTC (RFC 9234) where present.
- **`filtered.<ts>.mrt.gz`**, the same format, with the filtered routes. MRT has no way to say
  "filtered", so these go in their own file. Each route keeps the reject-reason communities the
  RS attached (at SFMIX, `rs:65520:N`).
- **`routes.<ts>.parquet`**, one row per path, accepted and filtered together. It has
  everything in the MRT files plus Alice's annotations: neighbor description, accepted/filtered
  state, decoded rejection reasons, RPKI state, primary (best-path) flag, age, and the backend's
  raw `details` where the bulk fetch keeps it (OpenBGPD does, birdwatcher does not). DuckDB can query it over HTTPS directly.

`neighbors.<ts>.json` holds the session list at snapshot time: ASN, address, description,
state and route counts.

### What is never published

- **Hidden neighbors.** `hidden_neighbors` (alice-lg PR #143, on our fork) filters the neighbor
  list, but the `AllRoutes` result still has those sessions' routes. The store only loses them
  later, when `ToLookupRoutes` finds no matching neighbor. The snapshot writer therefore applies
  its own rule: it writes a route only if its neighbor is in the filtered neighbors map. Unknown
  neighbors are dropped, never guessed. This covers the MRT peer index, all route files,
  `neighbors.json` and the published counts. A test with a hidden peer that has routes guards it.
- **Quarantine LG.** `quarantine_looking_glass` is never snapshotted, and it does not appear in
  the manifest or on the Data page.
- **Anything not opted in.** `snapshot` defaults to `false` per source, so adding a source to
  Alice never publishes it in bulk by accident.

### Model fidelity

Alice's MRT comes from its route model (`api.BGPInfo`), not from the wire. No newer Alice fixes
this: our fork is already based on the tip of upstream `main` (0cb142c, 2026-10-14). The last
upstream addition to the model was OTC (5c10bcb, in 6.2.0), and no open PR extends it.

Most of the loss is in the decoders, where the backend already sends the data. Checked
2026-12-19 against the code and live responses, with a sample of 4,153 routes from `rs-openbsd`
and 7,372 from the collector:

| Gap | Where | Evidence | Fix |
|---|---|---|---|
| No IPv6 from `rs-linux` | SFMIX config | The store had only the 104,106 IPv4 routes, so global search missed IPv6 too. | **Fixed 2026-12-20** with `main_table4`/`main_table6`: 165,996 accepted routes |
| Named communities lost | OpenBGPD decoder | `BLACKHOLE`, `NO_EXPORT` decode to an empty community. 62 sampled routes on each server carry `BLACKHOLE`. | Map the well-known names to their values |
| MED never read | OpenBGPD decoder | Sent as `metric`. None was non-zero in the samples. | Decode `metric` |
| AGGREGATOR, ATOMIC_AGGREGATE | model, all decoders | OpenBGPD sends them in `attributes`: 746 and 343 of the 4,153 `rs-openbsd` routes. birdwatcher passes through named `BGP.*` lines. | Add fields and decode |
| OTC only from BIRD | OpenBGPD, GoBGP decoders | Only the birdwatcher parser sets it | Decode it in both |
| AS_SET | model, all decoders | `as_path` is a flat list. BIRD and OpenBGPD members in braces are dropped; GoBGP sets are flattened. None in the samples. | Add typed path segments |
| Absent MED reads as 0 | model | `Med` is a plain `int` | Make it a pointer |
| Some extended communities | GoBGP decoder | Only two-octet-AS types are kept | Decode the other types |
| ADD-PATH path ID | model | Not modelled (upstream issue #120) | Later |
| Other unknown attributes | model | Not modelled; what each backend exposes is unchecked | Later: raw attribute list |

LOCAL_PREF is the route server's own value, not something the peer sent.

The fixes go upstream as small decoder PRs, separate from the snapshot feature, since they
improve the UI for everyone. The named communities, MED, AGGREGATOR and ATOMIC_AGGREGATE come
before the first published snapshot. The manifest lists known gaps per source in `omits`, so a
reader can tell "not present" from "not captured".

The route server strips the RS action communities only on export, so they are still in the RIB
that Alice reads. Per-member RIB reconstruction depends on them.

**Complete dumps only.** Today Alice can store a partial or empty result as a good refresh. Open
upstream PRs address this: #223 (flag incomplete dumps), #228 (birdwatcher errors read as empty
lists) and #224 (response timeouts). We review them and carry what we need on the fork. The
snapshot writer refuses anything flagged incomplete.

### Layout and manifest (the contract)

File names follow RouteViews and RIS, so existing tools (bgpkit-parser, libbgpstream,
mrtparse, `bgpdump`) read the MRT files without changes:

```
<url_base>/manifest.json                                  sources, license, latest per source
<url_base>/<source-id>/index.json                         every snapshot of that source
<url_base>/<source-id>/<YYYY>.<MM>/rib.<YYYYMMDD>.<HHMM>.mrt.gz
<url_base>/<source-id>/<YYYY>.<MM>/filtered.<YYYYMMDD>.<HHMM>.mrt.gz
<url_base>/<source-id>/<YYYY>.<MM>/routes.<YYYYMMDD>.<HHMM>.parquet
<url_base>/<source-id>/<YYYY>.<MM>/neighbors.<YYYYMMDD>.<HHMM>.json
```

```json
{
  "version": 1,
  "generated_at": "2026-12-18T00:07:41Z",
  "publisher": {"name": "SFMIX", "asn": 12276, "url": "https://sfmix.org/"},
  "license": {"id": "CC-BY-4.0", "url": "https://creativecommons.org/licenses/by/4.0/"},
  "contact": "tech-c@…",
  "sources": [{
    "id": "rs-openbsd", "name": "OpenBGPD/OpenBSD Route Server",
    "backend": "openbgpd-bgplgd",
    "index": "rs-openbsd/index.json",
    "latest": {
      "time": "2026-12-18T00:05:00Z",
      "fetch_started": "2026-12-18T00:05:00Z", "fetch_finished": "2026-12-18T00:05:38Z",
      "producer": "alice/6.x+snapshots",
      "omits": ["as_set", "otc", "unknown_attributes"],
      "files": [
        {"path": "rs-openbsd/2026.12/rib.20261218.0005.mrt.gz",
         "format": "mrt-table-dump-v2", "content": "accepted",
         "bytes": 3812345, "sha256": "…", "paths": 165372, "prefixes": 98112, "peers": 214},
        {"path": "rs-openbsd/2026.12/filtered.20261218.0005.mrt.gz",
         "format": "mrt-table-dump-v2", "content": "filtered", "…": "…"},
        {"path": "rs-openbsd/2026.12/routes.20261218.0005.parquet",
         "format": "parquet", "content": "all", "…": "…"}
      ]
    }
  }]
}
```

Files are written to a temporary name, fsynced, then renamed into place. The manifest is
rewritten last, so a reader never sees a half-written snapshot. If a source fails to refresh
or returns suspiciously little (fewer than half the previous snapshot's paths or peers), no
snapshot is written for that run. The previous one stays `latest`, and the error shows on
Alice's status endpoint.

### Alice changes

The feature is built on our fork (`jof/alice-lg`, which already carries PR #143). It is proposed
upstream as an issue with this design first, then as a PR.

```ini
[snapshots]
enabled = true
directory = /var/lib/alice/snapshots   ; output root
url_base = /data/                      ; public path the files are served at
schedule = 00:00                       ; UTC times, comma-separated; daily by default
formats = mrt, parquet
retention_days = 0                     ; 0 = keep forever
license = CC-BY-4.0
license_url = https://creativecommons.org/licenses/by/4.0/
contact = …

[source.rs-openbsd]
snapshot = true                        ; per-source opt-in, default false
snapshot_bgp_id = 206.197.187.254      ; optional MRT collector BGP ID
```

- **Backend** (`pkg/snapshots`):
  - The `updateSource` hook and the writers (MRT through gobgp, Parquet through
    `parquet-go/parquet-go`).
  - The manifest and per-source index writer, and retention pruning.
  - `GET /api/v1/snapshots`, which returns the manifest.
  - Snapshot status per source in `/api/v1/status`.
- **Frontend:** a `/data` page. It lists each source's latest snapshot, has a list by month,
  shows formats, sizes, checksums and the license, and gives copy-paste examples (bgpkit,
  pybgpstream, DuckDB). It is styled by the installation's theme. At SFMIX that is
  `sfmix/alice-theme@sfmix`, which also gets the page copy.
- **Serving:** Alice can serve `url_base` itself, which is enough for small installs. The docs
  recommend that nginx or a CDN serve the directory directly, so large downloads never tie up
  the Go process and can skip any bot challenge in front of the UI.

### Data portal path

The manifest is what turns many Alices into one dataset. Every installation has the same path
(`<alice>/data/manifest.json`) and schema, so one indexer can crawl the manifests of every IXP
that runs Alice. That indexer could be bgpkit-broker, BGPStream, or a small directory site.
After the feature ships upstream, we propose it to those projects as a collector type. Later,
the same page can hold more public per-IXP history that Alice already sees, such as neighbor
sessions over time and RPKI and filtering statistics over time.

## SFMIX deployment

- **Sources:** only the route servers, `rs-linux` and `rs-openbsd`. Not the `looking_glass`
  collector, and never `quarantine_looking_glass`.
- **birdwatcher memory:** with IPv6 included, birdwatcher on rs-linux peaks at about 1.9 GiB of
  its 2,560 MiB cap. BIRD is protected from memory pressure (see `bird_oom.yml` in
  `sfmix_route_server_linux`).
- **Host:** `alice.sfmix.org/data/` for now. It moves with Alice to lg-web when the doc 009
  follow-up happens.
- **Ansible (`alice` role only):**
  - the snapshot directory, mounted into the container read-write;
  - the `[snapshots]` section in `alice.conf.j2`;
  - an nginx `location /data/` that serves the directory directly, skipping Anubis (machines
    are the audience), with `limit_conn` per IP and no `limit_req`.
  - robots.txt and Anubis let robots fetch the snapshots, the front page and the `/data` page,
    with the few API calls needed to render them. Everything that asks a route server stays
    closed. Browsers are still challenged on both pages, because people need the cookie for
    the rest of Alice.
  - `/llms.txt` and `/agents.txt` (one file, `llms.txt.j2`) point robots at the manifest, as
    does a comment in robots.txt. Deploy them with `--tags alice_nginx`.
  - Nothing changes on the route servers.
- **Monitoring:** Prometheus probes each source's public `index.json` through blackbox_exporter
  (`alice-snapshots` job). Alice rewrites that file only when it publishes a snapshot, so its
  `Last-Modified` is the snapshot's age. `AliceSnapshotStale` fires at 26 h, and
  `AliceSnapshotProbeFailing` when the file can't be fetched. The sources are listed in
  `alice_snapshot_sources` (`group_vars/metrics.yml`).
- **Backups:** the snapshot directory is pushed daily at 02:00 UTC as an incremental client of
  the doc 013 backups, because past snapshots cannot be regenerated. They are kept forever.
- **Cleanup:** once the research group fetches the bulk files, remove their Anubis allowlist
  entry from `group_vars/alice.yml`.

## Live feed (later, not in scope)

The group asked for an ADD-PATH eBGP session to their ASN. We will not run multihop eBGP from
the internet into the production route servers: it shares fate with 214 participant sessions,
and the RS have no internet-facing BGP. It would also be worse data for their purpose,
because the RS strip the action communities on export, and those communities are what
per-member RIB reconstruction needs. The snapshots keep them.

If a real-time feed is ever needed, the general answer is BMP from route servers to a
collector. That is platform-specific and outside Alice's scope.

## Licensing

The aim is one license for the repo, plus one for published data:

| What | License |
|---|---|
| Everything SFMIX writes in this repo | BSD-2-Clause |
| Published data (these snapshots) | CC BY 4.0 |
| Alice changes | BSD-3-Clause, because they are part of alice-lg |

BSD-2-Clause is already the only license we declare for our own code (`looking-glass/`,
`LldpDomAgent`). The repo has no root `LICENSE`, so the portal, website, Ansible and scripts
currently have none. A root BSD-2-Clause `LICENSE` would fix that. Other people have commits here,
so get their OK first. Third-party files keep their own terms: the vendored `netbox-docker`
(Apache-2.0), the website photos (several CC BY, BY-SA and BY-ND variants) and the OpenStreetMap
basemap data. `sfmix/alice-theme` has no license either and should get BSD-2-Clause.

Snapshots get a data license because BSD terms are written for software. They are not stored in
this repo, so the repo itself still has a single license.

## Rollout

1. **Fix the inputs:** the `rs-linux` IPv6 tables (done), then the decoder fixes on the fork, each
   sent upstream as its own small PR.
2. **Build on the fork:** `pkg/snapshots` with golden-file tests, including the hidden-neighbor
   test. Check the output with bgpkit-parser and `bgpdump`. Add the `/data` page and SFMIX theme.
3. **Deploy at SFMIX:** `alice` role changes, `--check --diff`, push. Compare per-family path
   counts with the neighbor counters, check that no hidden or quarantine peer appears, then send
   the research group the manifest URL.
4. **Upstream:** the design issue is open (#234). Send the work as small PRs. Also
   finish PR #143 (hidden neighbors), which is waiting on us for requested changes.
5. **Federation:** propose the manifest to bgpkit-broker and BGPStream.

## Rollout record

2026-12-20, first snapshots:

| Source | Accepted | Filtered | Size | Time to write |
|---|---|---|---|---|
| `rs-linux` | 165,916 | 5,516 | 6.9 MB | 36 s |
| `rs-openbsd` | 165,991 | 5,525 | 9.4 MB | 29 s |
| `looking_glass` | 270,773 | 0 | 10.1 MB | 18 s |

- `looking_glass` was dropped later the same day, and its one snapshot was deleted: we only want to
  publish route server data.
- The two route servers are about 16 MB a day, so roughly 6 GB a year.
- Checked with mrtparse and DuckDB: counts and checksums match the manifest, MRT and Parquet have
  the same routes, and no hidden or quarantine session is in any file.
- MED is common after all: about 95% of the route server paths carry one, nearly all from one
  large peer.
- `rs-openbsd` has no `NO_EXPORT`, because our filters move it to an internal extended community
  (`soo 65535:65281`). `rs-linux` and the collector keep it.
- `rs-linux` sets no RPKI communities on most filtered routes, so their RPKI state is empty there.
- Config keys added while building: `min_size_ratio` (default 0.5) and `publisher_*`. The manifest
  also has `counts` per snapshot.
- Alert and backups added the same day. Doc 013 bundles were always full copies, which does not
  fit an archive that only grows, so incremental clients were added for this.

## Open questions

- **Root `LICENSE`.** Add BSD-2-Clause for the whole repo, once the other contributors agree?
- **Retention.** Keep everything forever (about 6 GB a year), or thin out after a year?
