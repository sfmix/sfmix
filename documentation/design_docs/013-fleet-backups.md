# 013 — Fleet backups (push to backup01.scl04)

Status: live for NetBox, Teleport, LibreNMS and authentik (login.sfmix.org), 2026-11-10;
Alice's RIB snapshots, 2026-12-20; the portal's `db` volume, 2026-12-22.
Off-site copy and Grafana, 2026-12-23.

## Problem

Nothing in the fleet had an off-host copy. Hypervisors vzdump to their own
local disk (pve01.scl04 not even that), and app state — the NetBox database
above all — existed in exactly one place.

## Design

Each app pushes its own backup set; there is no central backup server pulling
with fleet-wide credentials.

- **Target:** `backup01.scl04` (PVE VM 109). Data lives on a thin 500G zvol on
  pve01.scl04's raidz2 `tank`, ext4 `LABEL=backup` at `/srv/backup`; grow with
  `qm resize 109 scsi1 +NG` and `resize2fs`.
- **Client** (`backup_push` group, `roles/backup_push`): a systemd timer runs
  `sfmix-backup-push`, which runs the host's `backup_push_dump_script` (for
  example `pg_dump`) into `dump/`, tars that plus `backup_push_paths` into one
  `<name>-<UTC stamp>.tar.zst`, and rsyncs it over SSH.
- **Add-only:** each client has its own account on the target, `bk-<name>`, with
  a root-owned `authorized_keys` that forces
  `rrsync -wo -no-del -no-overwrite -munge <root>/<name>/incoming`. The client
  can't read, list, delete or overwrite anything, so a compromised app can't
  destroy its own history.
- **Seal** (`roles/backup_target`, every 10 min, as root): verifies finished
  uploads and moves them into `archive/` (root-owned; readable only by the
  `backup-read` group, see Off-site copy), or into `quarantine/` if
  they fail (see Integrity). It prunes bundles past 30 days but always keeps
  the newest 10, and writes `sfmix_backup_*` textfile metrics.
- **Incremental clients** (`backup_push_incremental_paths`): for archives that only
  ever gain files. Each bundle holds only the files no earlier push carried,
  by mtime, size and path. The client lists those in
  `/var/lib/sfmix-backup-push/pushed`, updated only after a successful rsync, so
  a failed push is caught up by the next one. A restore needs every bundle, so
  the target puts a `keep-forever` marker in the client's directory and the seal
  job never prunes it. The marker stays if the host leaves the inventory.
- **Verify** (weekly, as root): re-checks every sealed bundle's zstd checksum.
- **Alerts** (`rules/backup.rules.yml`):
  - `BackupStale`: one rule per client. Fires when the newest bundle is older
    than `backup_push_max_age_hours` (default 14h, with a 6-hourly schedule),
    or when there is none.
  - `BackupSealerStale` / `BackupVerifyStale`: a timer has stopped completing.
  - `BackupQuarantined`: an upload failed verification.
  - `BackupArchiveCorrupt`: a sealed bundle fails its checksum.

## Integrity

How each stage knows its copy is complete and correct:

1. **Dump** (client): the script runs with `set -e`, so a failed `pg_dump` or
   `tar` aborts the push. `backup_push_verify_script` then checks the dump
   itself before bundling. For NetBox that is a full `pg_restore` to
   `/dev/null`: `--list` only reads the table of contents, while a full restore
   decompresses every data block.
2. **Transfer** (rsync): the receiver writes to a dot-prefixed temp file. It
   compares a whole-file checksum with the sender's, re-sending once on a
   mismatch, and only then renames the file into place atomically. If the
   connection drops, the receiver deletes the temp file. Tested 2026-11-10:
   SIGTERM and SIGKILL of the client mid-transfer left nothing in `incoming/`.
   The push script never passes `--partial` or `--inplace`, which would let a
   partial file appear under its real name.
3. **Seal** (target): a non-dot file in `incoming/` is a complete upload. The
   seal job first makes it root-owned and read-only, then runs `zstd -t`. The
   zstd frame checksum (XXH64) was computed over the content when the bundle
   was made on the client, so this check is end to end. It also catches a
   client that sent garbage or a partial file on purpose: rrsync can't forbid
   `--partial`. Failures go to `quarantine/` and are never archived.
   Temp files idle for more than a day are dead (only a crashed receiver
   leaves them) and are deleted.
4. **At rest**: the weekly verify re-runs `zstd -t` over the archive. The zvol
   underneath is also covered by ZFS checksums and the monthly scrub.

The client pins the target's host key (`/etc/ssh/sfmix_backup_known_hosts`),
and the target learns the client's key in the same playbook run
(`deploy_backups.playbook.yml`: client keys → target → client timers).

## Off-site copy

**momo is jof's home NAS.** It pulls the sealed bundles every 6 hours. It is outside SFMIX's
sites, on its own disks, and covers the scl04 sources too.

- **Pull, read-only.** `backup_target_reader_keys` (`group_vars/backup.yml`)
  lists the keys that may log in to backup01 as `bk-offsite`, with
  `rrsync -ro -no-del` as the forced command. The account is unprivileged and only in
  `backup-read`, so it can read `archive/` and change nothing. It needs no
  route from SFMIX to the NAS. backup01's UFW admits it by address.
- **Add-only there as well.** The puller checks size and zstd checksum, never replaces a
  bundle it has, and doesn't follow deletions, so losing or emptying backup01
  leaves the copy intact.
- **Retention there:** everything for 7 days, daily to 14 days, weekly to 8
  weeks, monthly to 24 months. `keep-forever` clients keep every bundle.
- **It holds every secret in the bundles** (Teleport's CAs, authentik, NDA'd
  routes), on encrypted disks and readable by root only. To cut it off, remove the key
  and rerun `deploy_backups.playbook.yml`.
- A new client is picked up by itself. Staleness alerts go to the NAS's owner.
- **To restore from it** when backup01 is gone, ask jof for the bundle, then follow the
  app's section below.

## Adding an app

Put the host in `backup_push`, then set `backup_push_paths` /
`backup_push_excludes` / `backup_push_dump_script` /
`backup_push_verify_script` in its group_vars, then run
`deploy_backups.playbook.yml`. If the host is outside the UFW admin allow-list,
add its addresses to `backup_push_source_addrs`. A big backup set can push
less often: set `backup_push_on_calendar` and `backup_push_max_age_hours`
together (LibreNMS: daily, 30h), then also rerun
`push_servers.playbook.yml --tags prometheus` so `BackupStale` picks it up.

For an archive that only grows, use `backup_push_incremental_paths` instead of
`backup_push_paths`.

## Clients

| Client | Schedule | Bundle | Contents |
|---|---|---|---|
| netbox.sfo02 | 6-hourly | ~22M | `pg_dump`, `/srv/netbox/shared` |
| teleport | 6-hourly | — | SQLite snapshots + `tctl get all`, `/etc/teleport.yaml`, `/var/lib/teleport` |
| librenms | daily 11:20 UTC | ~1G | `mariadb-dump`, RRDs (flushed from rrdcached first), `.env`, `config.php` |
| login (authentik) | 6-hourly | ~69M | `pg_dump` in the compose `postgresql` container, `/opt/authentik/{.env,docker-compose.yml,media,certs,custom-templates}` |
| alice | daily 02:00 UTC | ~16M, incremental | `/var/lib/alice/snapshots` (doc 017) |
| portal | 6-hourly | small | SQLite online backup of `db.sqlite3`, the rest of the compose `db` volume (circuits snapshot, map, carrier route files from doc 020: NDA'd), `docker-compose.yml` |
| metrics.sfo02 (Grafana) | 6-hourly | small | SQLite online backup of `grafana.db`, `/opt/grafana/{provisioning,faceplates}`; no metrics or logs |

## Restore (NetBox)

On the target, as root, pick a bundle in `/srv/backup/netbox.sfo02/archive/`
and copy it to the restore host. Then:

    tar --zstd -xf netbox.sfo02-<stamp>.tar.zst
    # srv/netbox/shared/: configuration.py, generated_secret_key,
    #   generated_secret_pepper (API tokens are useless without it), media/, scripts/
    sudo -u postgres createdb -O netbox netbox_restore
    sudo -u postgres pg_restore -d netbox_restore --no-owner --role=netbox dump/netbox.pgdump

## Restore (Teleport)

The backend holds the cluster CAs, so a restore keeps every enrolled node and
user cert valid. A bundle from `/srv/backup/teleport/archive/` has
`etc/teleport.yaml` and `var/lib/teleport/` (host_uuid, audit log, session
recordings; without the live DBs) plus, in `dump/`, `backend.sqlite` and
`proc.sqlite` (online-backup snapshots that pass `integrity_check`) and
`resources.yaml` (`tctl get all --with-secrets`).

Same Teleport version (or one major newer), as root:

    systemctl stop teleport
    tar --zstd -xf teleport-<stamp>.tar.zst -C /restore
    cp /restore/etc/teleport.yaml /etc/
    rsync -a /restore/var/lib/teleport/ /var/lib/teleport/
    install -m600 /restore/dump/backend.sqlite /var/lib/teleport/backend/sqlite.db
    install -m600 /restore/dump/proc.sqlite /var/lib/teleport/proc/sqlite.db
    rm -f /var/lib/teleport/{backend,proc}/sqlite.db-journal
    systemctl start teleport

If the SQLite snapshots won't load (for example, a much newer Teleport), bootstrap an empty
`data_dir` from the export instead. This keeps the CAs, users, roles and tokens but loses the audit
history: `teleport start --config /etc/teleport.yaml --bootstrap dump/resources.yaml`
(once), then start the service normally.

## Restore (LibreNMS)

Same retrieval, from `/srv/backup/librenms/archive/`. On the restore host,
with polling stopped (comment out `/etc/cron.d/librenms`, stop
`librenms-scheduler.timer` and `rrdcached`), as root:

    tar --zstd -xf librenms-<stamp>.tar.zst      # as root: keeps owners/modes
    # .env carries APP_KEY: without it, encrypted settings in the DB are lost.
    cp -a opt/librenms/.env opt/librenms/config.php /opt/librenms/
    rsync -a opt/librenms/rrd/ /opt/librenms/rrd/
    mariadb librenms <dump/librenms.sql
    sudo -u librenms /opt/librenms/lnms migrate --force

RRDs are raw x86_64 files, so restore onto x86_64. The dump has no
`CREATE DATABASE`, so it can be loaded into a scratch database to inspect it.

## Restore (authentik)

Bundles are in `/srv/backup/login/archive/`. Postgres runs inside the compose
project, so the dump is restored into a fresh `postgresql` container. Keep
`AUTHENTIK_TAG` at the version in `dump/images.txt`: the schema must match it,
and migrations only run forward.

    tar --zstd -xf login-<stamp>.tar.zst
    # opt/authentik/: .env (AUTHENTIK_SECRET_KEY decrypts stored secrets; PG_PASS),
    #   docker-compose.yml, media/, certs/, custom-templates/
    cp -a opt/authentik/. /opt/authentik/      # database/ empty or absent
    cd /opt/authentik && docker compose up -d postgresql
    docker compose exec -T postgresql sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --clean --if-exists' <"$OLDPWD/dump/authentik.pgdump"
    docker compose up -d

## Restore (portal)

Bundles are in `/srv/backup/portal/archive/`. Secrets come from the Ansible
vault, so a fresh `deploy_portal.playbook.yml` rebuilds everything but the
volume. With the containers stopped:

    tar --zstd -xf portal-<stamp>.tar.zst
    V=/var/lib/docker/volumes/ixp_portal_db/_data
    rsync -a var/lib/docker/volumes/ixp_portal_db/_data/ "$V/"
    cp dump/portal.sqlite3 "$V/db.sqlite3"
    cd /opt/ixp_portal && docker-compose up -d

The bundle holds carrier route files under NDA (doc 020), so a restore copy is
as sensitive as the portal itself: delete it when done.

## Restore (Grafana)

Bundles are in `/srv/backup/metrics.sfo02/archive/`. Run the metrics host's
Ansible first (container, plugins, settings); `dump/image.txt` has the Grafana
version, and an older one can't open a newer database. Then, as root:

    tar --zstd -xf metrics.sfo02-<stamp>.tar.zst
    docker stop grafana
    rm -f /opt/grafana/grafana.db-wal /opt/grafana/grafana.db-shm
    install -o nobody -g nogroup -m 640 dump/grafana.sqlite3 /opt/grafana/grafana.db
    rsync -a opt/grafana/ /opt/grafana/
    docker start grafana

## Restore (Alice snapshots)

Copy every bundle from `/srv/backup/alice/archive/` to the restore host and
unpack them oldest first, so that the newest manifest and indexes win:

    for b in alice-*.tar.zst; do tar --zstd -xf "$b"; done
    rsync -a var/lib/alice/snapshots/ /var/lib/alice/snapshots/
    chown -R 65534:65534 /var/lib/alice/snapshots
    docker restart alice

Every file's sha256 is in its source's `index.json`. If a bundle was lost or
quarantined, delete `/var/lib/sfmix-backup-push/pushed` on Alice and start
`sfmix-backup-push`: that pushes everything again.

## Limits

- `backup01` shares the `tank` pool with pve01.scl04's own guests. It is
  off-site for sfo/fmt sources, but only protects scl04 sources against
  mistakes, not against losing the host; the off-site copy covers that.
  authentik (login.sfmix.org, VM 105) and the portal are scl04 sources.
- `tank` is 8 aged ST4000DM000 drives in raidz2, and nothing alerts on SMART
  state yet. Pool-state alerts: `ansible/roles/prometheus/templates/rules/node.rules.yml.j2`.
