# AGENTS.md

The monorepo for SFMIX, an Internet Exchange in the SF Bay Area. Much of it
drives **production network devices and servers that other networks and core
Internet infrastructure (root and TLD DNS) depend on**. Treat changes as ops
work with real-world impact.

Run the tests of every component you touch before committing.

## Operating production

- Device changes (Arista EOS, Nokia SR-OS, VyOS, Junos) are applied directly
  on the gear, not through Ansible, and can drop participants' BGP sessions.
  Propose the exact commands and get explicit approval before any config
  change. Read-only `show` commands are fine.
- BGP maintenance is graceful: administratively shut down each neighbor
  first (`birdc disable` / `bgpctl neighbor X down`), record the session
  state, then do the disruptive work and compare afterwards.
- VyOS: `commit-confirm`, then confirm. An unconfirmed commit reboots the box.
- Ansible: pass `--vault-password-file`, preview with `--check --diff`, scope
  with `--tags`/`--limit`, and prefer a `deploy_*.playbook.yml` over
  `push_servers`. Some hosts run unmerged branches; a broad run reverts them.
- Reload services, don't restart them (`docker exec <c> kill -HUP 1`; never
  `docker kill --signal`, which leaves the container down after a reboot).
- Don't build on production hosts. Build locally or in CI, then copy.
- A deploy is done when the **live** result is verified (served cert, HTTP
  200, `systemctl is-active`, metrics scraping), not when the file is on disk.
- AS12276 is the IXP. AS40271 is the separate transit network. Don't mix them.
- New VMs are management-network-only unless they serve a public frontend or
  an ingestion endpoint.

## Data

- NetBox is the source of truth. Fix data there instead of hard-coding
  around it.
- NetBox silently ignores filters it does not know and returns every row. Create
  pynetbox clients with `strict_filters=True` (it does not check `cf_*` names).
- Bulk deletes and updates in NetBox: act on exactly the list of ids the dry
  run printed, abort if the count differs, and compare the table's total count
  before and after.
- This repo is public. Never commit secrets, tokens, `.env` files or
  unencrypted vault material. `*.kmz` and `network-map/atlas_precise/` hold
  NDA'd fiber paths and are never committed.
- Fixtures, tests and doc examples use synthetic participants, never real ones.
- Minimise what participants have to do. Never ask them to renumber to tidy up.

## Code

- Single-instance software: the producer and consumer of every API live
  here. Change a format and update every call site in the same commit; avoid
  backward-compat shims. Unify state instead of layering a cache plus a store.
- Looking glass: crates are named `lg-*`; `lg-server` owns device access, durable state and policy;
  frontends reach it over RPC; `lg-http` is the user HTTP/MCP surface and
  obeys the same per-ASN isolation as the portal.
- The `sfmix-theme` cookie is shared across sfmix.org, the LG, the portal and
  snappy (`sfmix-lang` across all but the portal). Keep them consistent.
- Website copy goes through the `T.html` partial, not literal text in layouts.
- Operator visualizations and reports are local HTML files or committed
  pages, not third-party hosted artifacts.

## Workflow

- Work lands on `main` with linear history (rebase, then fast-forward push);
  no pull requests needed. Do parallel or agent work in a git worktree.
- Non-trivial designs, their reasoning and rollout records go in
  `documentation/design_docs/` (`NNN-slug.md`, `# NNN — Title`, a `Status:`
  line). Repeatable operational procedures go in `documentation/runbooks/`
  (`slug.md`). Both are kept current with reality.
- No AI attribution in commits (no `Co-Authored-By: Claude`, no "Generated
  with" lines).
