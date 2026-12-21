# Development IXP

Local copies of parts of the IXP, for working without touching production.

| Directory | What | State |
|---|---|---|
| `virtual_network/` | The switch fabric in containerlab, built from the live configs | Current |
| `netbox-docker/` | Subtree of netbox-community/netbox-docker | **Stale:** NetBox 3.4, production runs 4.7 |
| `monitoring/` | LibreNMS and Grafana | **Stale:** expects an older lab at 10.10.0.0/24 |

Start with [`virtual_network/README.md`](virtual_network/README.md). It needs an x86_64 machine; all 14 switches
together use about 16 GB of RAM.

For portal and looking glass development, use their own fixtures instead (see `AGENTS.md`).
