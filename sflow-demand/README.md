# sflow-demand

Switch-to-switch backbone demand from sFlow, for capacity planning
([design doc 021](../documentation/design_docs/021-backbone-capacity-planning.md)).

Every backbone port samples frames with their VXLAN outer header intact. The
outer source is the switch where a frame entered the backbone, the outer
destination is where it leaves, and the VNI is the VLAN. `sflow-demand` counts
a sample only on the switch that owns the outer destination, so each frame
counts once, and serves:

```
sfmix_backbone_demand_bytes_total{src="switch01.scl02", dst="switch02.sfo02", vni="998"}
```

plus its own health (`sfmix_sflow_demand_*`): datagrams and samples per switch,
samples skipped and why, decode errors, table drops, and gaps in each switch's
datagram sequence numbers (loss anywhere between the switch and here).

It runs behind the pmacct tee on the metrics host, which copies every datagram
to sFlow-RT and to this. The switch map (`--switch-map`, JSON) names each
switch's sFlow agent and VTEP addresses; `topology.py` (Ansible role
`sflow_rt`) writes it from the switches, and `sflow-demand` rereads it when it
changes.

```json
{"switches": [{"name": "switch01.sfo02", "agents": ["10.1.1.15"], "vteps": ["100.64.100.1"]}]}
```

Memory is fixed at start: at most `--max-entries` counters and
`--max-switches` names. Nothing participant-specific is kept, even in memory.

## Build, test, deploy

```bash
cargo test
cargo build --release --target x86_64-unknown-linux-musl   # what Ansible copies
cd ../ansible && pipenv run ansible-playbook deploy_sflow.playbook.yml --vault-password-file ...
```

Tests and the replay tool use made-up datagrams (`src/synth.rs`), never
captures. To try it with the tee and sFlow-RT locally:

```bash
cargo run --release --example replay -- 127.0.0.1:6343 600 30   # datagrams/s, seconds
```
