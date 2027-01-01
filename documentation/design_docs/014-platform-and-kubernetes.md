# 014 — Platform strata and Kubernetes

Status: draft for review (2026-12-31); partly built. The cluster running today
(k8s01.{sfo02,scl04,fmt01}, VLAN 203, built 2026-11-23) has an older layout
that puts internal traffic on the fabric; see "What is running today". The
private/public design below replaces it and is not built. The S2 platform
services are a proposal.

This document has grown long. We plan to compress it later, once the design has
settled.

## Why

Two problems with one answer.

Every new service today gets its own hand-built VM. That is a lot of kernels
to patch, a lot of per-service Ansible, and a lot of overhead for workloads
that are mostly a container and a port. The donated DL360 Gen9s are the first
hosts with real headroom (64 threads each, fast local SSD), so a small
Kubernetes cluster can hold the stateless services, with rolling deploys and
replicas spread across sites.

But "put it on Kubernetes" is only safe if it is equally clear what may *not*
go there. An IXP's route servers must not depend on a cluster whose control
plane depends on the exchange network. So this document defines the layers
and their dependency rules first, and the cluster second.

We are an IXP, so the cluster is addressed the way we address everything
else: with dynamic routing. That removes the usual problem of a multi-site
cluster (no shared L2 for ARP-based virtual IPs) and makes pod and service
addresses ordinary routed prefixes.

## Principles

- **Dependencies point down.** A service may depend only on strata strictly
  below it. An arrow pointing up is a bug, not a trade-off.
- **Simple and discoverable beats clever.** A volunteer network engineer
  should be able to read the repo and the routing table and understand what
  is happening. This rules out designs whose debugging requires specialist
  tooling.
- **Private by default.** Workloads, etcd, kubelet and internal VIPs live in
  the management domain, which is more resilient than the exchange fabric.
  See "Why the management domain is the primary path".
- **Public by choice.** A workload that serves the internet runs on separate
  public worker VMs and uses the WAN for its traffic. A pod is private or
  public, never both.
- **The boundary is crossed on purpose.** Every flow between the two is listed
  in the repo. Anything not listed is dropped.
- **Overload on one side does not stop the other.** The two sides share no
  kernel, and the link between them is capped.
- **Same pattern everywhere:** the two core sites (sfo02, fmt01) are hubs that
  accept BGP clients from a `bgp listen range`; every spoke lists just the two
  hubs. Adding a site never touches another site's config.
- **Use the networks we have.** One management LAN per site; no new VLANs.
- **One private ASN per site and pool.** No iBGP anywhere in this design.
- **Plain Linux routing on the nodes:** FRR does all routing; the CNI does
  only local bridging and address assignment. No overlay, no stretched-L2
  dependency, no CNI-specific BGP layer.

## Why the management domain is the primary path

Decided 2026-11-26. Reliability is the paramount property, and the mgmt-gw is
the only device at each site with **two independent underlays**: the inband
path (OSPF over VLAN 200, across the exchange fabric) and the OOB WireGuard
mesh over commodity transit. Those fail independently — an SFMIX fabric fault
and an internet fault are not the same event — so routing internal traffic
through the management domain means a partition needs both down at once.

That matters more than it first appears, because **etcd cannot split-brain**:
Raft makes the minority side unavailable, never divergent. The residual
hazards are a partitioned node's pods being rescheduled while the originals
keep running, and anycast VIP divergence. Both get rarer in direct proportion
to how rare partitions are — so a dual-underlay path beats a fast single one.

A stretched L2 has exactly one path. If the stretch breaks the segment is
simply gone, and `host-gw`'s kernel routes do not withdraw when the L2
disappears; they blackhole rather than reroute. Relying on L2 stretching also
does not scale. The exchange is built on L3 routing and the cluster's
internals should be too.

**The accepted cost: the mgmt-gws are all-CPU and top out around 200 Mbit.**
Private traffic between nodes, including cross-site pod-to-pod, passes through
one. That is acceptable for private workloads, which are mostly small HTTP
services, exporters and bots. Public traffic does not take this path: it goes
straight between the edge-gws and the public workers.

**The fabric is still involved, as one of two paths.** The inband path (VLAN
200) rides the same exchange fabric as VLAN 203. Losing the fabric therefore
moves private traffic to WireGuard rather than leaving it untouched. That case
has to be tested, not assumed (see Rollout).

**A degraded path is not a partition, and can be worse.** When the inband path
drops and traffic shifts to a tunnel, etcd keeps exchanging heartbeats over a
far slower link. If that tunnel congests, latency can cross the election
timeout and the cluster flaps leaders instead of failing cleanly. Mark etcd and
API traffic and schedule it ahead of bulk on the tunnel path. See "QoS and
MTU".

## Infrastructure strata

```
┌─ S4  pods ────────────────────────────────────────────────────┐
│  private and public pods, never on the same node              │
│  identity: SPIFFE ID from namespace/ServiceAccount            │
└──────────────────────────┬────────────────────────────────────┘
┌─ S3  kubernetes nodes (VMs) ─────────────────────────────────┐
│  private: k8s01.{sfo02,scl04} · k8s01.fmt01 (witness)         │
│  public:  k8s-pub01.{sfo02,scl04}                             │
│  identity: SPIFFE ID per node                                 │
└──────────────────────────┬────────────────────────────────────┘
┌─ S2  platform VMs ───────────────────────────────────────────┐
│  see sublayers below                                          │
│  identity: SPIFFE ID per VM, registered from NetBox           │
└──────────────────────────┬────────────────────────────────────┘
┌─ S1  hypervisors (bare metal) ───────────────────────────────┐
│  pve01.sfo02 · pve02.scl04 · pve0{1,2}-{sfo,fmt} · pve01.scl04│
│  identity: SPIFFE ID per host                                 │
└──────────────────────────┬────────────────────────────────────┘
┌─ S0  physical + network ─────────────────────────────────────┐
│  edge-gw · mgmt-gw · switches · PDUs · iLO/BMC · VLAN 203     │
│  time (NTP from the site mgmt-gw)                             │
│  identity: device credentials, configured directly on the gear│
└───────────────────────────────────────────────────────────────┘
```

The diagram is not exhaustive; it names enough of each stratum to place the
rest by analogy.

### S2 in detail

A single flat S2 hides the dependency cycles that matter, so it has an
internal order of its own:

| sub | layer | contents | may depend on |
|---|---|---|---|
| **S2.0** | Naming | `ns1` authoritative DNS | S1/S0 only |
| **S2.1** | Identity | SPIRE server | S2.0 |
| **S2.2** | Durable state | Garage object store, `backup01.scl04` | S2.0 |
| **S2.3** | Secrets & artifacts | OpenBao, container registry | S2.0–S2.2 |
| **S2.4** | Record & human access | NetBox, authentik, Teleport, Prometheus/Loki/Thanos | S2.0–S2.2 |

Two rules fall out of this ordering:

- **SPIRE sits below OpenBao, never beside it.** Making OpenBao's PKI engine
  the SPIRE upstream CA while OpenBao authenticates workloads by SPIFFE ID is
  a deadlock on cold start. SPIRE is self-rooted and never calls OpenBao.
- **The exchange plane is pinned to S2.0.** `rs-linux`, `rs-openbsd` and
  `rpki-linux` may hold no runtime dependency above naming. They are
  structurally S2 but pinned to the bottom of it by policy.

NetBox sits at S2.4, above most of what it configures. That is not an
inversion, because of the next section.

### The operator path is outside the strata

Ansible run from an operator's workstation, direct SSH, ProxyJump via
`shell.sfmix.org`, and the iLO/console path are **not** a stratum. They are
the out-of-band construction and repair path.

This is why `rs-linux` can be *configured from* NetBox without *depending on*
NetBox: the dependency is build-time and mediated by an operator, not a
runtime call. The same applies to SPIRE registration entries derived from
NetBox — NetBox being down stops new registrations, not the issuance of SVIDs
for anything already registered.

It is also the bootstrap answer: the whole stack is constructible from a
laptop plus GitHub.

Two corollaries:

- **The break-glass path must never route through the strata.** Ansible uses
  direct SSH, not Teleport, and that must stay true. Teleport is an S2.4
  convenience, not the repair path.
- **Monitoring is inherently inverted** (S2.4 watching S2.0). Accept it, but
  the alert egress path must not traverse Kubernetes.

### Never on Kubernetes

**Never — circular dependency.** The moment the exchange's control plane
depends on a cluster whose control plane depends on the exchange network, a
routine partition becomes an unrecoverable one.

- Route servers (`rs-linux`, `rs-openbsd`)
- `ns1` authoritative DNS
- RPKI validators
- SPIRE server, OpenBao, the container registry
- `backup01.scl04` and the Garage nodes

**Never — observability rule.** *Whatever tells you the cluster is broken must
not run on the cluster.* That covers Prometheus and Alertmanager (the alerting
path) and Loki (where you look to diagnose a break). The Thanos query and store
layer is the historical read path and could move, for little gain. Independent
of the rule, metrics.sfo02 is a memory-hungry, carefully tuned workload with a
30d local TSDB, which would become a node-pinned local-path volume on a single
consumer SSD.

**Not yet, but no structural objection.** Teleport. It is stateful, and losing
it during a cluster incident costs a convenience rather than a recovery path,
because Ansible reaches hosts over direct SSH and ProxyJump rather than through
it. Sequence it late.

Note that migrating a VM into the cluster *on the same hypervisor* does not
free memory there — it reclaims a kernel and some slack and improves
bin-packing. The consolidation win is operational, not capacity.

Kubernetes gets *workloads*: portal, lg-http, obscreen, exporters, bots,
sensor and DAS processing.

## Threat model

In scope: credential sprawl across hosts and the repo, one compromised
workload reading another's secrets, accidental disclosure in git or logs, and
auditability of secret access.

Out of scope: physical theft of a powered-off disk or host. SFMIX hosts have
no full-disk encryption, and OpenBao's unseal key is stored on the host it
unseals, so possession of a host — or root on its hypervisor — yields every
secret that host holds. Equipment is in access-controlled colocation
facilities, and the operational cost of the alternative (no unattended
reboots) is judged higher than the benefit.

`backup01.scl04` aggregates every service's secrets into one place and is
therefore the highest-value single target under this model. It stays
mgmt-only with tight access rather than encrypted.

## Identity: SPIRE

One trust domain, `spiffe://sfmix.org`, spanning bare metal, VMs and pods.
The payoff is that a service running on a VM and the same service running in
a pod hold comparable identities, so moving it is a policy edit rather than a
re-plumb.

| stratum | attestation | notes |
|---|---|---|
| S1 hypervisors, S2/S3 VMs | `x509pop` | per-host cert issued by Ansible from a small internal CA |
| S4 pods | `k8s_psat` + `spire-controller-manager` | `ClusterSPIFFEID` maps namespace/ServiceAccount to SPIFFE ID; SVIDs mounted by the SPIFFE CSI driver |

- **SPIRE has its own self-signed root.** `KeyManager = "disk"` on
  `/var/lib/spire`. Not `memory`, which regenerates the CA on every restart
  and invalidates the trust bundle every agent holds.
- **NetBox is the registrar.** A reconciler syncs NetBox VM and device records
  into SPIRE registration entries, in the same idiom as the existing
  NetBox-driven syncers. Proxmox VMID and host appear as selectors.
- There is no Proxmox node attestor upstream; `x509pop` with Ansible-issued
  certs is the substitute. `join_token` works but is a bearer secret.

## Secrets: OpenBao

OpenBao (Apache-2.0; Vault is BUSL) on three VMs across three sites, Raft
storage. Its value here is per-workload policy, rotatable credentials, an
audit trail and one place to revoke — not encryption at rest, which the
threat model above explicitly forgoes.

- **Auto-unseal at boot.** A systemd unit reads the unseal shares from a
  root-only file and posts them. Authoritative copy in 1Password, matching how
  the Ansible vault password is already handled. (Check whether the OpenBao
  version in use has since gained a native static seal that removes the
  wrapper.)
- **Raft storage has the same fsync profile as etcd.** See the fsync table
  below; the same Optane fix applies, and `pve01-fmt`'s empty M.2 slot is
  therefore load-bearing for two Raft systems.
- **No component may require OpenBao at boot.** A seal is then a degraded
  state, not an outage.

### Human access

- **Native `oidc` auth against `login.sfmix.org`**, with `ui = true`. Not the
  authentik outpost proxy: OpenBao must know which human is calling in order
  to select a policy and write a meaningful audit entry, and behind
  forward-auth every request looks like one identity.
- **authentik groups map to OpenBao policies** via `groups_claim`, so group
  membership is the whole access-control surface. The authentik provider needs
  its group scope mapping.
- Verify the redirect-URI paths against the deployed OpenBao version; the UI
  routes inherit Vault's naming.
- **Break-glass needs no standing credential.** Revoke the initial root token
  once OIDC works; the unseal keys in 1Password can regenerate one with
  `operator generate-root`.

### Machine access

Workloads authenticate by SPIFFE JWT-SVID (AppRole before SPIRE exists),
**never through authentik**. If machine auth ever routes through SSO, an
authentik outage becomes a fleet outage.

### Audit

- **Enable two audit devices**, `file` and `syslog`. OpenBao inherits Vault's
  fail-closed behavior: if every audit device fails to write, it stops serving
  requests. A full disk must not be able to wedge the secrets store.
- The audit log HMACs sensitive values, so it is safe to ship off-box through
  the existing journald → Alloy → Loki path on metrics.sfo02. Mind the 200M
  journald cap if the syslog device goes through journald.

### Policies as code

A static service listing in the monorepo is the source of truth, rendering
OpenBao policies, SPIRE registration entries and the authentik group for each
service from one entry. Paths stay flat and greppable (`secret/<service>/...`,
one policy per service); no Vault-style namespaces.

## Container images

Two independence requirements that are easy to confuse:

- **GitHub/ghcr.io unavailable** → the internal registry serves. Daily
  operational independence.
- **Internal compute destroyed** → rebuild from GitHub and public registries.
  Bootstrap path.

Which gives one invariant: **every image exists in at least two of
{ghcr.io, internal registry, upstream origin}**, and everything in the
internal registry is reproducible from the monorepo.

- Build in public on GitHub Actions, push to ghcr.io.
- **Internal registry** (Distribution `registry:2`) with its S3 backend
  pointed at the existing Garage cluster, one frontend per core site over one
  bucket. Authoritative for what Kubernetes pulls.
- **Mirror everything**, third-party images included (postgres, openbao,
  registry itself). "Independent of GitHub" is worthless if it leaves a
  dependency on Docker Hub.
- **Promotion by digest**: `skopeo copy` from ghcr.io, digests pinned in the
  repo, so a deploy or a pod restart never needs the public internet.
- **containerd mirror fallback** in `/etc/rancher/k3s/registries.yaml`:
  local-site registry → other-site registry → ghcr.io. A dead cache degrades
  to a slow pull, not an outage.
- **Bootstrap trap:** the registry's own image comes from an Ansible-placed
  tarball (`podman load`), never a pull.

## The cluster

### Shape

One cluster, two pools of nodes:

```
                internet                 |        management domain
                   │                     |
   edge-gw.sfo02 ──┴── edge-gw.fmt01     |   mgmt-gw.sfo02 ◄──► mgmt-gw.fmt01 (hubs)
         │    AS 12276     │             |         ▲                  ▲
 ════════╧══ VLAN 203 ═════╧════════     |         └─ mgmt-gw.scl04 ──┘ (spoke)
      │ WAN leg        │ WAN leg         |         │ existing site management LANs
 k8s-pub01.sfo02   k8s-pub01.scl04       |   k8s01.sfo02  k8s01.scl04  k8s01.fmt01
      │ inner leg      │ inner leg       |   (server)     (server)     (etcd witness)
      └────────────────┴─ site mgmt LAN ─┼─► hypervisor firewall ─► listed crossings only
         public pods                     |      private pods
```

Why separate nodes rather than both kinds of pod on shared nodes: pods on one
node share its kernel, so a flood that exhausts packet processing or connection
tracking starves etcd and kubelet however the routes are arranged. A VM is also
a stronger security boundary than a container.

Why one cluster rather than two: a second control plane is a lot to run for a
handful of services. The cost is that public workers are cluster members; see
Security. Moving the public pool to its own cluster later would not change the
addressing or the crossings.

### Nodes

| node | host | role | vCPU | RAM | disk |
|---|---|---|---|---|---|
| k8s01.sfo02 | pve01.sfo02 (DL360) | server + private pods | 16 | 10 GiB | 200 GiB |
| k8s01.scl04 | pve02.scl04 (DL360) | server + private pods | 16 | 16 GiB | 200 GiB |
| k8s01.fmt01 | pve01-fmt (Atom) | etcd only, no pods | 2 | 4 GiB | 32 GiB |
| k8s-pub01.sfo02 | pve01.sfo02 | agent, public pods | 8 | 6 GiB | 50 GiB |
| k8s-pub01.scl04 | pve02.scl04 | agent, public pods | 8 | 8 GiB | 50 GiB |

The DL360 RAM figures divide what the two existing node VMs hold today (16 and
24 GiB). They are starting points.

| node type | NIC | network | use |
|---|---|---|---|
| private | single | site management LAN | everything |
| public | WAN leg | VLAN 203 `K8S-FABRIC` | public traffic, default route |
| public | inner leg | site management LAN, filtered by the hypervisor | API, node administration, listed crossings |

- **Private nodes have no fabric leg at all.** They cannot bridge the two
  domains by mistake.
- **Nodes use the site's existing management LAN,** like every other internal VM.
  A separate node VLAN was considered and dropped: it would mean switch, bridge
  and mgmt-gw changes at each site to isolate VMs we already trust.
- **Public workers are the exception that needs a fence,** because that LAN also
  holds iLOs, PDUs and hypervisors, and neighbours on a LAN reach each other
  without passing the mgmt-gw. The fence is the Proxmox firewall on the VM's
  inner NIC. It runs on the hypervisor, so a compromised VM cannot change it.
- **The inner leg is capped at about 100 Mbit** with Proxmox's `rate=` on the
  VM NIC, below the mgmt-gw's ~200 Mbit ceiling. Verify the cap applies in both
  directions.
- **Public VMs get a lower CPU weight** (`cpuunits`) than the private VM on the
  same host. The DL360s have 64 threads, so this only matters under a flood.

Sizing notes:

- **RAM is the constraint, not CPU.** Both DL360s have 31 GiB. pve01.sfo02 also
  runs metrics01 and teleport and has about 10 GiB free. More DDR4 RDIMMs is the
  cheapest upgrade.
- **pve01.sfo02 needs a new SSD first.** Its 2 TB `tank` SSD hung twice on
  2026-12-02 and is to be retired. Guest disks were moved to the 117 GB root
  pool (67% full on 2026-12-31), which cannot hold this layout.
- **Local disks have no redundancy** on either DL360. Losing one means
  rebuilding that node from the cluster: fine for stateless workloads and etcd,
  not for persistent volumes. Keep state off the cluster at first.

**Why not pve02-fmt** for any member: its Samsung 870 QVO pair was at ~90%
endurance used on 2026-09-20, burning ~0.9 P/E cycles per day — roughly five
months of life left at that rate. Both drives have taken identical writes
over identical hours, so the mirror protects against an independent failure,
not the correlated one that is actually coming. It also runs librenms.
pve01-fmt's QVOs are at 40–41% and it has 39 of 62 GiB free.

#### What each host needs

| host | management LAN | VLAN 203 |
|---|---|---|
| pve01.sfo02 | `vmbr0`, in place | `vmbr2`, in place (10G, two switches); public VM only |
| pve02.scl04 | `vmbr0`, in place | `vmbr1`, in place (bond1/`ae1`, 2x1G); public VM only |
| pve01-fmt | `vmbr0`, in place | remove from the witness |

No switch or bridge changes. The one host change is turning on the Proxmox
firewall on both DL360s:

- Enabling it for the datacenter also enables it for the host, with a
  default-drop input policy. Set `enable: 0` in `host.fw` **first**, so only
  guest rules take effect.
- It acts only on NICs with `firewall=1`. Set that on the public VMs' inner NIC
  and nowhere else, so metrics01 and teleport are untouched.
- Keep the iLO console open for the change.

### Placing workloads

| kind | where it runs | examples |
|---|---|---|
| **Private** (default) | private pool | bots, exporters, internal tools |
| **Public** | public pool only | self-contained public services |
| **Split** | public frontend, private backend, one listed crossing | looking glass: `lg-http` in front of `lg-server` |

An app that serves the public but cannot be split stays private behind a small
shared reverse proxy, which is itself a public workload. That proxy is for
those apps only. Other public services are reached directly.

Enforcement:

- Public nodes carry the taint `sfmix.org/domain=public:NoSchedule` and a
  matching label. Without a toleration, a pod cannot land there.
- A namespace is labelled `sfmix.org/domain: public` or `private`; no label
  means private. A `ValidatingAdmissionPolicy` (built in, no extra controller)
  requires pods in a public namespace to select the public pool, and rejects
  pods in any other namespace that tolerate the taint or set `nodeName`.
- System DaemonSets that must run on both pools are named exceptions.

**High-bandwidth services stay on VMs, starting with snappy.** It is all-public
in spirit, but:

- It has AS40271 addresses and its own link to cr1. In the cluster it would sit
  behind the AS12276 edge-gws and measure a different path.
- A speed test could fill the public pool's links and starve its neighbours.
  scl04 has 2x1G, with 1 Gbit per flow.
- Its role tunes the host's network stack.

### Crossing the boundary

One file in the repo lists every allowed flow: source, destination, port and
why. It is the source for all three enforcement points:

| where | what it enforces |
|---|---|
| **Proxmox firewall** on the public VM's inner NIC | default drop, both directions. Allows listed addresses and ports only |
| **public node** firewall | pods may use the inner leg only for listed flows |
| **`NetworkPolicy`** on the private backend | which public pods may connect |

The first is the fence that holds if the node itself is compromised. No mgmt-gw
firewall change is needed.

**What the hypervisor can and cannot see.** Inside the cluster, kube-proxy
rewrites a service address to a backend pod address before the packet leaves
the public node. For a backend in the cluster the Proxmox firewall therefore
sees a pod address that changes on every deploy, and can only match "private pod
ranges on port X". The `NetworkPolicy`, enforced on the private node, is what
ties the flow to one backend. For a destination outside the cluster (NetBox,
`lg-server`), the Proxmox firewall matches the exact address and port.

Flows every public node needs:

| from | to | port | why |
|---|---|---|---|
| public nodes | private server nodes, API VIP | tcp/6443 | kubelet, kube-proxy, k3s agent tunnel |
| public CoreDNS | private server nodes | tcp/6443 | service discovery |
| public nodes | site mgmt-gw | BGP, BFD | inner-leg routes |
| private nodes, Prometheus | public nodes and pods | kubelet and listed metrics ports | monitoring |
| admin hosts | public nodes | tcp/22 | operations |
| public nodes | internal registry, log collector | listed ports | images, logs |

#### Private pods reaching the internet

- Each private namespace has a default-deny egress `NetworkPolicy`. Internet
  access is allowed per namespace.
- It goes via the site mgmt-gw, which translates IPv4 as it does for the rest
  of the management network. The rule is source-agnostic, so pods need no new
  NAT rule.
- **Today that is the site's OOB circuit**, measured at about 8 Mb/s at sfo02.
  Image pulls should come from the internal registry, filled by a job on a host
  with a public uplink.
- **IPv6 has no internet path yet at the three cluster sites.** Doc 011 (VLAN
  202) provides one, and faster IPv4. It is not a prerequisite. When built,
  management internet access crosses the edge-gws; congestion there does not
  trigger the OOB fallback, only a lost BGP session does. Internal traffic is
  unaffected either way.

### etcd and the fmt01 witness

etcd fsyncs its log on every write and wants p99 fsync under 10 ms. Measured
2026-11-15, 200 × `fdatasync` of 2.3 KB (similar to an etcd log write):

| pool | p50 | p99 |
|---|---|---|
| pve01-fmt `rpool` (Samsung 870 QVO mirror) | 98 ms | 231 ms |
| pve02-fmt `rpool` (Samsung 870 QVO mirror) | 103 ms | 224 ms |
| pve01.sfo02 `tank` | 1.0 ms | 1.5 ms |
| pve02.scl04 `tank` | 1.0 ms | 1.5 ms |

A write commits once the leader and one follower have it on disk. So the slow
fmt01 member:

- **does not matter** while both DL360 members are up and one of them leads;
- **slows every write to ~100–250 ms** while a DL360 member is down (the API
  keeps working; heartbeat 100 ms / election 1 s means no election storms);
- **slows every write while it is the leader.** etcd has no leader priority;
  move leadership with `etcdctl move-leader` if it ever wins.

Fix: pve01-fmt (Supermicro A2SDi-TP8F) has an **empty M.2 PCIe slot**. A
small power-loss-protected device (Intel Optane P1600X 58 GB, ~$40–60) as a
dedicated pool for this VM takes fsync under 1 ms. Used instead as a `log`
vdev for `rpool`, it also helps alice. Do it before relying on the cluster.

etcd does not split-brain. On a partition the majority side keeps a leader and
keeps serving; the minority side has no leader and refuses writes *and* reads,
because normal etcd reads are linearizable and need a quorum round-trip. The
failure mode is unavailability, never divergence.

What that means for workloads: **kubelet is autonomous.** Pods already running
keep running, container restarts keep working, and FRR keeps advertising from
its existing state. A partitioned site keeps serving traffic; it just cannot
schedule, scale or self-heal. The hazard is the majority side rescheduling a
partitioned node's pods after the eviction timeout while the originals still
run — harmless for stateless HTTP, which is one more reason stateful
singletons stay off the cluster.

Rules for the witness VM:

- **Exclude it from pvesr replication** on the FMT01-01 cluster. Replication
  freezes the guest filesystem every 15 minutes, which stalls etcd, and a
  copied etcd member is useless anyway.
- No vzdump either (snapshot mode freezes the guest the same way). Back up
  etcd with its own snapshots (k3s `etcd-snapshot`), pushed to backup01.scl04
  like doc 013.

### Third site

The third DL360 (NetBox 216, `incoming-dl360g9-3`, status `inventory`) would
go to **fmt01**, but that rack is busy; **scl02** is the fallback. Latency is
fine either way:

| from | to mgmt-gw.fmt01 | to mgmt-gw.scl02 |
|---|---|---|
| pve01.sfo02 | 1.8 ms | 1.7 ms |
| pve02.scl04 | 2.9 ms | 1.2 ms |

Measured site-to-site RTT is 2.1–3.1 ms, far inside etcd's defaults.

When it is racked it becomes a full member and the witness retires. **Add
the new member first, then remove the witness** (four members briefly,
quorum 3, still tolerates one failure).

**Not pve01.scl04** for any member: same site as pve02.scl04, so one site
outage would take two of three members.

### Addressing

N is the site's management number (`10.N.0.0/16`): sfo02 1, fmt01 2,
scl02 5, scl04 6.

| what | IPv4 | IPv6 | routed where |
|---|---|---|---|
| all nodes' management address | `10.N.1.0/24` | `2620:11a:b00f:N01::/64` | connected on the site mgmt-gw |
| VLAN 203 `K8S-FABRIC` (public nodes' WAN leg) | `192.33.255.144/28` | `2620:11a:b000:203::/64` | connected on the edges |
| — edge-gw.sfo02 / .fmt01 | `.145` / `.146` | `::1` / `::2` | |
| — public nodes | `.150` up | `::150` up | |
| private pods | `10.42.0.0/17`, `/24` per node | `2620:11a:b00f:N20::/64` per site | mgmt-gws only |
| public pods | `10.42.128.0/17`, `/24` per node | `2620:11a:b000:a00::/56`, `/64` per node | v6: edges and mgmt-gws; v4: mgmt-gws only |
| public service VIPs | `192.33.255.128/28` | `2620:11a:b000:120::/64` | edges |
| internal service VIPs | `10.255.20.0/24` | `2620:11a:b00f:ff20::/64` | mgmt-gws |
| API VIP | `10.255.20.1` | `2620:11a:b00f:ff20::1` | mgmt-gws, name `api.k8s.sfmix.org` (internal) |
| ClusterIP services | `10.43.0.0/16` | `2620:11a:b000:43::/112` | not routed |

Pod ranges per node:

| node | IPv4 | IPv6 |
|---|---|---|
| k8s01.sfo02 | `10.42.4.0/24` | `2620:11a:b00f:120::/64` |
| k8s01.fmt01 (witness, runs no pods) | `10.42.8.0/24` | `2620:11a:b00f:220::/64` |
| k8s01.scl04 | `10.42.24.0/24` | `2620:11a:b00f:620::/64` |
| k8s-pub01.sfo02 | `10.42.132.0/24` | `2620:11a:b000:a10::/64` |
| k8s-pub01.scl04 | `10.42.152.0/24` | `2620:11a:b000:a60::/64` |

The pattern leaves room for more nodes per site: IPv4 `4N + i` (plus 128 for
public), IPv6 `N2i` and `aNi`, where `i` counts from 0.

- **The address shows the pool.** That is what lets routers filter on a prefix
  instead of a list of pods.
- **Private pod IPv6 comes from the site's management `/56`,** which doc 011
  already routes and protects. It is not announced separately to anyone.
- **Ranges are set per node by Ansible, not by Kubernetes.** The built-in
  allocator hands out ranges from one pool in join order, which cannot keep
  private and public apart. See Node software.
- **Public VIPs and public pod `/64`s are tagged `no-export`** on the edges.
  The outside world keeps seeing only the `/24` and `/44`.
- Private nodes keep their current `.41` addresses. Public nodes need one address
  each on their site's management LAN. Check the pod prefixes against NetBox
  before reserving them; so far only the repo has been checked.

#### NAT

| traffic | translated? |
|---|---|
| pod to pod, pod to hosts with a management address | never |
| private pod to SFMIX hosts with only a public address, IPv4 | at the site mgmt-gw, like the internet |
| private pod to internet, IPv4 | at the site mgmt-gw |
| public pod to internet, IPv4 | on the node, to its WAN address |
| IPv6 | never |

The public-pod row is the one exception to "no NAT in Kubernetes" (decided
2026-11-23). Public pods' IPv4 addresses are private, and their traffic must
not go through a mgmt-gw. The node rule matches only the WAN leg as output, so
crossings keep the pod's own address.

### Cluster DNS domain

`--cluster-domain=k8s.sfmix.org`, not `cluster.local`. Services resolve as
`<svc>.<ns>.svc.k8s.sfmix.org`.

- This must be set at cluster creation; changing it later is a rebuild.
- A minority of Helm charts and operators hardcode `cluster.local` and need
  patching per chart.
- For resolution from outside the cluster, the internal recursors forward
  `k8s.sfmix.org` to the CoreDNS service VIP. Forwarding rather than NS
  delegation, because it degrades more gracefully.
- **The public pool runs its own CoreDNS**, one per node, with its own service
  address and `internalTrafficPolicy: Local`. Public kubelets point their pods
  at it. Otherwise every public DNS lookup would cross the boundary, and a
  management outage would break public pods. A running CoreDNS keeps answering
  from memory when the API is unreachable.

### Private side: nodes and mgmt-gws

#### Node ↔ its site's mgmt-gw

- mgmt-gw: one explicit BGP neighbor per node, in peer-group `K8S` or `K8S-PUB`,
  with BFD and a session password. Not a listen range: the LAN is shared with
  other hosts, and there are one or two nodes per site.
- **Private nodes announce** internal VIPs and their pod ranges, and receive
  nothing. Their default route is the mgmt-gw, for everything.
- **Public nodes announce** only their own pod ranges, so replies to crossings
  and metrics scrapes find their way back. They receive nothing, and have
  static routes for `10.0.0.0/8` and `2620:11a:b00f::/48` via the mgmt-gw.
- **mgmt-gw import:** per peer-group, exactly those ranges at those lengths,
  with max-prefix. A public node can never announce an internal VIP or a
  private pod range.
- Pod traffic between nodes goes through the mgmt-gw even within a site, limited
  by its CPU. Traffic between node addresses at one site goes directly over the
  LAN.

#### Between mgmt-gws: route-server hubs

Why BGP between mgmt-gws rather than redistributing into OSPF: OSPF has no
notion of "stale, least preferred", and a mgmt-gw's own BGP route
(distance 20) beats OSPF (110). A site whose node is dead but still held by
graceful restart would keep forwarding an anycast VIP into it, even with
healthy announcers elsewhere. In BGP, every mgmt-gw sees every announcer.

A full mesh grows with every site, so instead the core sites are hubs:

- **Hubs: mgmt-gw.sfo02 (AS 65101) and mgmt-gw.fmt01 (AS 65102)**, matching
  the fabric's dual-star core. Each has `bgp listen range 10.0.0.0/11`
  (spoke loopbacks `10.N.0.0`) into peer-group `MGMT-SPOKES`,
  `remote-as external`, `ebgp-multihop`, `update-source lo`,
  **`route-server-client`**, and an explicit session to the other hub.
- **Spokes: every other mgmt-gw lists only the two hub loopbacks.** Spoke
  config is identical at every site except its own ASN; a new site needs no
  hub change.
- `route-server-client` means hubs don't prepend their AS or change the next
  hop. A spoke learns `10.42.24.0/24 via 10.6.0.0` (scl04's loopback) and
  forwards along OSPF straight to scl04, not through the hub. Hubs carry
  control plane only.
- Sessions run between loopbacks, which OSPF reaches over VLAN 200 or the
  WireGuard mesh, so they survive either path failing.
- **Path choice at a mgmt-gw:** its own site's node (AS path `65200+N`) beats
  a remote one (`65100+M 65200+M`). Among remote paths BGP falls through to
  IGP cost to the next hop, so it picks the closest site.
  `bestpath as-path multipath-relax` + `maximum-paths` gives ECMP instead.
- One hub down: the other carries everything. Both down: each site keeps its
  local node's routes, but private pods at different sites cannot reach each
  other. etcd is unaffected, because node addresses are in OSPF. Public
  services are unaffected.
- The hub's listen range also covers its own management LAN. Limit it to the
  spoke ASNs, and require the session password.

These mgmt-gw BGP sessions use the doc 011 ASNs (`65100 + N`) and live in
the same BGP instance, but do not depend on doc 011 being built.

### Public side: public nodes and edge-gws

VLAN 203 is an Exchange Fabric VLAN stretched to every site with a public node,
like VLANs 200 and 201. It is live on the switches and the node hosts. Both
edges still need `eth4.203`.

- **Edges:** `bgp listen range` for `192.33.255.144/28` and
  `2620:11a:b000:203::/64` into peer-group `K8S`, `remote-as external`, BFD,
  session password. A new node needs no edge change.
- **Import:** public VIPs (`192.33.255.128/28 le 32`,
  `2620:11a:b000:120::/64 le 128`) and public pod `/64`s
  (`2620:11a:b000:a00::/56 ge 64 le 64`) only, tagged `no-export`.
  Max-prefix. Nothing else; never IPv4 pod space.
- **Export to nodes:** `0.0.0.0/0` and `::/0` only, conditional on the edge
  having upstream routes (same `default-originate` + route-map as doc 011).
  Public nodes can use both edges at once.
- **Keep VLAN 203 in the edges' OSPF** (passive), as every other edge network
  is, so either edge can deliver to it.
- **Graceful restart:** every public node peers directly with both edges, so
  each edge compares all announcers of a VIP itself. A stale path is least
  preferred and loses to any healthy one.

#### scl04's WAN leg

pve02.scl04's 10G FlexLOM is not cabled. Its WAN leg runs over `ae1`, a 2x1G LAG
to mgmt-switch.scl04 (EX3400-48P), then the switch's 10G uplink `xe-0/2/0` to
switch01.scl04. **Treat this as the design point, not a stopgap:** scl04 is
roughly a two-hour drive and the optics are not on hand.

- 2 Gbit in total, 1 Gbit per flow.
- A flood toward the public node congests `ae1`. The private node is on `ae0`,
  a separate LAG, so etcd does not share that link.
- **The switch and its uplink are still shared.** `xe-0/2/0` carries VLAN 200,
  the site's inband management path, as well as VLAN 203. If that 10G link
  filled, management would need its WireGuard path, and OSPF moves only when
  hellos are lost. Giving VLAN 200 a scheduler class on this uplink is worth
  doing when the public side is turned up.
- mgmt-switch.scl04 is a single point of failure for both nodes at the site.

For whenever a trip and the hardware coincide: the EX3400 has two free SFP+
ports (`xe-0/2/1`, `xe-0/2/3`) and two 40G QSFP ports. pve02.scl04's FlexLOM
could patch straight into it.

### Nodes are originators, never transit routers

Private nodes have one leg, so the question only arises on public nodes. Two
independent defences there:

- **In BGP:** the node only redistributes connected routes from `vip0` and
  `cni0`. Outbound prefix-lists per neighbor match only the owned ranges, and
  nothing learned on one leg can be exported to the other.
- **In forwarding:** `ip_forward` is necessarily on for pods. An explicit
  firewall rule drops anything arriving on the WAN leg that would leave by the
  inner leg, and the reverse. Pod traffic to the inner leg is dropped unless
  listed as a crossing. Do not pin `ip_forward` in sysctl.

Strict `rp_filter` will misfire on public nodes given two edges and anycast
VIPs; use loose or off and let the forward policy do the work.

### QoS and MTU

- **Private nodes use MTU 1420 for pods and for the default route.** The mgmt
  WireGuard tunnels are 1420 (checked 2026-12-31), and any private flow can move
  to one mid-connection. Starting at 1420 means that move needs no path-MTU
  discovery.
- **Public nodes use 1500.** VLAN 203 has no tunnel fallback, and its path was
  verified at exactly 1500.
- **ICMP "packet too big" must be permitted** on the nodes and in the mgmt-gw
  rules regardless. Clients that start at 1500 depend on it.
- **Mark etcd (tcp/2379-2380) CS6** with an nftables output rule, since etcd
  cannot set it, and the API (tcp/6443) AF31. BGP and BFD are already marked.
- **Marking needs a scheduler to matter.** The place that needs one is the
  mgmt-gw's OOB uplink, which carries etcd when the inband path is down and is
  slow. Whether WireGuard copies the inner mark to the outer packet on VyOS is
  an open item.
- mgmt-switch.scl04 ignores DSCP today: `ae1.0` uses the default 802.1p
  classifier and scheduler (checked 2026-11-23). It needs a classifier and a
  scheduler map before any marking helps there.

### Failure detection

The aim behind "long hold times" is that routes should survive a BGP speaker
or agent restart while the node keeps forwarding. A long hold timer cannot
tell that from a dead node: for an anycast VIP, a dead node keeps attracting
its share of traffic into a blackhole for the whole hold time. Instead:

| mechanism | handles | effect |
|---|---|---|
| **BFD** (FRR `bfdd`, e.g. 300 ms × 3) | node or link dead | withdrawn in about a second |
| **Graceful restart**, restart time ~120 s | FRR restart, datapath still forwarding | routes kept while FRR comes back |
| **Long-lived graceful restart** (RFC 9494), stale time hours | longer control-plane outages | routes kept but least preferred; healthy announcers win, single-announcer prefixes (a node's pod `/64`) keep working |

FRR on the nodes supports all three as the restarting side. To verify:
whether the mgmt-gws' VyOS 1.5-sfmix-5 (FRR 10.7.1) exposes LLGR in
its configuration, and how FRR treats BFD-down during GR
(`bfd check-control-plane-failure`).

#### Announce only when healthy

- **One dummy interface, `vip0`, per node.** Anything the node should announce
  is an address there; FRR `redistribute connected` with a route-map matching
  the VIP ranges. Pod ranges come the same way from `cni0`. FRR needs no
  Kubernetes integration.
- **API VIP:** a systemd timer on each private server node checks
  `https://127.0.0.1:6443/readyz` and adds or removes `10.255.20.1` /
  `2620:11a:b00f:ff20::1` on `vip0`. It does not depend on Kubernetes being
  healthy to withdraw. The witness never announces it.
- **Public VIPs use the same timer pattern:** each public node checks the
  service locally and adds or removes its address. This is a requirement, not a
  preference: a public node cut off from the API must keep announcing services
  that work and withdraw ones that do not. Anything that elects a leader
  through the API fails that test.
- **Internal service VIPs** have no such requirement. How services are tied to
  VIPs on either side (kube-vip, `hostPort`, or a small controller) is an open
  item.
- **Planned maintenance:** cordon, drain, then graceful-shutdown community
  (RFC 8326) or shut the sessions, then reboot.

The same `vip0` + FRR pattern is not Kubernetes-specific. The registry and
OpenBao VMs should use it too, for anycast service addresses with BFD
withdrawal.

### Node software

- **k3s with embedded etcd.** Three servers on the private side; the witness
  runs `--disable-apiserver --disable-controller-manager --disable-scheduler`
  and keeps its `NoExecute` taint. Public nodes join as **agents**, so they hold
  no etcd data and no control-plane keys.
- **`--node-ip` is the management address:** `10.N.1.x` and its IPv6
  counterpart, on both kinds of node.
- **`--flannel-backend=none`** with the stock `bridge`, `host-local` and
  `portmap` CNI plugins. Ansible writes each node's CNI config with the ranges
  from the table above. FRR announces the resulting `cni0` route.
- Because pod ranges are not allocated by Kubernetes, turn that allocator off
  (`--kube-controller-manager-arg=allocate-node-cidrs=false`) and have
  kube-proxy recognise local pods by bridge rather than by range
  (`--kube-proxy-arg=detect-local-mode=BridgeInterface`,
  `--kube-proxy-arg=pod-bridge-interface=cni0`). **Not tested.** Check that k3s
  accepts these and that its network policy controller works without allocated
  ranges before rebuilding the cluster.
- Also set: dual-stack `--service-cidr`, `--cluster-domain=k8s.sfmix.org`,
  `--tls-san` for the API VIP and `api.k8s.sfmix.org`, and `--disable` for
  traefik and servicelb. Keep the built-in network policy controller.
- **FRR** from Debian packages, managed by Ansible (`sfmix_server` plus a k8s
  role). ASNs are `65200 + N` for private nodes and `65300 + N` for public
  ones. Sketch for k8s-pub01.sfo02 (not tested):

```
router bgp 65301
 bgp router-id 192.33.255.150
 bgp graceful-restart
 bgp long-lived-graceful-restart stale-time 21600
 no bgp default ipv4-unicast
 neighbor EDGES peer-group
 neighbor EDGES remote-as 12276
 neighbor EDGES bfd
 neighbor 192.33.255.145 peer-group EDGES
 neighbor 192.33.255.146 peer-group EDGES
 neighbor MGMT peer-group
 neighbor MGMT remote-as 65101
 neighbor MGMT bfd
 neighbor 10.1.1.1 peer-group MGMT
 address-family ipv4 unicast
  redistribute connected route-map ANNOUNCE   ! vip0 + cni0 only
  neighbor EDGES activate
  neighbor EDGES route-map EDGES-OUT out      ! public VIPs
  neighbor EDGES route-map DEFAULT-ONLY in
  neighbor MGMT activate
  neighbor MGMT route-map MGMT-OUT out        ! own pod range
  neighbor MGMT route-map DENY-ALL in
 ! IPv6: same shape over IPv6 sessions; pod /64 to both groups
```

A private node has only the `MGMT` group, and its `MGMT-OUT` also allows
internal VIPs.

- **Why not Calico or Cilium:** both can route natively without an overlay
  (Calico is BIRD underneath), but each brings its own control plane, CRDs
  and BGP configuration model on top. Here FRR already does all the routing and
  the CNI does nothing clever. FRR is the same routing stack the mgmt-gws and
  edges run, which matters when the operators are volunteer network engineers.

### Security

- **Host firewall on every node, before VLAN 203 reaches the edges.** An
  address on VLAN 203 becomes reachable from the internet as soon as the edges
  route it, so check each node's input policy first.
  - Private nodes: etcd only from the other servers; API from nodes and admin
    ranges; kubelet from private nodes and monitoring.
  - Public nodes, WAN leg: BGP and BFD from the edges, and published service
    ports. No SSH, kubelet or API.
- **Public pods have public IPv6.** The node drops new inbound connections to
  pod addresses from the WAN leg; the internet reaches services through VIPs.
- **A public node is the most exposed cluster member.** Escaping a container
  there yields that node's credentials and the secrets of the pods on it, plus
  whatever API access a node has. So:
  - public namespaces hold only the secrets they need;
  - no private pod ever runs there, which the admission policy enforces;
  - k3s's `NodeRestriction` stays on, so a node cannot change other nodes;
  - the Proxmox firewall limits what the node can reach at all.
- **Private pods can reach the management LAN,** iLOs and PDUs included, unless
  told otherwise. The default-deny egress `NetworkPolicy` covers this: a
  namespace lists the internal destinations it needs.
- **API authentication** via OIDC against `login.sfmix.org`, giving volunteers
  SSO'd `kubectl` with real RBAC, on the same group mapping as OpenBao.

### Failure behavior

| failure | private side | public side |
|---|---|---|
| public side flooded | etcd, API and private pods on separate VMs and links; crossings capped | slow or down at the site hit |
| a mgmt-gw overloaded or down | that site's private node cut off; 2/3 etcd remains | keeps serving; split services lose their backend from that site |
| management domain down everywhere | no quorum; running pods continue | all-public services keep serving; split services fail |
| fabric (VLANs 200 and 203) down | moves to WireGuard; slower, needs etcd priority | down |
| both edge-gws down | unaffected | down |
| one edge-gw down | unaffected | the other edge |
| one mgmt-gw hub down | that site's node cut off; the other hub carries routes | as for a mgmt-gw down |
| private DL360 node down | 2/3; writes wait on fmt01's disk until the Optane is in | keeps serving |
| fmt01 witness down | 2/3, fast | unaffected |
| public node down | unaffected | BFD withdraws in ~1 s; the other site serves |
| a DL360 host down | as for a private node down | as for a public node down |
| mgmt-switch.scl04 down | 2/3 | sfo02 serves |
| FRR restart on a node | graceful restart holds routes | same |
| OpenBao sealed or down | running workloads keep their delivered secrets | same |

Limits of "keeps serving" when public nodes cannot reach the API:

- Containers that crash are restarted, but nothing can be scheduled or changed.
- **A public node that reboots does not get its pods back** until the API
  returns.
- After about five minutes the cluster marks those pods for replacement, and
  they are replaced once the node is back. Public services should run as
  DaemonSets, or tolerate `unreachable` and `not-ready` indefinitely.

## What is running today

The cluster built on 2026-11-23 is up and idle. Checked 2026-12-31: three nodes
Ready on k3s v1.37.2+k3s1, running only CoreDNS, metrics-server and
local-path-provisioner. It differs from the design above:

- **Internal traffic is on the fabric.** Node addresses are on VLAN 203, so
  etcd, kubelet and pod traffic (flannel `host-gw`) all depend on it. This is
  the opposite of the design, and is why the cluster is to be rebuilt.
- **Every node has both legs**, including the witness. Private nodes should have
  only the management one.
- **No routing integration.** FRR is staged on the nodes, but all sessions are
  down: the mgmt-gws have no BGP and the edges have no `eth4.203`.
- **k8s01.sfo02 has no host firewall** (the others were not checked). VLAN 203
  is not routed by the edges, so it is not reachable from the internet yet.

The rest of this section records the bring-up. Trunk ports, layer-2 results and
the witness rules still apply; the k3s commands, addresses and FRR peers do not.

### 0. What exists

| | |
|---|---|
| k8s01.sfo02 | VM 120 on pve01.sfo02 — 16 GiB, 16 vCPU, 200 GiB `tank-vms` |
| | `eth0` 10.1.1.41/24 (mgmt, vmbr0); `eth1` 192.33.255.150/28 + `2620:11a:b000:203::150/64` (vmbr2 tag 203) |
| k8s01.scl04 | VM 121 on pve02.scl04 — 24 GiB, 16 vCPU, 200 GiB `tank-vms` |
| | `eth0` 10.6.1.41/24 (mgmt, vmbr0); `eth1` 192.33.255.151/28 + `2620:11a:b000:203::151/64` (vmbr1 tag 203) |
| k8s01.fmt01 | VM 122 on pve01-fmt — 4 GiB, 2 vCPU, 32 GiB `local-zfs`, etcd only |
| | `eth0` 10.2.1.41/24 (mgmt, vmbr0); `eth1` 192.33.255.152/28 + `2620:11a:b000:203::152/64` (vmbr2 tag 203) |

The k8s-scratch VM (130) was destroyed on 2026-11-23 once k3s v1.37.2+k3s1 had
been validated on it.

Both hypervisors' fabric bridges are already VLAN-aware (`bridge-vids
2-4094`), so the tag rides on the VM NIC and no host-side VLAN interface is
needed. pve01.sfo02 reaches the fabric over bond2 (FlexLOM, two 10G legs,
active-backup: `sfpp0` to switch02.sfo02 Et15/4 and `sfpp1` to switch01.sfo02
Et33). pve02.scl04 reaches it over bond1/ae1, the 2x1G LAG to
mgmt-switch.scl04.

Until the edges exist, each node's default route stays on the mgmt leg. That
is a deliberate deviation from the steady-state design, where the default
comes from the edges over the fabric.

### 1. Trunk ports — done 2026-11-23

Applied via EOS `configure session` with `commit timer 00:05:00`, verified,
then confirmed. Resulting state:

| switch | port | allowed VLANs |
|---|---|---|
| switch01.sfo02 | Ethernet33 | `203` |
| switch02.sfo02 | Ethernet15/4 | `203` |
| switch01.scl04 | Ethernet9/1 | `106,200,203` |
| switch01.fmt01 | Ethernet47 | `100-101,203,997-998` |

The commands were:

    ! switch01.sfo02
    interface Ethernet33
       switchport trunk allowed vlan 203

    ! switch02.sfo02
    interface Ethernet15/4
       switchport trunk allowed vlan 203

    ! switch01.scl04 -- note "add": this port already carries 106,200
    interface Ethernet9/1
       switchport trunk allowed vlan add 203

**The `add` on switch01.scl04 Et9/1 is not optional.** That port is the trunk
to mgmt-switch.scl04 and currently allows `106,200`; writing `switchport trunk
allowed vlan 203` without `add` would drop both and break the scl04 mgmt
peering trunk. The two sfo02 ports are `allowed vlan none` today, so there is
nothing to preserve.

switch01.fmt01 Et47 (`pve01.fmt01-Trunk`, the pve01-fmt `eno4` trunk) took
`switchport trunk allowed vlan add 203` for the same reason.

The mgmt-switch.scl04 side was already done — `K8S-FABRIC` is a member of `ae1`
and `xe-0/2/0`.

Note that pve01-fmt's `vmbr2` is **not** VLAN-aware (it uses explicit
`vmbr2.100` / `vmbr2.101` subinterfaces), unlike the two DL360s. Proxmox still
honours a `tag=` on the VM NIC there by creating the dynamic bridge itself, so
no host change was needed — but do not assume the bridges are uniform across
hypervisors.

Both pve01.sfo02 ports carry `switchport port-security mac-address maximum 5`.
That is ample: the node VM presents one MAC on VLAN 203, and pods never appear
as MACs because `host-gw` routes rather than bridges them.

### 2. Prove layer 2 before touching Kubernetes — verified 2026-11-23

Measured between the node fabric addresses: sfo02 <-> scl04 1.6 ms v4 and
1.5-3.1 ms v6; fmt01 <-> sfo02 1.5-3.0 ms; fmt01 <-> scl04 2.3-4.6 ms. Full
1500-byte frames pass with DF set, and 1600-byte frames correctly fail, so the
path MTU is genuinely 1500 rather than something larger that happens to work.

MAC learning confirms the path: mgmt-switch.scl04 shows the scl04 node on
`ae1.0` and the sfo02 node on `xe-0/2/0.0` in `K8S-FABRIC`.

ARP and ND take a moment to settle after the trunk ports are committed; a ping
that fails immediately afterwards is not necessarily a misconfiguration.

From k8s01.sfo02:

    ping -c3 192.33.255.151
    ping -c3 2620:11a:b000:203::151
    ping -c3 -M do -s 1472 192.33.255.151   # full 1500-byte path, no fragmentation

If the 1472-byte ping fails while small ones succeed, the VXLAN underlay is
not carrying the full frame — fix that before going further, because it will
later look like an application bug.

### 3. First server, on k8s01.sfo02

    curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="server \
      --cluster-init \
      --flannel-backend=host-gw \
      --flannel-iface=eth1 \
      --cluster-cidr=10.42.0.0/16,2620:11a:b000:a00::/56 \
      --service-cidr=10.43.0.0/16,2620:11a:b000:43::/112 \
      --cluster-domain=k8s.sfmix.org \
      --node-ip=192.33.255.150,2620:11a:b000:203::150 \
      --kube-controller-manager-arg=node-cidr-mask-size-ipv6=64 \
      --disable=traefik --disable=servicelb \
      --tls-san=api.k8s.sfmix.org --tls-san=10.255.20.1 \
      --write-kubeconfig-mode=0644" sh -

`--node-ip` is the fabric address, so etcd and kubelet use the fabric rather
than the mgmt leg. The service and cluster CIDRs cannot be changed after this
command without rebuilding the cluster.

### 4. Join the other two as servers

With the fmt01 witness built, all three nodes are servers and etcd reaches
three members. Take the token from
`/var/lib/rancher/k3s/server/node-token` on k8s01.sfo02.

On **k8s01.scl04** (server with workloads):

    curl -sfL https://get.k3s.io | K3S_TOKEN=<token> INSTALL_K3S_EXEC="server \
      --server https://192.33.255.150:6443 \
      --flannel-backend=host-gw \
      --flannel-iface=eth1 \
      --cluster-domain=k8s.sfmix.org \
      --node-ip=192.33.255.151,2620:11a:b000:203::151 \
      --disable=traefik --disable=servicelb \
      --write-kubeconfig-mode=0644" sh -

On **k8s01.fmt01** (etcd only, no workloads):

    curl -sfL https://get.k3s.io | K3S_TOKEN=<token> INSTALL_K3S_EXEC="server \
      --server https://192.33.255.150:6443 \
      --disable-apiserver --disable-controller-manager --disable-scheduler \
      --flannel-backend=host-gw \
      --flannel-iface=eth1 \
      --node-taint node-role.kubernetes.io/etcd=true:NoExecute \
      --cluster-domain=k8s.sfmix.org \
      --node-ip=192.33.255.152,2620:11a:b000:203::152 \
      --disable=traefik --disable=servicelb" sh -

**Do not stop at two servers.** A two-member etcd has a quorum of two, so
*either* node failing stops the cluster — strictly worse than the single member
you started with. Joining goes 1 -> 2 -> 3, so pass through two quickly and do
not leave the cluster sitting there.

**The fmt01 member must stay out of both pvesr and vzdump.** VM 122 has no
replication job, but the FMT01-01 cluster runs a daily `vzdump` job with
`all 1` in **snapshot mode**, which would have included it automatically and
frozen the guest filesystem — stalling etcd — every night. VM 122 was added to
that job's `exclude` list on 2026-11-23. Any future etcd member on that cluster
needs the same treatment. Back etcd up with k3s `etcd-snapshot` to
backup01.scl04 instead, per doc 013.

Remember that pve01-fmt's pool is the slow one (p99 fsync 231 ms). While both
DL360 members are healthy and one of them leads, this does not matter; it
becomes visible the moment a DL360 is down or fmt01 wins an election. The
Optane P1600X for its empty M.2 slot is still unbought.

### 4a. Two k3s settings that are not optional

Both were found the hard way during the 2026-11-23 bring-up.

**`--flannel-iface=eth1`.** `--node-ip` sets the *Kubernetes* node address, but
flannel selects its own interface independently, defaulting to whichever holds
the default route. Until the edges exist that is the **mgmt leg**, so flannel
annotated every node with its mgmt address and a **link-local** IPv6:

    k8s01-sfo02  10.1.1.41  fe80::be24:11ff:fe9e:e57b
    k8s01-scl04  10.6.1.41  fe80::be24:11ff:fee9:beee
    k8s01-fmt01  10.2.1.41  fe80::be24:11ff:feb1:1b17

`host-gw` then installed **no** cross-node routes at all, because each node's
advertised next hop sat in a different per-site subnet and was not on-link, and
the IPv6 next hops were link-local and useless. Pinning the fabric leg fixes it
immediately:

    k8s01-sfo02  192.33.255.150  2620:11a:b000:203::150
    k8s01-scl04  192.33.255.151  2620:11a:b000:203::151
    k8s01-fmt01  192.33.255.152  2620:11a:b000:203::152

Note this stays necessary even once the edges supply the default route over the
fabric. Relying on the default-route interface to pick the right leg is exactly
the kind of implicit coupling that breaks silently later, so pin it explicitly.

**The witness needs a taint.** `--disable-apiserver
--disable-controller-manager --disable-scheduler` stops the *control plane*
components but does **not** stop the node accepting pods — kubelet still
registers it as schedulable, and during bring-up workloads landed on it. It is
a 4 GiB, 2 vCPU VM on the slow QVO pool, so that must not happen:

    node-taint: node-role.kubernetes.io/etcd=true:NoExecute

Gotcha: `node-taint` in `/etc/rancher/k3s/config.yaml` is applied at node
**registration** only. Restarting k3s on an already-registered node does not
apply it; use `kubectl taint` once for the running node and keep it in the
config file so a rebuild inherits it.

Both settings live in `/etc/rancher/k3s/config.yaml` on each node, with a
comment explaining why.

### 5. Verify what a single node could not

    k3s kubectl get nodes -o wide
    k3s kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.podCIDRs}{"\n"}{end}'

Expect non-overlapping `/24` and `/64` per node. Then on each node confirm
`host-gw` installed a route to the *other* node's pod ranges with the other
node's fabric address as next hop:

    ip route | grep 10.42
    ip -6 route | grep 2620:11a:b000:a00

Then the real test — a pod on each node, talking both families:

    k3s kubectl create deployment netcheck --image=busybox:1.36 --replicas=2 \
      -- sh -c 'sleep 86400'
    k3s kubectl get pods -o wide            # confirm one pod per node
    k3s kubectl exec <pod-on-sfo02> -- ping -c3 <pod-ip-v4-on-scl04>
    k3s kubectl exec <pod-on-sfo02> -- ping -c3 <pod-ip-v6-on-scl04>

This is the open item the single scratch node could not answer: whether
dual-stack `host-gw` programs cross-node routes correctly.

**Result, 2026-11-23: it does, once `--flannel-iface` is set.** Routes on
k8s01.sfo02:

    10.42.1.0/24 via 192.33.255.151 dev eth1
    10.42.2.0/24 via 192.33.255.152 dev eth1
    2620:11a:b000:a01::/64 via 2620:11a:b000:203::151 dev eth1
    2620:11a:b000:a02::/64 via 2620:11a:b000:203::152 dev eth1

Pod-to-pod sfo02 -> scl04 measured 1.8 ms on IPv4 and 1.9 ms on IPv6, matching
the node-to-node fabric RTT — confirming the traffic goes switch to switch over
VLAN 203 rather than through a router. Pods carry public GUA IPv6 from
`2620:11a:b000:a0X::/64`.

### 6. FRR on the nodes — done 2026-11-23

FRR 10.3 (Debian 13 package) on all three nodes, `bgpd` and `bfdd` enabled,
config in `/etc/frr/frr.conf`. **No router has been touched**, so every session
is deliberately `Idle`; the node side is staged and waiting.

Per node: ASN `65200+N` (sfo02 65201, fmt01 65202, scl04 65206), router-id =
the node's fabric IPv4 address, `bgp graceful-restart`,
`bgp long-lived-graceful-restart stale-time 21600`, `no bgp default
ipv4-unicast` with explicit per-address-family activation, and BFD on every
peer-group.

Peer-groups staged: `EDGES` / `EDGES6` to `192.33.255.145-.146` and
`2620:11a:b000:203::1-::2` (AS 12276), and `MGMT` to the site mgmt-gw with
AS `65100+N`.

`vip0` is a dummy interface on each node, created live and persisted with a
systemd-networkd `.netdev` + `.network` pair. It was created with `ip link add`
rather than by restarting networkd, to avoid blipping a live node. It carries
no addresses yet — the API VIP health-check timer and service VIPs come later.

**Verified originate policy.** With the route-maps in place, k8s01.sfo02
originates exactly:

    *>  10.42.0.0/24              0.0.0.0(k8s01-sfo02)
    *>  2620:11a:b000:a00::/64    ::(k8s01-sfo02)

and nothing else. The node's own mgmt subnet (`10.1.1.0/24`) and the fabric
`/28` (`192.33.255.144/28`) are both correctly excluded by `ANNOUNCE-V4` /
`ANNOUNCE-V6`. Confirming this *before* any router peers is the point: the node
is an originator, never a transit router, and the filters are what enforce it.

**Pod-CIDR announcements are self-gating.** `cni0` only comes up once a pod is
scheduled on the node. With no pods, it is `DOWN`, contributes no connected
route, and the node announces nothing — which is why scl04 and fmt01 originate
zero prefixes today while sfo02 (running the kube-system pods) originates two.
This is desirable, not a fault: a node advertises its pod range only when it
can actually carry pod traffic. The tainted fmt01 witness will never announce a
pod CIDR, which is correct.

### Mgmt-leg IPv6 — not live

The nodes came up with IPv4 only on the mgmt leg, because cloud-init was given
only `ip=` for net0 and SFMIX servers run `accept_ra=0` fleet-wide. IPv6
addresses (`2620:11a:b00f:{101,201,601}::41`) were reserved in NetBox and set in
each VM's `ipconfig0`.

**They are not on the interfaces.** On 2026-12-31 all three nodes had only a
link-local address on `eth0`, and k8s01.sfo02's own network config did not
contain the management address. The rebuild should set both families at creation
and check them after a reboot.

### Serving cluster names to the rest of SFMIX

The design calls for the internal recursors to **forward** `k8s.sfmix.org` to
CoreDNS rather than NS-delegating it, so that CoreDNS being unreachable costs
you cluster-internal names rather than the zone. Findings from 2026-11-23:

**TTL needs no work.** Measured against CoreDNS directly, cluster records are
already served with **TTL 5**, and the negative-cache SOA minimum is also 5:

    kubernetes.default.svc.k8s.sfmix.org. 5 IN A 10.43.0.1
    k8s.sfmix.org. 5 IN SOA ns.dns.k8s.sfmix.org. ... 5

BIND honours the TTL it is given, so a forwarded answer inherits that 5 s and
service changes propagate almost immediately. No CoreDNS tuning is required.

**The blocker is reachability, not configuration.** `kube-dns` is a plain
**ClusterIP** (`10.43.0.10`, `2620:11a:b000:43::a`), which is not routed outside
the cluster — ns1 cannot reach it today. CoreDNS must first be exposed on an
internal service VIP, reserved for this purpose:

| | |
|---|---|
| CoreDNS VIP | `10.255.20.2`, `2620:11a:b00f:ff20::2` |
| API VIP | `10.255.20.1`, `2620:11a:b00f:ff20::1` |

So the dependency order is: service-VIP mechanism -> mgmt-gw BGP sessions up ->
expose CoreDNS as a `LoadBalancer` on that VIP with
`externalTrafficPolicy: Local` (so only nodes with a ready CoreDNS endpoint
announce it) -> then, and only then, point ns1 at it.

**On ns1** (BIND, `192.33.255.3` / `2620:11a:b000::3`, recursion already enabled
for the `sfmix` ACL) the stanza is a forward-only zone:

    zone "k8s.sfmix.org" {
        type forward;
        forward only;
        forwarders { 10.255.20.2; 2620:11a:b00f:ff20::2; };
    };

Note `roles/sfmix_dns/templates/sfmix_zones.conf.j2` currently emits only
`type master` zones, from the `sfmix_forward_zones` / `sfmix_reverse_zones`
lists. Adding a forward zone means a new variable and template block, not just
another list entry.

**CoreDNS customisation goes through the ConfigMap, not the Corefile.** The
Corefile is written by k3s and marked `DO NOT EDIT`, but it ends with
`import /etc/coredns/custom/*.override` and `*.server`, so changes belong in
the `coredns-custom` ConfigMap and survive k3s upgrades.

### NAT as it behaves today

Measured 2026-11-23. IPv6 is not translated. IPv4 between pods is not
translated. IPv4 from a pod to anything else is, including to internal hosts,
because flannel's default rule covers every destination that is not a pod. The
new design has no flannel, so this goes away with the rebuild; "NAT" under
Addressing describes what replaces it.

### 7. Teardown

    /usr/local/bin/k3s-uninstall.sh        # on a server
    /usr/local/bin/k3s-agent-uninstall.sh  # on an agent

## Rollout

Private side first. The cluster is useful after step 5, before any WAN work.
Router and switch changes are applied by hand with `commit-confirm`, one device
at a time, each with approval.

1. **Test the untested parts** on a throwaway VM: the k3s flags under Node
   software, network policy without allocated ranges, and long-lived graceful
   restart in the VyOS version the mgmt-gws run. Also the Proxmox firewall: that
   it filters and rate-limits one NIC, passes pod source addresses, and leaves
   the host alone.
2. **NetBox:** pod prefixes, VIP ranges, public nodes' addresses, ASNs.
3. **mgmt-gw BGP:** hubs first (sfo02, fmt01), then scl04.
4. **Rebuild the cluster** with the three private nodes, host firewall included.
   Check pod-to-pod across sites in both families, then the API VIP.
   **Fabric-down test:** take VLAN 200 away at one site, in an agreed window, and
   confirm etcd stays healthy on WireGuard alone.
5. **Registry**, then the **first private app**, end to end.
6. **Public workers** at sfo02 and scl04, joined as agents: Proxmox firewall,
   taint, admission policy, public CoreDNS. No edge routing yet.
7. **Edges:** `eth4.203`, `K8S` listen range, filters, conditional defaults.
   Scan the public nodes from outside before publishing anything.
8. **First public app:** small and stateless. Then the first split app.
9. **Prove the split,** both ways:
    - load the public VIP until it degrades, while watching etcd round-trip time
      and API latency;
    - cut the public nodes' inner legs, and confirm the public app still serves
      and still withdraws when it is unhealthy.
10. SPIRE: trust domain, internal CA, NetBox reconciler, `x509pop` for VMs,
    PSAT and controller-manager for pods.
11. OpenBao: three VMs, auto-unseal, OIDC against login.sfmix.org, two audit
    devices shipping to Loki, policies rendered from the service listing.
12. Move workloads from Ansible-rendered Secrets to JWT-SVID auth; retire
    static credentials.
13. Third DL360 racked: add member, remove witness.

Separate from this sequence:

- **Before step 4:** a new SSD for pve01.sfo02.
- **Before relying on the cluster:** the Optane for pve01-fmt.
- **Any time:** doc 011's VLAN 202, for faster management internet access.

## Open items

- **Private pods and SFMIX hosts that have only a public address** (`ns1` is
  `192.33.255.3`). Traffic out goes via the site's OOB circuit and arrives from
  the ISP's address, which host allowlists will not expect. Traffic in cannot
  work: the edge-gws have blackholed private ranges since 2026-12-27 (doc 011),
  so `ns1` cannot reach a CoreDNS VIP in `10.255.20.0/24` through them. List
  which services the first private apps need, and whether each has a management
  address.
- How services are tied to VIPs (kube-vip, `hostPort`, or a small controller),
  given the requirement under "Announce only when healthy".
- Format and location of the crossing list, and what renders from it.
- Whether the k3s network policy controller works with pod ranges Kubernetes did
  not allocate. If not, the fallback is `NetworkPolicy` from another component
  or ranges pinned on the Node objects.
- VyOS: LLGR configuration, BFD control-plane-failure handling, restricting a
  listen range by ASN. The mgmt-gws now run FRR 10.7.1.
- Whether WireGuard copies inner DSCP to the outer header on the mgmt-gw mesh.
- mgmt-gw throughput with pod traffic and crossings.
- Edge forwarding headroom for public workloads (the edges are software routers
  too, but they already carry all transit).
- RAM for both DL360s.
- Cabling pve02.scl04's FlexLOM.
- Whether the deployed OpenBao has a native static seal, and its exact OIDC
  redirect-URI paths.
- Which charts in the first workload set hardcode `cluster.local`.
- Garage capacity and replication factor once registry blobs share the
  cluster with Thanos (doc 012).
