"""Circuit checks (design doc 020, "Status changes and checks").

Every check is a function here. It takes one circuit from the snapshot and the
shared Context, and returns (status, message): PASS, WARN or FAIL. Which checks
apply depends on the circuit's status and type.

A circuit in provisioning (delivered or ordered, not yet in service) runs the
in-service checks too, as its turn-up list: there a failure is only a warning,
because nothing is broken until the circuit is marked active. The same goes
for a circuit that ends at a site NetBox has as planned or staging: the far end
is not built yet, whatever the circuit's own status says.

For now nothing blocks: each check's ``blocking`` flag is off, so a failure
shows as a warning on the page. Turning one on is a one-line change here, once
the portal has actions (doc 020 rollout step 5).

``fabric_findings`` is the backbone lint (formerly scripts/netbox_backbone_lint.py):
links the switches see over LLDP that NetBox cannot trace. Those belong to no
circuit, so they are listed on their own.
"""
import re
from dataclasses import dataclass, field

from mapbuild import builder

PASS, WARN, FAIL = "pass", "warn", "fail"

BACKBONE_TYPES = frozenset({"dark-fiber", "transport"})
IN_SERVICE = frozenset({"active", "offline"})
BUILT = IN_SERVICE | {"provisioning"}

SITE_NOT_LIVE = frozenset({"planned", "staging"})

PLACEHOLDER_RE = re.compile(r"-placeholder-\d+$")
XCONNECT_PREFIX = "Cross-Connect: "


@dataclass
class Context:
    """What the checks need beyond the circuit itself, gathered once per run."""
    # (device, ifname) -> (far device, far ifname), bare NetBox device names
    lldp: dict = field(default_factory=dict)
    # devices the looking glass returned LLDP for; None = the looking glass failed
    lldp_devices: set | None = None
    # (device, ifname) with sFlow interface counters in Prometheus; None = unknown
    sflow_ports: set | None = None
    # normalized circuit ids drawn on the network map; None = map not built
    map_tokens: set | None = None
    # routes.summary(): {circuit id: {trust, files, waiting}}; None = unknown
    routes: dict | None = None


@dataclass(frozen=True)
class Check:
    name: str
    title: str
    func: object
    statuses: frozenset
    types: frozenset | None = None  # None = every circuit type
    blocking: bool = False


CHECKS = []


def check(name, title, statuses, types=None, blocking=False):
    def register(func):
        CHECKS.append(Check(name, title, func, frozenset(statuses),
                            frozenset(types) if types else None, blocking))
        return func
    return register


def applicable(circuit):
    return [c for c in CHECKS if circuit["status"] in c.statuses
            and (c.types is None or circuit["type_slug"] in c.types)]


def run(circuit, ctx):
    """[{check, title, status, message, blocking}] for one circuit."""
    out = []
    not_live = sorted(t["site"] for t in circuit["terminations"].values()
                      if t.get("site") and t.get("site_status") in SITE_NOT_LIVE)
    for c in applicable(circuit):
        status, message = c.func(circuit, ctx)
        if status == FAIL and not_live:
            status, message = WARN, "Before %s is live: %s" % (" and ".join(not_live), message)
        elif status == FAIL and circuit["status"] == "provisioning":
            status, message = WARN, "Before Activate: " + message
        out.append({"check": c.name, "title": c.title, "status": status,
                    "message": message, "blocking": c.blocking})
    return out


# ── The checks ──────────────────────────────────────────────────────────────

@check("placeholder_id", "Carrier circuit ID", BUILT | {"deprovisioning"})
def placeholder_id(c, ctx):
    if PLACEHOLDER_RE.search(c["cid"] or ""):
        return FAIL, "The circuit ID is still a placeholder."
    return PASS, ""


@check("terminations", "Terminations at both ends", BUILT, BACKBONE_TYPES)
def terminations(c, ctx):
    problems = []
    for side in ("A", "Z"):
        t = c["terminations"].get(side)
        if not t:
            problems.append("no %s termination" % side)
        elif not (t.get("site") or t.get("other")):
            problems.append("%s termination has no site" % side)
        elif not (t.get("peer") or t.get("mark_connected")):
            problems.append("%s termination is not cabled" % side)
    return (FAIL, "; ".join(problems) + ".") if problems else (PASS, "")


@check("xconnect_label", "Cross-connect cable labels", BUILT, BACKBONE_TYPES)
def xconnect_label(c, ctx):
    bad = []
    for side, t in sorted(c["terminations"].items()):
        label = t.get("cable")
        if not t.get("peer") or not label:
            continue  # an uncabled end is the terminations check's to report
        if not (label.startswith(XCONNECT_PREFIX) and c["cid"] in label):
            bad.append("%s: %r" % (side, label))
    if bad:
        return WARN, "Expected \"%s%s\" — %s." % (XCONNECT_PREFIX, c["cid"], "; ".join(bad))
    return PASS, ""


@check("traced", "Traced from switch to switch", BUILT, BACKBONE_TYPES)
def traced(c, ctx):
    if not c["links"]:
        return FAIL, "No core port's NetBox trace runs through this circuit."
    stubs = [l for l in c["links"] if not l["z"]]
    if stubs:
        ends = ", ".join("%s %s" % (l["a"]["device"], l["a"]["ifname"]) for l in stubs)
        return FAIL, "The trace from %s does not reach a far switch." % ends
    return PASS, ""


@check("lldp", "LLDP agrees with NetBox", BUILT, BACKBONE_TYPES)
def lldp(c, ctx):
    if ctx.lldp_devices is None:
        return WARN, "The looking glass returned no LLDP this run."
    problems, unknown = [], []
    for l in c["links"]:
        if not l["z"]:
            continue  # the traced check reports it
        a = (l["a"]["device"], l["a"]["ifname"])
        z = (l["z"]["device"], l["z"]["ifname"])
        if a in ctx.lldp:
            if ctx.lldp[a] != z:
                problems.append("%s %s sees %s %s, NetBox says %s %s" % (a + ctx.lldp[a] + z))
        elif z in ctx.lldp:
            if ctx.lldp[z] != a:
                problems.append("%s %s sees %s %s, NetBox says %s %s" % (z + ctx.lldp[z] + a))
        elif a[0] in ctx.lldp_devices or z[0] in ctx.lldp_devices:
            problems.append("no LLDP neighbour on %s %s or %s %s" % (a + z))
        else:
            unknown.append("%s ⇄ %s" % (a[0], z[0]))
    if problems:
        return FAIL, "; ".join(problems) + "."
    if unknown:
        return WARN, "No LLDP from %s." % ", ".join(unknown)
    return PASS, ""


@check("sflow", "sFlow counters on its ports", BUILT, BACKBONE_TYPES)
def sflow(c, ctx):
    if ctx.sflow_ports is None:
        return WARN, "Prometheus was unavailable this run."
    missing = ["%s %s" % (p["device"], p["ifname"])
               for l in c["links"] for p in (l["a"], l["z"])
               if p and (p["device"], p["ifname"]) not in ctx.sflow_ports]
    if missing:
        return FAIL, "No sFlow counters for %s." % ", ".join(missing)
    return PASS, ""


@check("on_map", "On the network map", IN_SERVICE, BACKBONE_TYPES)
def on_map(c, ctx):
    if "Map: Exclude" in c["tags"]:
        return PASS, "Tagged Map: Exclude."
    if ctx.map_tokens is None:
        return WARN, "The network map has not been built."
    if builder.norm_token(c["cid"]) not in ctx.map_tokens:
        return WARN, "Not drawn on the network map. Tag it Map: Exclude if that is intended."
    return PASS, ""


@check("route", "Route on file", BUILT, BACKBONE_TYPES)
def route(c, ctx):
    if ctx.routes is None:
        return WARN, "The route store was unavailable this run."
    r = ctx.routes.get(c["id"]) or {}
    if r.get("trust") == "none":
        return PASS, "Marked as having no route file."
    if r.get("trust"):
        if r.get("waiting"):
            return WARN, "%d newer proposal(s) waiting for review." % r["waiting"]
        return PASS, ""
    if r.get("waiting"):
        return WARN, "%d proposal(s) waiting for review." % r["waiting"]
    if r.get("files"):
        return WARN, "Route files linked, but no path found in them yet."
    return WARN, "No route on file. Upload the carrier's file, or mark it as having none."


# ── Fabric lint ─────────────────────────────────────────────────────────────

def fabric_findings(lldp, devices, netbox_links, excluded_cids, trace_far):
    """Backbone links seen over LLDP that NetBox cannot trace end to end.

    ``devices`` maps NetBox device name -> site; only links between two of
    them count. ``netbox_links`` is the set of frozenset({end, end}) the
    topology trace found. ``trace_far(device, ifname)`` traces one port in
    NetBox and returns (far end or None, [circuit cids]) for links the
    topology pass did not cover (e.g. intra-site ports not tagged core_port).
    """
    findings, seen = [], set()
    for a, z in sorted(lldp.items()):
        if a[0] not in devices or z[0] not in devices or a[0] == z[0]:
            continue
        key = frozenset((a, z))
        if key in seen or key in netbox_links:
            seen.add(key)
            continue
        seen.add(key)
        intra = devices[a[0]] == devices[z[0]]
        far, cids = trace_far(*a)
        if far == z:
            continue
        if set(cids) & excluded_cids:
            continue  # rides a Map: Exclude circuit: out of scope on purpose
        if intra:
            why = "same-site link not cabled in NetBox"
        elif not cids:
            why = "no NetBox circuit on the path"
        else:
            why = "trace through %s does not reach the far switch" % "/".join(cids)
        findings.append({"a": "%s %s" % a, "z": "%s %s" % z, "kind": "intra" if intra else "backbone",
                         "message": why})
    return findings
