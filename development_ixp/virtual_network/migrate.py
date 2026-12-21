#!/usr/bin/env python3
"""The EVPN migration (design doc 018) as exact EOS config, for every switch.

    ./migrate.py plan                     # the new addresses
    ./migrate.py show  cutover            # the config for each switch
    ./migrate.py stage cutover            # load it as a config session on the lab switches, change nothing
    ./migrate.py commit cutover           # commit on every switch at once; each undoes it alone unless confirmed
    ./migrate.py confirm cutover          # keep it
    ./migrate.py undo                     # after confirming: every switch back to its config from before the cutover
    ./migrate.py show|stage|commit|confirm bfd
    ./migrate.py show|stage|commit|confirm cull       # before the cutover: block BGP on every peering LAN port
    ./migrate.py show|stage|commit|confirm uncull     # after it: every port back to the access lists it had

Everything but `plan` and `show` only ever talks to the ixlab containers on this machine.
"""
import argparse
import concurrent.futures
import json
import pathlib
import subprocess

LAB = json.loads((pathlib.Path(__file__).parent / "build/lab.json").read_text())
FABRIC = LAB["fabric"]
REFLECTORS = ["switch02.sfo02", "switch03.sjc01", "switch01.scl04"]
ASN = 12276
V4 = "10.128"  # 10.128.0.0/16: loopbacks in .0, links in .1
V6 = "2620:11a:b001"  # free /48 of our own /44. Its numbers are the IPv4 ones, digit for digit.


def loopback(name):
    return f"{V4}.0.{FABRIC[name]['number']}"


def cutover(name, ports):
    """The whole change. `ports` limits it to interfaces that exist, because cEOS rejects the others."""
    switch = FABRIC[name]
    out = [f"no {x}" for x in switch["remove"]]
    out += ["ipv6 unicast-routing", "interface Management1", "   ipv6 nd ra disabled all"]
    for port in switch["strip"]:
        if port in ports or port.startswith("Port-Channel"):
            out += [f"interface {port}", "   no ip address", "   no ipv6 address auto-config", "   no ipv6 enable"]
    links = {p: n for p, n in switch["links"].items() if p in ports}
    for port, n in links.items():
        out += [f"interface {port}", f"   ip address {V4}.1.{n}/31", "   no ipv6 address auto-config",
                f"   ipv6 address {V6}:1::{n}/127", "   ipv6 nd ra disabled all", "   ip ospf network point-to-point",
                "   ospfv3 network point-to-point", "   ospfv3 ipv6 area 0.0.0.0"]
    out += ["interface Loopback0", f"   ip address {loopback(name)}/32", f"   ipv6 address {V6}::{switch['number']}/128",
            "   ospfv3 ipv6 area 0.0.0.0",
            "interface Vxlan1", "   no vxlan flood vtep",
            "router ospf 1", f"   router-id {loopback(name)}", "   no network 100.64.0.0/10 area 0", f"   network {V4}.0.0/16 area 0",
            # The defaults hold a second recalculation back for 5 s, so two failures close together take that long to heal.
            "   timers spf delay initial 50 200 5000", "   timers lsa rx min interval 100", "   timers lsa tx delay initial 50 200 5000",
            "router ospfv3", f"   router-id {loopback(name)}", "   auto-cost reference-bandwidth 3200000",
            "   log-adjacency-changes detail", "   !", "   address-family ipv6",
            f"router bgp {ASN}", f"   router-id {loopback(name)}", "   no bgp default ipv4-unicast",
            "   neighbor FABRIC peer group", f"   neighbor FABRIC remote-as {ASN}", "   neighbor FABRIC update-source Loopback0",
            "   neighbor FABRIC send-community extended"]
    # Reflectors list every switch, not a listen range: a reflector that only waits is found again by the clients'
    # retry timers, which took over a minute after a 45 s outage. Dialing out takes 3 s.
    peers = [n for n in FABRIC if n != name] if name in REFLECTORS else REFLECTORS
    out += ["   neighbor FABRIC route-reflector-client"] if name in REFLECTORS else []
    out += [f"   neighbor {loopback(p)} peer group FABRIC" for p in peers]
    out += ["   graceful-restart restart-time 120", "   graceful-restart", "   !"]
    for v in switch["vlans"]:
        out += [f"   vlan {v}", f"      rd {loopback(name)}:{v}", f"      route-target both {ASN}:{v}", "      redistribute learned", "   !"]
    return out + ["   address-family evpn", "      neighbor FABRIC activate", "      graceful-restart",
                  # Without an expiry, a MAC blocked by a participant's loop stays blocked after the loop is fixed.
                  "      host-flap detection window 180 threshold 5 expiry timeout 60 seconds"]


def bfd(name, ports):
    return ["router ospf 1", "   bfd default", *(x for p in FABRIC[name]["links"] if p in ports for x in (f"interface {p}", "   ospfv3 bfd"))]


CULL = ["ip access-group DROP_BGP_BCP214_RFC8327_V4 in", "ipv6 access-group DROP_BGP_BCP214_RFC8327_V6 in"]


def to_cull(name):
    """A port that is already culled for its own reasons is left alone, both ways."""
    return {p: lists for p, lists in FABRIC[name]["peering"].items() if lists != CULL}.items()


def cull(name, ports):
    return [x for p, _ in to_cull(name) if p in ports for x in (f"interface {p}", *("   " + c for c in CULL))]


def uncull(name, ports):
    return [x for p, lists in to_cull(name) if p in ports for x in (f"interface {p}", *("   no " + c for c in CULL), *("   " + x for x in lists))]


STEPS = {"cull": cull, "cutover": cutover, "bfd": bfd, "uncull": uncull}


def cli(name, lines):
    run = subprocess.run(["docker", "exec", "-i", f"clab-ixlab-{name}", "Cli"], input="\n".join(["enable", *lines, ""]),
                         text=True, capture_output=True, timeout=120)
    return name, [x for x in (run.stdout + run.stderr).splitlines() if x.startswith("%") or "rror" in x]


def plan():
    for name, s in sorted(FABRIC.items(), key=lambda x: x[1]["number"]):
        print(f"{name:15} Loopback0 {loopback(name)}/32  {V6}::{s['number']}/128")
    for name, s in FABRIC.items():
        for port, n in s["links"].items():
            print(f"{V4}.1.{n}/31  {V6}:1::{n}/127  {name} {port}  to {s['peers'][port]}")
    for name, s in FABRIC.items():
        for port in s["strip"]:
            print(f"address removed, no neighbor: {name} {port}")


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("action", choices=["plan", "show", "stage", "commit", "confirm", "undo"])
    args.add_argument("step", nargs="?", choices=list(STEPS), default="cutover")
    args.add_argument("-s", "--switch", action="append", choices=list(FABRIC), help="default: all")
    args.add_argument("--timer", default="00:05:00", help="each switch undoes the commit after this, unless confirmed")
    args = args.parse_args()
    if args.action == "plan":
        return plan()
    if args.action == "show":
        for name in args.switch or FABRIC:
            print(f"! {name}", *STEPS[args.step](name, set(FABRIC[name]["links"]) | set(FABRIC[name]["strip"]) | set(FABRIC[name]["peering"])), "!", sep="\n")
        return
    if LAB["stand_in"]:
        raise SystemExit("The stand-in lab does not run EOS. Rebuild without --stand-in.")
    session = f"configure session {args.step}"

    def lines(name):
        if args.action == "stage":
            # cEOS has no access lists on subinterfaces. The real switches do.
            ports = {p for p in LAB["ports"][name] if "." not in p or "cull" not in args.step}
            config = [x.replace("Management1", "Management0") for x in STEPS[args.step](name, ports)]
            return ([f"copy running-config flash:before-{args.step}"] if args.step == "cutover" else []) + [session, *config, "end"]
        return {"commit": [f"{session} commit timer {args.timer}"], "confirm": [f"{session} commit"],
                "undo": ["configure replace flash:before-cutover"]}[args.action]
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        failed = [r for r in pool.map(lambda n: cli(n, lines(n)), args.switch or list(LAB["ports"])) if r[1]]
    for name, errors in failed:
        print(name, *errors, sep="\n   ")
    raise SystemExit(bool(failed))


main()
