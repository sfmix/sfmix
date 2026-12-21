#!/usr/bin/env python3
"""The EVPN migration (design doc 018) as exact EOS config, for every switch.

    ./migrate.py show  bgp                      # print the config for each switch
    ./migrate.py apply vlan 998                 # push it to the lab switches
    ./migrate.py undo  noflood -s switch01.sjc02

Steps, in order:
  before the window   addresses, ospfv3, links (one at a time, drained), bgp (sessions, no VLANs)
  the window          vlan N|all, noflood (remove the static lists), vtep (tunnels to the new loopback), bfd
  later               cleanup (remove the old loopback)
  not planned         routerid (cuts a switch off for about 12 s)
`apply` and `undo` only ever talk to the ixlab containers on this machine.
"""
import argparse
import concurrent.futures
import json
import pathlib
import subprocess
import time

LAB = json.loads((pathlib.Path(__file__).parent / "build/lab.json").read_text())
REFLECTORS = ["switch02.sfo02", "switch03.sjc01", "switch01.scl04"]
ASN = 12276
DRAIN = 8  # seconds for a new OSPF cost to reach every switch; EOS holds repeated updates back for up to 5
V6 = "2620:11a:b001"  # free /48 of our own /44


def renumber(address):
    """100.64.a.b becomes 10.64.a.b: outside 10.0.0.0/11, which is the management network."""
    return address.replace("100.64.", "10.64.", 1)


def loopback(name):
    return renumber(LAB["switches"][name]["loopback"])


def config(step, name, vlan, undo):
    switch = LAB["switches"][name]
    number = loopback(name).split(".")[2]
    if step == "addresses":
        # The router ID is pinned because the new loopback could otherwise change it at the next OSPF restart.
        out = ["router ospf 1", "   no network 10.64.0.0/16 area 0", "   no router-id", "no interface Loopback1"] if undo else [
            "ipv6 unicast-routing", "router ospf 1", f"   router-id {switch['loopback']}", "   network 10.64.0.0/16 area 0",
            "interface Loopback1", f"   ip address {loopback(name)}/32", f"   ipv6 address {V6}::{number}/128"]
        for port, address in switch["links"].items():
            v6 = f"   ipv6 address {V6}:50::{address.split('.')[3].split('/')[0]}/127"
            out += [f"interface {port}", *(["   no" + v6[2:]] if undo else ["   no ipv6 address auto-config", "   ipv6 nd ra disabled all", v6])]
        return out
    if step == "ospfv3":
        if undo:
            return ["no router ospfv3", *(x for p in [*switch["links"], "Loopback1"] for x in (f"interface {p}", "   no ospfv3 ipv6 area 0.0.0.0", "   no ospfv3 network"))]
        out = ["router ospfv3", f"   router-id {loopback(name)}", "   auto-cost reference-bandwidth 3200000", "   log-adjacency-changes detail", "   !", "   address-family ipv6"]
        for port in switch["links"]:
            out += [f"interface {port}", "   ospfv3 network point-to-point", "   ospfv3 ipv6 area 0.0.0.0"]
        return out + ["interface Loopback1", "   ospfv3 ipv6 area 0.0.0.0"]
    if step == "routerid":
        return ["router ospf 1", f"   router-id {switch['loopback'] if undo else loopback(name)}"]
    if step == "cleanup":
        return ["router ospf 1", "   no network 100.64.0.0/10 area 0", "   passive-interface Loopback0", "no interface Loopback0"]
    if step == "vtep":
        return ["interface Vxlan1", f"   vxlan source-interface Loopback{0 if undo else 1}"]
    if step == "noflood":
        flood = " ".join(switch["flood"])
        return ["interface Vxlan1", f"   vxlan flood vtep {flood}" if undo else "   no vxlan flood vtep"]
    if step == "bfd":
        no = "no " if undo else ""
        return ["router ospf 1", f"   {no}bfd default", *(x for p in switch["links"] for x in (f"interface {p}", f"   {no}ospfv3 bfd"))]
    if step == "vlan":
        vlans = [v for v in switch["vlans"] if v != 1] if vlan == "all" else [int(vlan)]
        out = [f"router bgp {ASN}"]
        for v in vlans:
            if undo:
                out.append(f"   no vlan {v}")
            else:
                out += [f"   vlan {v}", f"      rd {loopback(name)}:{v}", f"      route-target both {ASN}:{v}",
                        "      redistribute learned", "   !"]
        return out
    if undo:
        return [f"no router bgp {ASN}"]
    out = [f"no {switch['old_bgp']}"] if switch["old_bgp"] else []
    out += [f"router bgp {ASN}", f"   router-id {loopback(name)}", "   no bgp default ipv4-unicast",
            "   neighbor FABRIC peer group", f"   neighbor FABRIC remote-as {ASN}", "   neighbor FABRIC update-source Loopback1",
            "   neighbor FABRIC send-community extended"]
    # Reflectors list every switch, not a listen range: a reflector that only waits is found again by the clients'
    # retry timers, which took over a minute after a 45 s outage. Dialing out takes 3 s.
    peers = [n for n in LAB["switches"] if n != name] if name in REFLECTORS else REFLECTORS
    out += ["   neighbor FABRIC route-reflector-client"] if name in REFLECTORS else []
    out += [f"   neighbor {loopback(p)} peer group FABRIC" for p in peers]
    return out + ["   graceful-restart restart-time 120", "   graceful-restart", "   !", "   address-family evpn",
                  "      neighbor FABRIC activate", "      graceful-restart",
                  # Without an expiry, a MAC blocked by a participant's loop stays blocked after the loop is fixed.
                  "      host-flap detection window 180 threshold 5 expiry timeout 60 seconds"]


def push(name, lines):
    script = "\n".join(["enable", "configure session", *lines, "commit", ""])
    run = subprocess.run(["docker", "exec", "-i", f"clab-ixlab-{name}", "Cli"], input=script, text=True, capture_output=True, timeout=120)
    return name, [x for x in (run.stdout + run.stderr).splitlines() if x.startswith("%") or "rror" in x]


def renumber_links(undo, only):
    """One link at a time, both ends together: drain it, change its addresses, wait for OSPF, put it back."""
    for (a, ap), (b, bp) in LAB["links"]:
        if only and a not in only and b not in only:
            continue
        def both(lines):
            errors = [e for name, port in ((a, ap), (b, bp)) for e in push(name, [f"interface {port}", *lines(name, port)])[1]]
            if errors:
                raise SystemExit(f"{a} {ap} - {b} {bp}: {errors}")
        address = lambda name, port: LAB["switches"][name]["links"][port] if undo else renumber(LAB["switches"][name]["links"][port])
        def is_up():
            show = f"show ip ospf neighbor {ap.replace('Ethernet', 'Ethernet ')}"
            seen = subprocess.run(["docker", "exec", f"clab-ixlab-{a}", "Cli", "-c", show], text=True, capture_output=True).stdout
            return "FULL" in seen and f" {address(b, bp).split('/')[0]} " in seen
        if is_up():
            print(f"{a} {ap} - {b} {bp}: already done", flush=True)
            continue
        both(lambda *_: ["   ip ospf cost 65535"])
        time.sleep(DRAIN)
        both(lambda name, port: [f"   ip address {address(name, port)}", "   ip ospf network point-to-point"])
        for waited in range(60):
            if is_up():
                break
            time.sleep(1)
        else:
            raise SystemExit(f"{a} {ap} - {b} {bp}: OSPF did not come back, and the link is still drained")
        time.sleep(DRAIN / 2)
        both(lambda *_: ["   no ip ospf cost"])
        print(f"{a} {ap} - {b} {bp}: renumbered, OSPF back after {waited} s", flush=True)
        time.sleep(DRAIN)


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("action", choices=["show", "apply", "undo"])
    args.add_argument("step", choices=["addresses", "ospfv3", "bgp", "vlan", "noflood", "vtep", "links", "routerid", "bfd", "cleanup"])
    args.add_argument("vlan", nargs="?", default="all")
    args.add_argument("-s", "--switch", action="append", choices=list(LAB["switches"]), help="default: all")
    args = args.parse_args()
    if args.action == "show" and args.step == "links":
        raise SystemExit("links changes both ends of one link at a time, so it has no per-switch config. See renumber_links().")
    work = {} if args.step == "links" else {n: config(args.step, n, args.vlan, args.action == "undo") for n in args.switch or LAB["switches"]}
    if args.action == "show":
        for name, lines in work.items():
            print(f"! {name}", *lines, "!", sep="\n")
        return
    if LAB["stand_in"]:
        raise SystemExit("The stand-in lab does not run EOS. Rebuild without --stand-in.")
    if args.step == "links":
        return renumber_links(args.action == "undo", args.switch)
    with concurrent.futures.ThreadPoolExecutor() as pool:
        failed = [r for r in pool.map(lambda item: push(*item), work.items()) if r[1]]
    for name, errors in failed:
        print(name, *errors, sep="\n   ")
    raise SystemExit(bool(failed))


main()
