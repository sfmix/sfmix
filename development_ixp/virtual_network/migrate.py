#!/usr/bin/env python3
"""The EVPN migration (design doc 018) as exact EOS config, for every switch.

    ./migrate.py show  bgp                      # print the config for each switch
    ./migrate.py apply vlan 998                 # push it to the lab switches
    ./migrate.py undo  noflood -s switch01.sjc02

Steps: bgp (sessions, no VLANs), vlan N|all, noflood (remove the static flood list),
bfd (on every backbone link, through OSPF).
`apply` and `undo` only ever talk to the ixlab containers on this machine.
"""
import argparse
import concurrent.futures
import json
import pathlib
import subprocess

LAB = json.loads((pathlib.Path(__file__).parent / "build/lab.json").read_text())
REFLECTORS = ["switch02.sfo02", "switch03.sjc01", "switch01.scl04"]
ASN = 12276


def config(step, name, vlan, undo):
    switch = LAB["switches"][name]
    if step == "noflood":
        flood = " ".join(switch["flood"])
        return ["interface Vxlan1", f"   vxlan flood vtep {flood}" if undo else "   no vxlan flood vtep"]
    if step == "bfd":
        return ["router ospf 1", "   no bfd default" if undo else "   bfd default"]
    if step == "vlan":
        vlans = [v for v in switch["vlans"] if v != 1] if vlan == "all" else [int(vlan)]
        out = [f"router bgp {ASN}"]
        for v in vlans:
            if undo:
                out.append(f"   no vlan {v}")
            else:
                out += [f"   vlan {v}", f"      rd {switch['loopback']}:{v}", f"      route-target both {ASN}:{v}",
                        "      redistribute learned", "   !"]
        return out
    if undo:
        return [f"no router bgp {ASN}"]
    out = [f"no {switch['old_bgp']}"] if switch["old_bgp"] else []
    out += [f"router bgp {ASN}", f"   router-id {switch['loopback']}", "   no bgp default ipv4-unicast",
            "   neighbor FABRIC peer group", f"   neighbor FABRIC remote-as {ASN}", "   neighbor FABRIC update-source Loopback0",
            "   neighbor FABRIC send-community extended"]
    # Reflectors list every switch, not a listen range: a reflector that only waits is found again by the clients'
    # retry timers, which took over a minute after a 45 s outage. Dialing out takes 3 s.
    peers = [n for n in LAB["switches"] if n != name] if name in REFLECTORS else REFLECTORS
    out += ["   neighbor FABRIC route-reflector-client"] if name in REFLECTORS else []
    out += [f"   neighbor {LAB['switches'][p]['loopback']} peer group FABRIC" for p in peers]
    return out + ["   graceful-restart restart-time 120", "   graceful-restart", "   !", "   address-family evpn",
                  "      neighbor FABRIC activate", "      graceful-restart",
                  # Without an expiry, a MAC blocked by a participant's loop stays blocked after the loop is fixed.
                  "      host-flap detection window 180 threshold 5 expiry timeout 60 seconds"]


def push(name, lines):
    script = "\n".join(["enable", "configure session", *lines, "commit", ""])
    run = subprocess.run(["docker", "exec", "-i", f"clab-ixlab-{name}", "Cli"], input=script, text=True, capture_output=True, timeout=120)
    return name, [x for x in (run.stdout + run.stderr).splitlines() if x.startswith("%") or "rror" in x]


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("action", choices=["show", "apply", "undo"])
    args.add_argument("step", choices=["bgp", "vlan", "noflood", "bfd"])
    args.add_argument("vlan", nargs="?", default="all")
    args.add_argument("-s", "--switch", action="append", choices=list(LAB["switches"]), help="default: all")
    args = args.parse_args()
    work = {n: config(args.step, n, args.vlan, args.action == "undo") for n in args.switch or LAB["switches"]}
    if args.action == "show":
        for name, lines in work.items():
            print(f"! {name}", *lines, "!", sep="\n")
        return
    if LAB["stand_in"]:
        raise SystemExit("The stand-in lab does not run EOS. Rebuild without --stand-in.")
    with concurrent.futures.ThreadPoolExecutor() as pool:
        failed = [r for r in pool.map(lambda item: push(*item), work.items()) if r[1]]
    for name, errors in failed:
        print(name, *errors, sep="\n   ")
    raise SystemExit(bool(failed))


main()
