#!/usr/bin/env python3
"""Prove the lab delivers every frame exactly once, or say who got it zero times or twice.

    ./check.py                                              # one pass
    ./check.py --duration 60 --during "./migrate.py apply vlan 998"   # keep checking through a change

For every VLAN, each host sends broadcast, unknown unicast and known unicast. Every other host on that VLAN must
receive exactly one copy of each flooded frame. A second copy means duplication, a copy back at the sender
means a loop. Exits 1 on any of: loop, duplicate, VLAN leak. Loss is reported, and fails the run unless --during is used.
"""
import argparse
import collections
import concurrent.futures
import json
import os
import pathlib
import subprocess
import time

HERE = pathlib.Path(__file__).parent
LAB = json.loads((HERE / "build/lab.json").read_text())
HOSTS = {h["id"]: h for h in LAB["hosts"]}
KINDS = ["broadcast", "unknown unicast", "known unicast"]


def docker(host, *command, **kwargs):
    return subprocess.run(["docker", "exec", "-i", f"clab-ixlab-{host['name']}", *command], text=True, capture_output=True, **kwargs)


def where(host_id):
    h = HOSTS[host_id]
    return f"{h['name']} ({h['switch']} {h['port']})"


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--duration", type=float, default=5)
    args.add_argument("--interval", type=float, default=0.5)
    args.add_argument("--during", help="shell command to run a quarter of the way through")
    args = args.parse_args()

    with concurrent.futures.ThreadPoolExecutor(len(HOSTS) + 1) as pool:
        macs = dict(zip(HOSTS, pool.map(lambda h: docker(h, "cat", f"/sys/class/net/{h['interface']}/address").stdout.strip(), HOSTS.values())))
        on_vlan = collections.defaultdict(list)
        for h in HOSTS.values():
            for a in h["attachments"]:
                on_vlan[a["vlan"]].append(h["id"])
        run, start = int.from_bytes(os.urandom(4)), time.time() + 5

        def probe(h):
            # Known unicast goes to the next host on the VLAN, so each host is a destination once per round.
            attachments = []
            for a in h["attachments"]:
                members = on_vlan[a["vlan"]]
                peer = members[(members.index(h["id"]) + 1) % len(members)]
                attachments.append({**a, "peers": [{"id": peer, "mac": macs[peer]}] if peer != h["id"] else []})
            job = {"run": run, "id": h["id"], "interface": h["interface"], "attachments": attachments, "start": start,
                   "duration": args.duration, "interval": args.interval, "storm_at": 50}
            result = docker(h, "python3", "/probe.py", input=json.dumps(job), timeout=args.duration + 60)
            if result.returncode:
                raise SystemExit(f"probe failed on {h['name']}: {result.stderr[-500:]}")
            result = json.loads(result.stdout)
            if result["late"] > 0:
                raise SystemExit(f"{h['name']} started {result['late']:.1f}s late, so its losses would not be real. Run again.")
            return h["id"], result

        probes = [pool.submit(probe, h) for h in HOSTS.values()]
        if args.during:
            time.sleep(max(0, start + args.duration / 4 - time.time()))
            began = time.time()
            code = subprocess.run(args.during, shell=True, cwd=HERE).returncode
            print(f"--during finished in {time.time() - began:.1f}s, exit {code}")
        results = dict(p.result() for p in probes)

    got = {}  # (receiver, source, vlan, kind, sequence, destination) -> copies
    problems = collections.Counter()
    for receiver, result in results.items():
        if result["storm"]:
            problems[f"STORM: {where(receiver)} saw 50 copies of one frame"] += 1
        for source, vlan, arrived_in, kind, sequence, destination, copies in result["copies"]:
            what = f"{KINDS[kind]} in VLAN {vlan} from {where(source)}"
            if arrived_in != vlan:
                problems[f"LEAK: {what} arrived at {where(receiver)} in VLAN {arrived_in}"] += 1
            elif receiver == source:
                problems[f"LOOP: {what} came back to its sender"] += 1
            elif copies > 1:
                problems[f"DUPLICATE: {what} reached {where(receiver)} {copies} times"] += 1
            if arrived_in == vlan:
                got[receiver, source, vlan, kind, sequence, destination] = copies

    expected = lost = 0
    flooded_known = collections.Counter()  # (source switch, VLAN) -> copies of known unicast that reached the wrong host
    loss, gaps = collections.Counter(), {}
    silent, deaf = collections.defaultdict(set), collections.defaultdict(set)  # (host, VLAN) -> peers with total loss
    for vlan, members in on_vlan.items():
        for source in members:
            sent = results[source]["sent"]
            following = members[(members.index(source) + 1) % len(members)]
            for receiver in members:
                # A host that saw a storm stopped early, so what it missed afterwards says nothing about the fabric.
                if receiver == source or results[receiver]["storm"] or results[source]["storm"]:
                    continue
                for kind in range(3):
                    if kind == 2 and receiver != following:
                        flooded_known[HOSTS[source]["switch"], vlan] += sum((receiver, source, vlan, 2, n, following) in got for n in range(sent))
                        continue
                    destination = following if kind == 2 else 0xFFFF
                    streak = worst = 0
                    for n in range(sent):
                        expected += 1
                        streak = 0 if (receiver, source, vlan, kind, n, destination) in got else streak + 1
                        worst = max(worst, streak)
                        lost += streak > 0
                    if worst == sent and kind == 0:
                        silent[source, vlan].add(receiver)
                        deaf[receiver, vlan].add(source)
                    if worst:
                        loss[vlan] += 1
                        gaps[vlan] = max(gaps.get(vlan, 0), worst * args.interval)

    print(f"{len(HOSTS)} hosts, {len(on_vlan)} VLANs, {expected} deliveries expected, {lost} missing")
    print(f"known unicast copies delivered to the wrong host by flooding: {flooded_known.total()}")
    for (switch, vlan), copies in (+flooded_known).most_common(8):
        print(f"  flooded: {copies} copies from {switch} in VLAN {vlan}")
    stopped = [where(h) for h, r in results.items() if r["storm"]]
    if stopped:
        print(f"left out of the loss figures, stopped by a storm: {', '.join(stopped)}")
    for vlan, streams in sorted(loss.items(), key=lambda x: -gaps[x[0]]):
        print(f"  loss: VLAN {vlan}: {streams} streams affected, longest gap about {gaps[vlan]:.1f}s")
    for what, table in [("nobody hears", silent), ("hears nobody", deaf)]:
        cut_off = [f"{where(h)} in VLAN {v}" for (h, v), peers in table.items() if len(peers) == len(on_vlan[v]) - 1]
        print(*(f"  {what}: {x}" for x in cut_off[:8]), *([f"  ... and {len(cut_off) - 8} more"] if len(cut_off) > 8 else []), sep="\n", end="\n" if cut_off else "")
    for text, count in problems.most_common(20):
        print(f"  {text} (x{count})")
    print("PASS" if not problems and (args.during or not lost) else "FAIL",
          f"loops/duplicates/leaks: {sum(problems.values())}")
    raise SystemExit(bool(problems) or (lost > 0 and not args.during))


main()
