#!/usr/bin/env python3
"""How many packets does the backbone carry for each frame a client sends?

    ./backbone.py                                             # steady state
    ./backbone.py --during "./migrate.py apply vlan all"      # watch it through a change

One client per switch sends plain unicast to a client on another switch. A learned MAC costs one packet per hop. A
MAC the switch does not know is copied to every other VTEP, which check.py cannot see when the far end discards it.
"""
import argparse
import collections
import concurrent.futures
import json
import pathlib
import subprocess
import threading
import time

HERE = pathlib.Path(__file__).parent
LAB = json.loads((HERE / "build/lab.json").read_text())
LINKS = [l["endpoints"] for l in json.loads((HERE / "build/ix.clab.yml").read_text())["topology"]["links"]]
SEND = """
import socket, sys, time
address, rate, start, end = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
time.sleep(max(0, start - time.time()))
n = 0
while (now := time.time()) < end:
    while n < (now - start) * rate:
        try: s.sendto(b"x" * 200, (address, 9))
        except OSError: pass
        n += 1
    time.sleep(0.005)
print(n)
"""
SAMPLE = 'while :; do t=0; for i in %s; do read n < /sys/class/net/$i/statistics/tx_packets; t=$((t+n)); done; echo "$(date +%%s.%%N) $t"; sleep 0.2; done'


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--duration", type=float, default=8)
    args.add_argument("--rate", type=float, default=100, help="frames per second per client")
    args.add_argument("--during", help="shell command to run a quarter of the way through")
    args = args.parse_args()

    ports = collections.defaultdict(list)
    for a, b in LINKS:
        if a.startswith("switch") and b.startswith("switch"):
            for end in (a, b):
                ports[end.split(":")[0]].append(end.split(":")[1])
    flows, busy = [], collections.Counter()
    for switch in LAB["switches"]:
        pairs = [(h, o, a["vlan"]) for h in LAB["hosts"] if h["switch"] == switch for a in h["attachments"]
                 for o in LAB["hosts"] if o["switch"] != switch and any(x["vlan"] == a["vlan"] for x in o["attachments"])]
        source, target, vlan = min(pairs, key=lambda p: (p[2] != 998, busy[p[1]["name"]]))
        busy[target["name"]] += 1
        flows.append((source, f"10.{vlan >> 8}.{vlan & 255}.{target['id']}"))

    start = time.time() + 3
    samples, samplers = {s: [] for s in ports}, []
    def read(switch, process):
        for line in process.stdout:
            samples[switch].append(tuple(map(float, line.split())))
    for switch, names in ports.items():
        # `timeout` runs inside the container, so the loop ends even if this script is killed.
        process = subprocess.Popen(["docker", "exec", f"clab-ixlab-{switch}", "timeout", str(int(args.duration + 6)), "bash", "-c",
                                    SAMPLE % " ".join(names)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        samplers.append(threading.Thread(target=read, args=(switch, process)))
        samplers[-1].start()
    with concurrent.futures.ThreadPoolExecutor(len(flows)) as pool:
        def send(flow):
            command = ["docker", "exec", "-i", f"clab-ixlab-{flow[0]['name']}", "python3", "-c", SEND, flow[1], str(args.rate), str(start), str(start + args.duration)]
            return int(subprocess.run(command, capture_output=True, text=True, check=True).stdout)
        sending = [pool.submit(send, f) for f in flows]
        if args.during:
            time.sleep(max(0, start + args.duration / 4 - time.time()))
            began = time.time()
            code = subprocess.run(args.during, shell=True, cwd=HERE).returncode
            print(f"--during ran from {began - start:.1f}s to {time.time() - start:.1f}s, exit {code}")
        sent = sum(f.result() for f in sending)
    for thread in samplers:
        thread.join()

    def total(moment):
        """Fabric-wide packets sent by `moment`, interpolated between samples."""
        out = 0
        for series in samples.values():
            after = next(i for i, (t, _) in enumerate(series) if t >= moment)
            (t0, n0), (t1, n1) = series[after - 1], series[after]
            out += n0 + (n1 - n0) * (moment - t0) / (t1 - t0)
        return out
    print(f"{len(flows)} clients, {sent} frames")
    step = 0.5
    rates = []
    for i in range(int(args.duration / step)):
        rates.append((total(start + (i + 1) * step) - total(start + i * step)) / (len(flows) * args.rate * step))
    print("backbone packets per client frame, every 0.5s: " + " ".join(f"{r:.1f}" for r in rates))
    print(f"average {sum(rates) / len(rates):.1f}, peak {max(rates):.1f}")


main()
