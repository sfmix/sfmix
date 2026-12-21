#!/bin/bash
# Wait until every backbone link has an OSPF adjacency at both ends and traffic flows cleanly.
want=$(( $(python3 -c 'import json;print(sum("switch" in l["endpoints"][0] and "switch" in l["endpoints"][1] for l in json.load(open("build/ix.clab.yml"))["topology"]["links"]))') * 2 ))
for _ in $(seq 40); do
  have=$(docker ps --format '{{.Names}}' | grep ixlab-switch | xargs -P 14 -I{} timeout 20 docker exec {} Cli -c 'show ip ospf neighbor' 2>/dev/null | grep -c FULL)
  if [ "$have" -ge "$want" ]; then
    # Hosts and LAGs settle a little later. A test started before that sees loss that has nothing to do with it.
    for _ in $(seq 10); do ./check.py --duration 3 >/dev/null && echo "$have of $want OSPF adjacencies full, traffic clean" && exit 0; done
    echo "OSPF is up but traffic is not clean: run ./check.py"; exit 1
  fi
  sleep 4
done
echo "only $have of $want OSPF adjacencies full"; exit 1
