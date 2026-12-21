#!/bin/bash
# Wait until every backbone link has an OSPF adjacency at both ends.
want=$(( $(python3 -c 'import json;print(sum("switch" in l["endpoints"][0] and "switch" in l["endpoints"][1] for l in json.load(open("build/ix.clab.yml"))["topology"]["links"]))') * 2 ))
for _ in $(seq 40); do
  have=$(docker ps --format '{{.Names}}' | grep ixlab-switch | xargs -P 14 -I{} timeout 20 docker exec {} Cli -c 'show ip ospf neighbor' 2>/dev/null | grep -c FULL)
  [ "$have" -ge "$want" ] && echo "$have of $want OSPF adjacencies full" && exit 0
  sleep 4
done
echo "only $have of $want OSPF adjacencies full"; exit 1
