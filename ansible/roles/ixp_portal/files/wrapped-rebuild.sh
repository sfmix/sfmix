#!/bin/bash
# Rebuilds SFMIX Wrapped inside the portal container and publishes it (design doc 024).
# The live file is replaced only if every check passes. --dry-run publishes nothing.
#
# Private inputs, placed by hand in /app/db/wrapped-inputs: names.json, counters.json,
# and args with further build_wrapped options.
set -euo pipefail
YEAR=2026

docker exec -i ixp_portal-portal-1 sh -eu -s "$YEAR" <<'IN'
umask 077
cd /app/db/wrapped-inputs
python /app/manage.py build_wrapped "$1" -o "$PWD/new.json" \
  --thanos http://metrics.sfo02.sfmix.org:10904 --names names.json --counters counters.json $(cat args) </dev/null
cp "/app/db/wrapped/$1.json" previous.json
python - <<'P'
import json
new, live = json.load(open("new.json")), json.load(open("previous.json"))
a, b = new["exchange"], live["exchange"]
assert set(new) == set(live) and set(a) == set(b), "the file's format changed"
assert a["until"] >= b["until"], "data ends earlier than what is live"
assert a["bytes"] >= b["bytes"] * .999, "less traffic than what is live"
assert len(new["networks"]) >= len(live["networks"]) - 2, "networks went missing"
new["complete"] = live["complete"]  # a year shown early stays shown
json.dump(new, open("new.json", "w"), separators=(",", ":"))
joined = lambda d: {k for k, n in d["networks"].items() if n["joined"]}
print("until", b["until"], "->", a["until"], "| networks", len(live["networks"]), "->", len(new["networks"]),
      "| TB %.0f -> %.0f" % (b["bytes"] / 1e12, a["bytes"] / 1e12), "| newcomers", len(joined(live)), "->", len(joined(new)))
P
IN

if [ "${1:-}" = --dry-run ]; then echo "dry run, not published"; exit; fi

put() { docker exec ixp_portal-portal-1 sh -euc "umask 077; cd /app/db/wrapped; cp ../wrapped-inputs/$1 .new; mv .new $YEAR.json"; }
put new.json
if ! curl -fsS -m 30 -o /dev/null "https://portal.sfmix.org/wrapped/$YEAR/"; then
  put previous.json
  echo "the page broke, so the previous file is back" >&2
  exit 1
fi
echo published
