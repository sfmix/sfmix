#!/bin/bash
# Capture what build.py needs from the live switches, using read-only `show` commands.
# Output goes to live/, which holds participant names and must never be committed.
# Usage: ./capture.sh switch01.sfo02.sfmix.org ...
set -u
D=$(dirname "$0")/live
mkdir -p "$D"
for h in "$@"; do (
  while IFS='|' read -r name cmd; do
    printf 'enable\nterminal length 0\n%s\n' "$cmd" |
      timeout 90 ssh -T -o BatchMode=yes -o ConnectTimeout=10 "$h" > "$D/$h.$name" 2>/dev/null ||
      echo "FAILED: $h $name"
  done <<< $'cfg|show running-config sanitized\nlldp|show lldp neighbors | json\nintf|show interfaces status | json'
) & done
wait
