#!/usr/bin/env bash
# usage: scripts/set_rtt.sh <rtt_ms>
# Adds rtt/2 of one-way delay on the transit-facing interface of BOTH routers (tc netem),
# so a packet pair crossing the transit link sees the requested RTT. 0 removes the delay.
set -euo pipefail
RTT=${1:?usage: set_rtt.sh <rtt_ms>}
HALF=$(awk -v r="$RTT" 'BEGIN{printf "%g", r/2}')
for pair in "r1:10.12.12.1" "r2:10.12.12.2"; do
  c=${pair%%:*}; ip=${pair##*:}
  ifc=$(docker exec "$c" bash /opt/lab/docker/iface_of.sh "$ip")
  if [ "$RTT" = "0" ]; then
    docker exec "$c" tc qdisc del dev "$ifc" root 2>/dev/null || true
  else
    docker exec "$c" tc qdisc replace dev "$ifc" root netem delay "${HALF}ms"
  fi
  echo "$c/$ifc: $(docker exec "$c" tc qdisc show dev "$ifc" | head -1)"
done
echo "RTT check (client-alpha -> beta-mail):"
docker exec client-alpha ping -c 5 -q 10.12.2.10 | tail -2
