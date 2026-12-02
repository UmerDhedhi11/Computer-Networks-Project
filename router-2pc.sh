#!/bin/bash
# Bootstrap a 2-PC router (r1 or r2) using a VXLAN transit link (10.12.12.0/29) over Wi-Fi/LAN.
# Required env:
#   ROUTER_SIDE=r1|r2
#   PEER_IP=<other PC's LAN/Wi-Fi IPv4>
# Optional:
#   UNDERLAY_GW=<gateway IP on underlay bridge>
set -euo pipefail

: "${ROUTER_SIDE:?}" "${PEER_IP:?}"

if [ "$ROUTER_SIDE" = "r1" ]; then
  LOCAL_TRANSIT="10.12.12.1/29"
  REMOTE_NET="10.12.2.0/24"
  REMOTE_GW="10.12.12.2"
  LOCAL_LAN_PREFIX="10.12.1."
else
  LOCAL_TRANSIT="10.12.12.2/29"
  REMOTE_NET="10.12.1.0/24"
  REMOTE_GW="10.12.12.1"
  LOCAL_LAN_PREFIX="10.12.2."
fi

# Find the external NAT/bridge interface (not the 10.12.x.x lab LAN)
EXT_IF=""
for _ in $(seq 1 20); do
  EXT_IF=$(ip -o -4 addr show | awk -v p="$LOCAL_LAN_PREFIX" '$2!="lo" && index($4, p)!=1 {print $2; exit}')
  [ -n "$EXT_IF" ] && break
  sleep 0.5
done
[ -n "$EXT_IF" ] || { echo "[router-2pc] ERROR: no external underlay interface found"; exit 1; }

# Route PEER_IP explicitly out the underlay interface
GW="${UNDERLAY_GW:-}"
if [ -z "$GW" ]; then
  GW=$(ip -4 route show dev "$EXT_IF" | awk '/default/ {print $3; exit}')
fi
if [ -n "$GW" ]; then
  ip route replace default via "$GW" dev "$EXT_IF"
  ip route replace "${PEER_IP}/32" via "$GW" dev "$EXT_IF"
fi

echo "[router-2pc] $ROUTER_SIDE underlay=$EXT_IF (gw=${GW:-auto}) -> peer=${PEER_IP}:4789, transit=${LOCAL_TRANSIT}"
ip link del vx0 2>/dev/null || true
ip link add vx0 type vxlan id 12 remote "$PEER_IP" dstport 4789 dev "$EXT_IF"
ip link set vx0 mtu 1400
ip addr add "$LOCAL_TRANSIT" dev vx0
ip link set vx0 up

# Route remote LAN across VXLAN with MSS clamped to fit inside 1400-byte VXLAN MTU
ip route replace "$REMOTE_NET" via "$REMOTE_GW" dev vx0 advmss 1360

# Start telemetry agent so the Simulator UI can inspect routes, tc netem, and counters
NODE_ROLE="$ROUTER_SIDE" python3 /opt/lab/docker/agent.py >/tmp/agent.log 2>&1 &
echo "[router-2pc] $ROUTER_SIDE ready"
exec sleep infinity
