#!/bin/bash
# Common node bootstrap: static routes + resolver, then exec the real command.
set -u
IFS=';' read -ra RT <<< "${ROUTES:-}"
for r in "${RT[@]}"; do
  [ -n "$r" ] && ip route replace $r
done
if [ -n "${DNS:-}" ]; then
  printf 'nameserver %s\noptions timeout:2 attempts:2\n' "$DNS" > /etc/resolv.conf
fi
if [ "${START_AGENT:-0}" = "1" ] && [ -f /opt/lab/docker/agent.py ]; then
  python3 /opt/lab/docker/agent.py >/tmp/agent.log 2>&1 &
fi
exec "$@"
