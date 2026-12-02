#!/usr/bin/env bash
# Start PC 1 (Alpha side: r1 + dns + alpha-mail + client-alpha Web UI + spoofer)
# Usage: bash scripts/start_alpha.sh <PC2_WIFI_IP>
set -euo pipefail
cd "$(dirname "$0")/.."
PEER_IP=${1:?usage: bash scripts/start_alpha.sh <PC2_WIFI_IP>}
[ -f keys/alpha/mail.private ] && [ -f dns/dkim.conf ] || bash scripts/gen_keys.sh
export PEER_IP
docker compose -f docker-compose.alpha.yml up -d --build
echo "Alpha UI: http://localhost:8080  (remember to copy keys/ and dns/dkim.conf to PC 2 if regenerated)"
