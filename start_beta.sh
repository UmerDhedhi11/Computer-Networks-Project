#!/usr/bin/env bash
# Start PC 2 (Beta side: r2 + beta-mail + client-beta Web UI)
# Usage: bash scripts/start_beta.sh <PC1_WIFI_IP>
set -euo pipefail
cd "$(dirname "$0")/.."
PEER_IP=${1:?usage: bash scripts/start_beta.sh <PC1_WIFI_IP>}
[ -f keys/beta/mail.private ] || { echo "ERROR: keys/beta/mail.private missing. Copy keys/ and dns/dkim.conf from PC 1 first!"; exit 1; }
export PEER_IP
docker compose -f docker-compose.beta.yml up -d --build
echo "Beta UI: http://localhost:8080"
